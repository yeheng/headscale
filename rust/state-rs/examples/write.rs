//! Writes a fixed set of rows into a headscale database with this crate, so
//! the original can be asked to read them back.
//!
//! It is the other half of the two-way proof: `dump` shows that this crate
//! reads what the original wrote, and this program gives the original
//! something this crate wrote — every column of a user, a user-owned node, a
//! tagged node, one credential of each kind and a policy.
//!
//! The values are literals, so the dump of the result is the same on every
//! run and can be compared against the original's.
//!
//! ```text
//! cp ../harness/seed/db.sqlite /tmp/db.sqlite
//! cargo run --example write -- /tmp/db.sqlite
//! ```
//!
//! Nothing here is random: no secret is generated, and the hashes are the
//! storage form of a fixed secret.

use state_rs::codec::{GoAddr, GoAddrPort, GoPrefix};
use state_rs::db::{Database, Executor, credentials, policy, users};
use state_rs::time::GoTime;
use state_rs::types::{Credential, CredentialKind, Node, User};
use tailcfg_rs::{DiscoKey, MachineKey, NodeKey};

type WriteResult = Result<(), Box<dyn std::error::Error>>;

/// A fixed instant, in the text the original's driver writes.
fn at(text: &str) -> GoTime {
    // INFALLIBLE: every literal below is the driver's own write format.
    GoTime::parse(text).expect("a datetime the driver writes")
}

/// A key of the given prefix, from 32 bytes of a repeating nibble.
fn key(prefix: &str, nibble: &str) -> String {
    format!("{prefix}:{}", nibble.repeat(32))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> WriteResult {
    let target = std::env::args()
        .nth(1)
        .ok_or("usage: write <path of the SQLite database, or a postgres:// DSN>")?;

    let db = Database::open_target(&target, false).await?;

    let user_id = write_user(&db).await?;
    println!("user id={user_id}");

    let keys = write_credentials(&db, user_id).await?;
    write_nodes(&db, user_id, &keys).await?;
    write_policy(&db).await?;

    db.close().await;

    Ok(())
}

/// The credential ids the nodes refer to.
struct NodeKeys {
    /// The pre-auth key the user-owned node was registered with.
    user_key: i64,
    /// The tagged pre-auth key the tagged node was registered with.
    tagged_key: i64,
}

/// Writes the user and answers its id.
async fn write_user(db: &Database) -> Result<i64, Box<dyn std::error::Error>> {
    let user = User {
        id: 0,
        created_at: Some(at("2026-12-05 09:00:00.123456789+08:00")),
        updated_at: Some(at("2026-12-05 09:00:00.123456789+08:00")),
        deleted_at: None,
        name: "carol".to_owned(),
        display_name: "Carol Danvers".to_owned(),
        email: "carol@example.com".to_owned(),
        provider_identifier: None,
        provider: String::new(),
        profile_pic_url: "https://example.com/carol.png".to_owned(),
    };

    let mut ex = db.executor();
    let user_id = users::create_user(&mut ex, &user).await?;

    Ok(user_id)
}

/// Writes one credential of each kind and answers the ids the nodes refer to.
async fn write_credentials(
    db: &Database,
    user_id: i64,
) -> Result<NodeKeys, Box<dyn std::error::Error>> {
    let mut ex = db.executor();

    let api_key = credential(
        CredentialKind::ApiKey,
        "aaaabbbbcccc",
        Some(user_id),
        "written by state-rs: an api key",
    );
    let api_key_id = insert_credential(&mut ex, &api_key).await?;
    println!("credential id={api_key_id} kind=api");

    let user_key = credential(
        CredentialKind::PreAuthKey,
        "111122223333",
        Some(user_id),
        "written by state-rs: a user key",
    );
    let user_key_id = insert_credential(&mut ex, &user_key).await?;
    println!("credential id={user_key_id} kind=authkey");

    let tagged_key = Credential {
        tags: Some(vec!["tag:server".to_owned()]),
        reusable: Some(false),
        used: true,
        first_used: Some(at("2026-12-05 09:05:00.5+08:00")),
        created_by_token: true,
        created_by_user_id: Some(user_id),
        ..credential(
            CredentialKind::PreAuthKey,
            "444455556666",
            None,
            "written by state-rs: a tagged key",
        )
    };
    let tagged_key_id = insert_credential(&mut ex, &tagged_key).await?;
    println!("credential id={tagged_key_id} kind=authkey tagged");

    let oauth_client = Credential {
        scopes: Some(vec!["nodes:read".to_owned()]),
        tags: Some(vec!["tag:server".to_owned()]),
        ..credential(
            CredentialKind::OAuthClient,
            "client-state-rs",
            Some(user_id),
            "written by state-rs: an oauth client",
        )
    };
    let oauth_client_id = insert_credential(&mut ex, &oauth_client).await?;
    println!("credential id={oauth_client_id} kind=oauth_client");

    let oauth_token = Credential {
        scopes: Some(vec!["nodes:read".to_owned()]),
        client_id: "client-state-rs".to_owned(),
        expiration: Some(at("2026-12-05 10:00:00+08:00")),
        ..credential(
            CredentialKind::OAuthToken,
            "777788889999",
            None,
            "written by state-rs: an access token",
        )
    };
    let oauth_token_id = insert_credential(&mut ex, &oauth_token).await?;
    println!("credential id={oauth_token_id} kind=oauth_token");

    Ok(NodeKeys {
        user_key: user_key_id,
        tagged_key: tagged_key_id,
    })
}

/// Writes a user-owned node and a tagged one.
async fn write_nodes(
    db: &Database,
    user_id: i64,
    keys: &NodeKeys,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut ex = db.executor();

    let node = Node {
        id: 0,
        machine_key: machine_key(&key("mkey", "1a")),
        node_key: node_key(&key("nodekey", "2b")),
        disco_key: disco_key(&key("discokey", "3c")),
        endpoints: Some(vec![
            addr_port("192.0.2.10:41641"),
            addr_port("[2001:db8::1]:41641"),
        ]),
        // The field order of `tailcfg.Hostinfo`: this port keeps the column as
        // text, so the text has to be what Go's `encoding/json` would write,
        // `OS` before `Hostname` (`tailcfg.go`).
        host_info: Some(
            r#"{"OS":"linux","Hostname":"carol-laptop","RoutableIPs":["10.1.0.0/16"]}"#.to_owned(),
        ),
        ipv4: Some(addr("100.64.0.2")),
        ipv6: Some(addr("fd7a:115c:a1e0::2")),
        last_control_address: Some(addr("198.51.100.7")),
        hostname: "carol-laptop".to_owned(),
        given_name: "carol-laptop".to_owned(),
        user_id: Some(user_id),
        register_method: "cli".to_owned(),
        created_by_user_id: Some(user_id),
        tags: None,
        auth_key_id: Some(keys.user_key),
        ephemeral: false,
        expiry: Some(at("2026-12-06 09:00:00+08:00")),
        key_expiry_disabled: false,
        last_seen: Some(at("2026-12-05 09:30:00.25+08:00")),
        approved_routes: Some(vec![prefix("10.1.0.0/16")]),
        auto_approved_routes: None,
        created_at: Some(at("2026-12-05 09:10:00.1+08:00")),
        updated_at: Some(at("2026-12-05 09:10:00.2+08:00")),
        deleted_at: None,
        is_online: None,
        unhealthy: false,
        approved: false,
        session_start: None,
        announced_routes: Vec::new(),
    };
    let node_id = state_rs::db::nodes::insert_node(&mut ex, &node).await?;
    println!("node id={node_id} user={user_id}");

    // A tagged node: the tags own it, so it has no user, and the key it was
    // registered with is the tagged one.
    let tagged = Node {
        id: 0,
        machine_key: machine_key(&key("mkey", "4d")),
        node_key: node_key(&key("nodekey", "5e")),
        disco_key: disco_key(&key("discokey", "6f")),
        endpoints: None,
        host_info: None,
        ipv4: Some(addr("100.64.0.3")),
        ipv6: Some(addr("fd7a:115c:a1e0::3")),
        last_control_address: None,
        hostname: "tagged-node".to_owned(),
        given_name: "tagged-node".to_owned(),
        user_id: None,
        register_method: "authkey".to_owned(),
        created_by_user_id: Some(user_id),
        tags: Some(vec!["tag:server".to_owned()]),
        auth_key_id: Some(keys.tagged_key),
        ephemeral: true,
        expiry: None,
        key_expiry_disabled: true,
        last_seen: None,
        approved_routes: Some(Vec::new()),
        auto_approved_routes: Some(vec![prefix("10.2.0.0/16")]),
        created_at: Some(at("2026-12-05 09:20:00.3+08:00")),
        updated_at: Some(at("2026-12-05 09:20:00.4+08:00")),
        deleted_at: None,
        is_online: None,
        unhealthy: false,
        approved: false,
        session_start: None,
        announced_routes: Vec::new(),
    };
    let tagged_id = state_rs::db::nodes::insert_node(&mut ex, &tagged).await?;
    println!("node id={tagged_id} tagged");

    Ok(())
}

/// Writes the policy.
async fn write_policy(db: &Database) -> Result<(), Box<dyn std::error::Error>> {
    let written =
        policy::set_policy(db, "{\n  // written by state-rs\n  \"acls\": []\n}\n").await?;
    println!("policy id={}", written.id);

    Ok(())
}

/// A credential with everything the kind does not use left alone.
fn credential(
    kind: CredentialKind,
    identifier: &str,
    user_id: Option<i64>,
    description: &str,
) -> Credential {
    Credential {
        id: 0,
        kind,
        identifier: identifier.to_owned(),
        // The storage form of a secret: `$sha256$` and the hash in hex. The
        // column's CHECK constraint wants the leading `$`.
        hash: Some(format!("$sha256${}", "ab".repeat(32)).into_bytes()),
        user_id,
        description: description.to_owned(),
        scopes: None,
        tags: None,
        reusable: None,
        ephemeral: false,
        used: false,
        last_seen: None,
        client_id: String::new(),
        created_at: Some(at("2026-12-05 09:00:00.123456789+08:00")),
        expiration: None,
        revoked: None,
        created_by_token: false,
        created_by_user_id: None,
        first_used: None,
    }
}

/// Inserts a credential through the port's own create path.
async fn insert_credential(
    ex: &mut Executor<'_>,
    credential: &Credential,
) -> Result<i64, Box<dyn std::error::Error>> {
    Ok(credentials::create_credential(ex, credential).await?)
}

fn machine_key(text: &str) -> MachineKey {
    // INFALLIBLE: the literals are 32 bytes of hex behind the right prefix.
    MachineKey::parse(text).expect("a machine key")
}

fn node_key(text: &str) -> NodeKey {
    // INFALLIBLE: the literals are 32 bytes of hex behind the right prefix.
    NodeKey::parse(text).expect("a node key")
}

fn disco_key(text: &str) -> DiscoKey {
    // INFALLIBLE: the literals are 32 bytes of hex behind the right prefix.
    DiscoKey::parse(text).expect("a disco key")
}

fn addr(text: &str) -> GoAddr {
    // INFALLIBLE: the literals are addresses.
    GoAddr::parse(text).expect("an address")
}

fn addr_port(text: &str) -> GoAddrPort {
    // INFALLIBLE: the literals are addresses with a port.
    GoAddrPort::parse(text).expect("an endpoint")
}

fn prefix(text: &str) -> GoPrefix {
    // INFALLIBLE: the literals are prefixes.
    GoPrefix::parse(text).expect("a prefix")
}
