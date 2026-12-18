//! Prints the canonical dump `rust/harness/goread` prints, read through this
//! crate.
//!
//! The two programs are the two halves of the two-way proof of this slice: run
//! both on the same database and the output has to be identical, byte for
//! byte. The format is documented in `rust/harness/goread/main.go`; this file
//! is the Rust side of it.
//!
//! ```text
//! cargo run --example dump -- ../harness/seed/db.sqlite
//! cargo run --example dump -- 'postgres://user@127.0.0.1:5432/headscale?sslmode=disable'
//! ```
//!
//! # What each side reads
//!
//! The `raw.` sections read the tables themselves and print the driver's own
//! values, so they compare what the two programs see in the file. The `typed.`
//! sections go through this crate's read paths and row types, so they compare
//! what the two programs decode.
//!
//! One field is printed differently on purpose: `nodes.host_info` is the
//! column's text here and Go's re-marshal of the decoded `tailcfg.Hostinfo`
//! there. The two agree when the stored text is Go's own marshal, which is what
//! `write.rs` writes.

use std::io::Write;

use state_rs::codec::{GoAddr, GoAddrPort, GoPrefix};
use state_rs::db::users::UserFilter;
use state_rs::db::{Args, Database, RawValue, nodes, policy, users};
use state_rs::error::DbError;
use state_rs::time::GoTime;
use state_rs::types::{self, Credential, CredentialKind};

/// The first line of a dump; it has to match `goread`'s.
const DUMP_VERSION: &str = "goread-dump 1";

/// What Go prints for a datetime it holds as the zero time.
const ZERO_TIME: &str = "time:0001-01-01T00:00:00.000000000Z";

/// Go's `time.Time` with nine fractional digits, in UTC.
const TIME_FORMAT: &str = "%Y-%m-%dT%H:%M:%S%.9fZ";

type DumpResult = Result<(), Box<dyn std::error::Error>>;

/// One table of the `raw.` sections: its columns in dump order, and the column
/// the rows are ordered by.
struct RawTable {
    name: &'static str,
    columns: &'static [&'static str],
    order: &'static str,
}

const RAW_TABLES: [RawTable; 7] = [
    RawTable {
        name: "nodes",
        columns: &types::NODE_COLUMNS,
        order: "id",
    },
    RawTable {
        name: "users",
        columns: &types::USER_COLUMNS,
        order: "id",
    },
    RawTable {
        name: "credentials",
        columns: &types::CREDENTIAL_COLUMNS,
        order: "id",
    },
    RawTable {
        name: "policies",
        columns: &types::POLICY_COLUMNS,
        order: "id",
    },
    RawTable {
        name: "database_versions",
        columns: &["id", "version", "updated_at"],
        order: "id",
    },
    RawTable {
        name: "migrations",
        columns: &["id"],
        order: "id",
    },
    RawTable {
        name: "sqlite_sequence",
        columns: &["name", "seq"],
        order: "name",
    },
];

#[tokio::main(flavor = "current_thread")]
async fn main() -> DumpResult {
    let target = std::env::args()
        .nth(1)
        .ok_or("usage: dump <path of the SQLite database, or a postgres:// DSN>")?;

    let db = Database::open_target(&target, true).await?;

    if db.kind() == state_rs::db::EngineKind::Postgres {
        // The dump compares text the server renders, and a timestamptz renders
        // in the session's time zone. sqlx fixes every connection at UTC; the
        // SET keeps the dump stable if that default ever changes, and the
        // tools' pool holds one connection so it reaches every query.
        db.execute("SET TIME ZONE 'UTC'", Args::new()).await?;
    }

    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());

    writeln!(out, "{DUMP_VERSION}")?;

    for table in &RAW_TABLES {
        raw_section(&db, table, &mut out).await?;
    }

    typed_nodes(&db, &mut out).await?;
    typed_users(&db, &mut out).await?;
    typed_policy(&db, &mut out).await?;

    let credentials = all_credentials(&db).await?;
    typed_preauth_keys(&credentials, &mut out)?;
    typed_api_keys(&credentials, &mut out)?;
    typed_oauth_clients(&credentials, &mut out)?;

    out.flush()?;

    Ok(())
}

/// One `raw.` section: every row of a table, as the driver returns it.
async fn raw_section(db: &Database, table: &RawTable, out: &mut impl Write) -> DumpResult {
    writeln!(out, "== raw.{} ==", table.name)?;

    if !state_rs::ledger::has_table(db, table.name).await? {
        writeln!(out, "absent")?;

        return Ok(());
    }

    let sql = format!(
        "SELECT {} FROM {} ORDER BY {}",
        types::select_list(table.columns),
        table.name,
        table.order,
    );
    let rows = db.fetch_all(&sql, Args::new()).await?;

    for row in &rows {
        let mut parts = Vec::with_capacity(table.columns.len());
        for column in table.columns {
            parts.push(format!("{column}={}", raw_value(&row.raw(column)?)));
        }

        writeln!(out, "{} {}", table.name, parts.join(" "))?;
    }

    Ok(())
}

/// One value, the way the driver returned it.
fn raw_value(value: &RawValue) -> String {
    match value {
        RawValue::Null => "null".to_owned(),
        RawValue::Int(number) => number.to_string(),
        // The schema has no floating point column; Go prints one with
        // `strconv.FormatFloat(f, 'g', -1, 64)`, which differs from Rust's
        // shortest form in the exponent, so a float here is reported rather
        // than silently compared against something else.
        RawValue::Float(number) => format!("float:{number:?}"),
        RawValue::Bool(flag) => flag.to_string(),
        RawValue::Text(text) => json_string(text),
        RawValue::Blob(bytes) => hex_string(bytes),
    }
}

async fn typed_nodes(db: &Database, out: &mut impl Write) -> DumpResult {
    let mut executor = db.executor();
    let mut nodes = nodes::list_nodes(&mut executor, &[]).await?;
    nodes.sort_by_key(|node| node.id);

    writeln!(out, "== typed.nodes ==")?;

    for node in &nodes {
        let parts = [
            format!("id={}", node.id),
            format!("machine_key={}", json_string(&node.machine_key.to_wire())),
            format!("node_key={}", json_string(&node.node_key.to_wire())),
            format!("disco_key={}", json_string(&node.disco_key.to_wire())),
            format!("endpoints={}", addr_ports(node.endpoints.as_deref())),
            format!("host_info={}", opt_json_string(node.host_info.as_deref())),
            format!("ipv4={}", opt_addr(node.ipv4.as_ref())),
            format!("ipv6={}", opt_addr(node.ipv6.as_ref())),
            format!(
                "last_control_address={}",
                opt_addr(node.last_control_address.as_ref())
            ),
            format!("hostname={}", json_string(&node.hostname)),
            format!("given_name={}", json_string(&node.given_name)),
            format!("user_id={}", opt_int(node.user_id)),
            format!("register_method={}", json_string(&node.register_method)),
            format!("created_by_user_id={}", opt_int(node.created_by_user_id)),
            format!("tags={}", opt_strings(node.tags.as_deref())),
            format!("auth_key_id={}", opt_int(node.auth_key_id)),
            format!("ephemeral={}", node.ephemeral),
            format!("expiry={}", opt_time(node.expiry.as_ref())),
            format!("key_expiry_disabled={}", node.key_expiry_disabled),
            format!("last_seen={}", opt_time(node.last_seen.as_ref())),
            format!(
                "approved_routes={}",
                prefixes(node.approved_routes.as_deref())
            ),
            format!(
                "auto_approved_routes={}",
                prefixes(node.auto_approved_routes.as_deref())
            ),
            // Go holds these two as a `time.Time`, never a pointer, so a NULL
            // column reads as the zero time; `raw.nodes` is what tells the two
            // apart.
            format!("created_at={}", time_or_zero(node.created_at.as_ref())),
            format!("updated_at={}", time_or_zero(node.updated_at.as_ref())),
            format!("deleted_at={}", opt_time(node.deleted_at.as_ref())),
        ];

        writeln!(out, "node {}", parts.join(" "))?;
    }

    Ok(())
}

async fn typed_users(db: &Database, out: &mut impl Write) -> DumpResult {
    let mut executor = db.executor();
    let mut users = users::list_users(&mut executor, &UserFilter::default()).await?;
    users.sort_by_key(|user| user.id);

    writeln!(out, "== typed.users ==")?;

    for user in &users {
        let parts = [
            format!("id={}", user.id),
            format!("created_at={}", time_or_zero(user.created_at.as_ref())),
            format!("updated_at={}", time_or_zero(user.updated_at.as_ref())),
            format!("deleted_at={}", opt_time(user.deleted_at.as_ref())),
            format!("name={}", json_string(&user.name)),
            format!("display_name={}", json_string(&user.display_name)),
            format!("email={}", json_string(&user.email)),
            format!(
                "provider_identifier={}",
                opt_json_string(user.provider_identifier.as_deref())
            ),
            format!("provider={}", json_string(&user.provider)),
            format!("profile_pic_url={}", json_string(&user.profile_pic_url)),
            format!("username={}", json_string(&user.username())),
            format!("display={}", json_string(&user.display())),
            format!("from_identity_provider={}", user.from_identity_provider()),
        ];

        writeln!(out, "user {}", parts.join(" "))?;
    }

    Ok(())
}

async fn typed_policy(db: &Database, out: &mut impl Write) -> DumpResult {
    writeln!(out, "== typed.policy ==")?;

    let mut executor = db.executor();
    let policy = match policy::get_policy(&mut executor).await {
        Ok(policy) => policy,
        // No policy at all is the state of a fresh database, and Go's
        // `GetPolicy` answers the same way.
        Err(DbError::PolicyNotFound) => {
            writeln!(out, "none")?;

            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };

    let parts = [
        format!("id={}", policy.id),
        format!("created_at={}", time_or_zero(policy.created_at.as_ref())),
        format!("updated_at={}", time_or_zero(policy.updated_at.as_ref())),
        format!("deleted_at={}", opt_time(policy.deleted_at.as_ref())),
        format!("data={}", json_string(&policy.data)),
    ];

    writeln!(out, "policy {}", parts.join(" "))?;

    Ok(())
}

/// Every credential row, in id order, read through the port's own decoder.
async fn all_credentials(db: &Database) -> Result<Vec<Credential>, DbError> {
    let sql = format!(
        "SELECT {} FROM credentials ORDER BY id",
        types::select_list(&types::CREDENTIAL_COLUMNS),
    );
    let rows = db.fetch_all(&sql, Args::new()).await?;

    rows.iter().map(Credential::from_row).collect()
}

fn typed_preauth_keys(credentials: &[Credential], out: &mut impl Write) -> DumpResult {
    writeln!(out, "== typed.preauthkeys ==")?;

    for credential in credentials
        .iter()
        .filter(|credential| credential.kind == CredentialKind::PreAuthKey)
    {
        let parts = [
            format!("id={}", credential.id),
            format!("prefix={}", json_string(&credential.identifier)),
            format!("hash={}", opt_hex(credential.hash.as_deref())),
            format!("user_id={}", opt_int(credential.user_id)),
            format!("description={}", json_string(&credential.description)),
            // Go's `PreAuthKey.Reusable` is a `bool`, so a NULL column reads
            // as `false`; `raw.credentials` is what tells the two apart.
            format!("reusable={}", credential.reusable.unwrap_or(false)),
            format!("ephemeral={}", credential.ephemeral),
            format!("used={}", credential.used),
            format!("tags={}", opt_strings(credential.tags.as_deref())),
            format!("created_by_token={}", credential.created_by_token),
            format!(
                "created_by_user_id={}",
                opt_int(credential.created_by_user_id)
            ),
            format!("first_used={}", opt_time(credential.first_used.as_ref())),
            format!("created_at={}", opt_time(credential.created_at.as_ref())),
            format!("expiration={}", opt_time(credential.expiration.as_ref())),
            format!("revoked={}", opt_time(credential.revoked.as_ref())),
        ];

        writeln!(out, "preauthkey {}", parts.join(" "))?;
    }

    Ok(())
}

fn typed_api_keys(credentials: &[Credential], out: &mut impl Write) -> DumpResult {
    writeln!(out, "== typed.apikeys ==")?;

    // `ListAPIKeys` leaves out the revoked ones (`hscontrol/db/api_key.go:142`).
    for credential in credentials.iter().filter(|credential| {
        credential.kind == CredentialKind::ApiKey && credential.revoked.is_none()
    }) {
        let parts = [
            format!("id={}", credential.id),
            format!("prefix={}", json_string(&credential.identifier)),
            format!("hash={}", opt_hex(credential.hash.as_deref())),
            format!("user_id={}", opt_int(credential.user_id)),
            format!("created_at={}", opt_time(credential.created_at.as_ref())),
            format!("expiration={}", opt_time(credential.expiration.as_ref())),
            format!("last_seen={}", opt_time(credential.last_seen.as_ref())),
        ];

        writeln!(out, "apikey {}", parts.join(" "))?;
    }

    Ok(())
}

fn typed_oauth_clients(credentials: &[Credential], out: &mut impl Write) -> DumpResult {
    writeln!(out, "== typed.oauthclients ==")?;

    for credential in credentials
        .iter()
        .filter(|credential| credential.kind == CredentialKind::OAuthClient)
    {
        let parts = [
            format!("id={}", credential.id),
            format!("client_id={}", json_string(&credential.identifier)),
            format!("secret_hash={}", opt_hex(credential.hash.as_deref())),
            format!("scopes={}", opt_strings(credential.scopes.as_deref())),
            format!("tags={}", opt_strings(credential.tags.as_deref())),
            format!("description={}", json_string(&credential.description)),
            format!("user_id={}", opt_int(credential.user_id)),
            format!("created_at={}", opt_time(credential.created_at.as_ref())),
            format!("revoked={}", opt_time(credential.revoked.as_ref())),
        ];

        writeln!(out, "oauthclient {}", parts.join(" "))?;
    }

    Ok(())
}

/// A string in Go's `encoding/json` form, which is what both sides print.
fn json_string(text: &str) -> String {
    // INFALLIBLE: serialising a string cannot fail; `go_json` fails only on a
    // map key that is not a string or on a value it cannot represent.
    tailcfg_rs::go_json::to_string(text).expect("a string")
}

fn opt_json_string(text: Option<&str>) -> String {
    text.map_or_else(|| "null".to_owned(), json_string)
}

fn hex_string(bytes: &[u8]) -> String {
    format!("hex:{}", hex::encode(bytes))
}

fn opt_hex(bytes: Option<&[u8]>) -> String {
    bytes.map_or_else(|| "null".to_owned(), hex_string)
}

fn opt_int(value: Option<i64>) -> String {
    value.map_or_else(|| "null".to_owned(), |value| value.to_string())
}

fn opt_addr(value: Option<&GoAddr>) -> String {
    value.map_or_else(|| "null".to_owned(), |addr| json_string(&addr.to_string()))
}

fn addr_ports(list: Option<&[GoAddrPort]>) -> String {
    list.map_or_else(
        || "null".to_owned(),
        |list| {
            let parts: Vec<String> = list
                .iter()
                .map(|item| json_string(&item.to_string()))
                .collect();
            format!("[{}]", parts.join(","))
        },
    )
}

fn prefixes(list: Option<&[GoPrefix]>) -> String {
    list.map_or_else(
        || "null".to_owned(),
        |list| {
            let parts: Vec<String> = list
                .iter()
                .map(|item| json_string(&item.to_string()))
                .collect();
            format!("[{}]", parts.join(","))
        },
    )
}

fn opt_strings(list: Option<&[String]>) -> String {
    list.map_or_else(
        || "null".to_owned(),
        |list| {
            let parts: Vec<String> = list.iter().map(|item| json_string(item)).collect();
            format!("[{}]", parts.join(","))
        },
    )
}

fn time_value(time: &GoTime) -> String {
    format!("time:{}", time.utc().format(TIME_FORMAT))
}

fn opt_time(time: Option<&GoTime>) -> String {
    time.map_or_else(|| "null".to_owned(), time_value)
}

/// A datetime Go holds as a `time.Time` rather than a pointer: a NULL column
/// is the zero time.
fn time_or_zero(time: Option<&GoTime>) -> String {
    time.map_or_else(|| ZERO_TIME.to_owned(), time_value)
}
