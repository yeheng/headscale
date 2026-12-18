//! The node statements against the original's own database.
//!
//! The harness ships a database the original wrote
//! (`rust/harness/seed/db.sqlite`). These tests read it as it is — a seed of
//! their own, so the original is never touched — and write to a second one, so
//! the round trip of an insert, an update and a delete is proved against the
//! schema the original uses. `tests/support/seed.rs` answers the same seed on
//! SQLite and on PostgreSQL.

mod support;

use state_rs::codec::GoAddr;
use state_rs::db::nodes;
use state_rs::types::Node;
use state_rs::{Database, DbError, GoTime};
use support::seed::{Access, seed};

/// A datetime, as the text of the seed's SQLite column spells it.
fn a_time(text: &str) -> GoTime {
    GoTime::parse(text).expect("a datetime")
}

/// The seed's node, as the original wrote it.
async fn seed_node(db: &Database) -> Node {
    let mut ex = db.executor();

    let all = nodes::list_nodes(&mut ex, &[])
        .await
        .expect("the nodes to be read");
    all.into_iter().next().expect("the seed to hold a node")
}

/// A second node, built from the seed's, with its own keys and name.
fn another_node(seed: &Node, hostname: &str) -> Node {
    let mut node = seed.clone();
    node.id = 0;
    node.hostname = String::from(hostname);
    node.given_name = String::from(hostname);
    node.machine_key.0 = [0x11; 32];
    node.node_key.0 = [0x22; 32];
    node.disco_key.0 = [0x33; 32];
    node.host_info = Some(format!(r#"{{"Hostname":"{hostname}"}}"#));
    node.endpoints = None;
    node.approved_routes = None;
    node.auto_approved_routes = None;
    node.tags = None;
    node.auth_key_id = None;
    node.last_control_address = None;
    node.last_seen = None;
    node.expiry = None;
    node.ephemeral = false;
    node.key_expiry_disabled = false;
    // GORM sets these itself for a new row, so the port does too.
    node.created_at = None;
    node.updated_at = None;

    node
}

#[tokio::test]
async fn the_seed_holds_the_node_the_original_wrote() {
    let db = seed("read", Access::ReadOnly).await;
    let mut ex = db.executor();

    // An empty id list reads every node: the seed holds one, `fake-1`,
    // registered to alice (user 1) with the CLI.
    let all = nodes::list_nodes(&mut ex, &[])
        .await
        .expect("the nodes to be read");
    assert_eq!(all.len(), 1);

    let node = &all[0];
    assert_eq!(node.id, 1);
    assert_eq!(node.hostname, "fake-1");
    assert_eq!(node.given_name, "fake-1");
    assert_eq!(node.user_id, Some(1));
    assert_eq!(node.created_by_user_id, Some(1));
    assert_eq!(node.register_method, "cli");
    assert_eq!(
        node.ipv4.as_ref().map(ToString::to_string).as_deref(),
        Some("100.64.0.1")
    );
    assert_eq!(
        node.ipv6.as_ref().map(ToString::to_string).as_deref(),
        Some("fd7a:115c:a1e0::1")
    );
    assert!(node.last_control_address.is_none());
    assert!(node.tags.is_none());
    assert!(!node.is_tagged());
    assert!(!node.ephemeral);
    assert!(node.expiry.is_none());
    assert_eq!(
        node.host_info.as_deref(),
        Some(r#"{"Hostname":"fake-1","RoutableIPs":["10.0.0.0/8","192.168.0.0/24"]}"#)
    );
    // The instants the original wrote, to the microsecond. The text its SQLite
    // driver wrote carries the writer's offset, and PostgreSQL holds the same
    // instant without one, so the instant is what is compared.
    assert_eq!(
        node.created_at.as_ref(),
        Some(&a_time("2026-12-04 11:49:03.370821+08:00"))
    );
    assert_eq!(
        node.last_seen.as_ref(),
        Some(&a_time("2026-12-04 11:49:03.370705+08:00"))
    );
    // The column is in the schema but the original never writes it.
    assert!(node.deleted_at.is_none());
}

#[tokio::test]
async fn the_seed_is_read_by_id_by_key_and_by_user() {
    let db = seed("lookups", Access::ReadOnly).await;
    let mut ex = db.executor();

    let seed = seed_node(&db).await;

    // By id.
    let by_id = nodes::get_node_by_id(&mut ex, seed.id)
        .await
        .expect("the node to be found");
    assert_eq!(by_id, seed);

    // A node that is not there is a plain "record not found", as in the
    // original, which does not translate the miss.
    let missing = nodes::get_node_by_id(&mut ex, 404)
        .await
        .expect_err("the node to be missing");
    assert_eq!(missing, DbError::RecordNotFound);

    // By node key.
    let by_key = nodes::get_node_by_node_key(&mut ex, &seed.node_key)
        .await
        .expect("the node to be found");
    assert_eq!(by_key, seed);

    // By machine key.
    let by_machine_key = nodes::find_node_by_machine_key(&mut ex, &seed.machine_key)
        .await
        .expect("the node to be found");
    assert_eq!(by_machine_key, Some(seed.clone()));

    // A machine key nobody has.
    let mut unknown = seed.machine_key;
    unknown.0 = [0x5a; 32];
    assert_eq!(
        nodes::find_node_by_machine_key(&mut ex, &unknown)
            .await
            .expect("the lookup to answer"),
        None
    );

    // By user and hostname.
    let by_user = nodes::get_node_by_user_and_hostname(&mut ex, 1, "fake-1")
        .await
        .expect("the node to be found");
    assert_eq!(by_user, seed);

    // The original translates this miss to "node not found".
    let missing = nodes::get_node_by_user_and_hostname(&mut ex, 1, "nope")
        .await
        .expect_err("the node to be missing");
    assert_eq!(missing, DbError::NodeNotFound);

    // The nodes alice owns: the seed holds one.
    let owned = nodes::list_nodes_by_user(&mut ex, 1)
        .await
        .expect("the nodes to be read");
    assert_eq!(owned.len(), 1);
    assert_eq!(owned[0], seed);

    // Bob owns none.
    let owned = nodes::list_nodes_by_user(&mut ex, 2)
        .await
        .expect("the nodes to be read");
    assert_eq!(owned.len(), 0);

    // The seed's node has no pre-auth key, so the ephemeral read — which
    // joins the credential — does not return it.
    let ephemeral = nodes::list_ephemeral_nodes(&mut ex)
        .await
        .expect("the nodes to be read");
    assert_eq!(ephemeral.len(), 0);
}

#[tokio::test]
async fn a_node_is_written_and_read_back() {
    let db = seed("write", Access::ReadWrite).await;
    let mut ex = db.executor();

    let seed = seed_node(&db).await;
    let node = another_node(&seed, "inserted-1");

    let id = nodes::insert_node(&mut ex, &node)
        .await
        .expect("the node to be written");
    assert!(id > seed.id);

    let written = nodes::get_node_by_id(&mut ex, id)
        .await
        .expect("the node to be read back");
    assert_eq!(written.id, id);
    assert_eq!(written.hostname, "inserted-1");
    assert_eq!(written.given_name, "inserted-1");
    assert_eq!(written.user_id, Some(1));
    assert_eq!(written.register_method, "cli");
    assert_eq!(written.node_key, node.node_key);
    assert_eq!(written.machine_key, node.machine_key);
    assert_eq!(
        written.ipv4.as_ref().map(ToString::to_string).as_deref(),
        Some("100.64.0.1")
    );
    // The port sets the timestamps gorm sets.
    assert!(written.created_at.is_some());
    assert!(written.updated_at.is_some());

    // The update writes the columns of the original's list: `auth_key_id` is
    // not one of them, so the value the caller carries is not written back.
    let mut updated = written.clone();
    updated.given_name = "inserted-1-renamed".to_owned();
    updated.auth_key_id = Some(2);
    updated.updated_at = Some(GoTime::now_local());

    let affected = nodes::update_node(&mut ex, &updated)
        .await
        .expect("the node to be written");
    assert_eq!(affected, 1);

    let after_update = nodes::get_node_by_id(&mut ex, id)
        .await
        .expect("the node to be read back");
    assert_eq!(after_update.given_name, "inserted-1-renamed");
    assert_eq!(after_update.auth_key_id, None);
}

#[tokio::test]
async fn the_single_column_writes_land() {
    let db = seed("columns", Access::ReadWrite).await;
    let mut ex = db.executor();

    let seed = seed_node(&db).await;
    let node = another_node(&seed, "written-1");
    let id = nodes::insert_node(&mut ex, &node)
        .await
        .expect("the node to be written");

    let last_seen = GoTime::now_local();
    assert_eq!(
        nodes::set_last_seen(&mut ex, id, &last_seen)
            .await
            .expect("the node to be written"),
        1
    );
    let expiry = GoTime::now_local();
    assert_eq!(
        nodes::set_expiry(&mut ex, id, Some(&expiry))
            .await
            .expect("the node to be written"),
        1
    );

    let mut new_node_key = node.node_key;
    new_node_key.0 = [0x44; 32];
    assert_eq!(
        nodes::set_node_key(&mut ex, id, &new_node_key)
            .await
            .expect("the node to be written"),
        1
    );

    let mut new_machine_key = node.machine_key;
    new_machine_key.0 = [0x55; 32];
    assert_eq!(
        nodes::set_machine_key(&mut ex, id, &new_machine_key)
            .await
            .expect("the node to be written"),
        1
    );

    let address = GoAddr::parse("100.64.0.2").expect("an address");
    assert_eq!(
        nodes::set_last_control_address(&mut ex, id, &address)
            .await
            .expect("the node to be written"),
        1
    );

    let after_writes = nodes::get_node_by_id(&mut ex, id)
        .await
        .expect("the node to be read back");
    assert_eq!(after_writes.last_seen.as_ref(), Some(&last_seen));
    assert_eq!(after_writes.expiry.as_ref(), Some(&expiry));
    assert_eq!(after_writes.node_key, new_node_key);
    assert_eq!(after_writes.machine_key, new_machine_key);
    assert_eq!(after_writes.last_control_address.as_ref(), Some(&address));

    // Clearing the expiry writes NULL, as the original's nil does.
    assert_eq!(
        nodes::set_expiry(&mut ex, id, None)
            .await
            .expect("the node to be written"),
        1
    );
    let cleared = nodes::get_node_by_id(&mut ex, id)
        .await
        .expect("the node to be read back");
    assert!(cleared.expiry.is_none());
}

#[tokio::test]
async fn the_peers_are_read_and_the_node_is_deleted() {
    let db = seed("peers", Access::ReadWrite).await;
    let mut ex = db.executor();

    let seed = seed_node(&db).await;
    let node = another_node(&seed, "peer-1");
    let id = nodes::insert_node(&mut ex, &node)
        .await
        .expect("the node to be written");

    // The peers: the seed's node and this one.
    let peers = nodes::list_peers(&mut ex, seed.id, &[])
        .await
        .expect("the peers to be read");
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].id, id);

    let peers = nodes::list_peers(&mut ex, seed.id, &[id])
        .await
        .expect("the peers to be read");
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].id, id);

    // A peer list that names nobody.
    let peers = nodes::list_peers(&mut ex, seed.id, &[404])
        .await
        .expect("the peers to be read");
    assert_eq!(peers.len(), 0);

    // The peers are sorted by id, as the original sorts them in Go. The node
    // itself is never its own peer, even when the peer list names it.
    let peers = nodes::list_peers(&mut ex, seed.id, &[id, seed.id])
        .await
        .expect("the peers to be read");
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].id, id);

    // The delete is a hard delete: the row is gone.
    nodes::delete_node(&mut ex, id)
        .await
        .expect("the node to be deleted");
    let gone = nodes::get_node_by_id(&mut ex, id)
        .await
        .expect_err("the node to be gone");
    assert_eq!(gone, DbError::RecordNotFound);

    // Deleting it again is the original's "node not found".
    let missing = nodes::delete_node(&mut ex, id)
        .await
        .expect_err("the node to be gone");
    assert_eq!(missing, DbError::NodeNotFound);
}

#[tokio::test]
async fn an_ephemeral_node_is_only_returned_with_its_credential() {
    let db = seed("ephemeral", Access::ReadWrite).await;
    let mut ex = db.executor();

    let seed = seed_node(&db).await;

    // An ephemeral node without a pre-auth key: the original's join does not
    // return it.
    let mut without_key = another_node(&seed, "ephemeral-without-key");
    without_key.ephemeral = true;
    let without_key_id = nodes::insert_node(&mut ex, &without_key)
        .await
        .expect("the node to be written");

    // An ephemeral node with one: the credential 1 of the seed is a pre-auth
    // key of alice.
    let mut with_key = another_node(&seed, "ephemeral-with-key");
    with_key.ephemeral = true;
    with_key.auth_key_id = Some(1);
    let with_key_id = nodes::insert_node(&mut ex, &with_key)
        .await
        .expect("the node to be written");

    let ephemeral = nodes::list_ephemeral_nodes(&mut ex)
        .await
        .expect("the nodes to be read");
    assert_eq!(ephemeral.len(), 1);
    assert_eq!(ephemeral[0].id, with_key_id);

    let _ = without_key_id;
}
