//! PostgreSQL, the other engine the original runs.
//!
//! The statement tests answer on SQLite with the seed the harness ships, and on
//! PostgreSQL with a database of their own: `rust/harness/goread` creates its
//! schema with the original's own migrations and copies the rows of the SQLite
//! seed into it (`tests/support/seed.rs`). Those tests then run unchanged —
//! that is what makes the PostgreSQL run worth anything.
//!
//! What is left for this file is the part only a PostgreSQL run can check: that
//! the schema really is the one the original migrated, that the tables carry
//! PostgreSQL's column types, that the seed's rows are the SQLite seed's rows,
//! and that the ids the seed copied are handed on by the sequences rather than
//! taken again.
//!
//! Every test here is skipped, with a line saying so, when
//! `HEADSCALE_TEST_POSTGRES_DSN` names no server.

mod support;

use state_rs::EngineKind;
use state_rs::db::RawValue;
use state_rs::db::{Args, credentials, ledger, nodes, users};
use state_rs::types::{CredentialKind, User};
use support::seed::{Access, postgres_dsn, seed, sqlite};

/// Whether the environment names a server, and says so when it does not: a run
/// of `cargo test` without one must read as skipped, not as passed by accident.
fn server() -> bool {
    if postgres_dsn().is_some() {
        return true;
    }

    eprintln!("skipped: HEADSCALE_TEST_POSTGRES_DSN names no PostgreSQL server");

    false
}

/// A local user, as the original's API asks for one.
fn a_user(name: &str) -> User {
    User {
        id: 0,
        created_at: None,
        updated_at: None,
        deleted_at: None,
        name: name.to_owned(),
        display_name: String::new(),
        email: String::new(),
        provider_identifier: None,
        provider: String::new(),
        profile_pic_url: String::new(),
    }
}

#[tokio::test]
async fn the_schema_is_the_one_the_original_migrated() {
    if !server() {
        return;
    }

    let db = seed("schema", Access::ReadOnly).await;
    assert_eq!(db.kind(), EngineKind::Postgres);

    // The original's schema, table for table. The port has no DDL of its own:
    // a database either carries this schema or is refused.
    let rows = db
        .fetch_all(
            "SELECT tablename FROM pg_catalog.pg_tables
             WHERE schemaname = current_schema() ORDER BY tablename",
            Args::new(),
        )
        .await
        .expect("the tables to be read");

    let tables: Vec<String> = rows
        .iter()
        .map(|row| row.text("tablename").expect("a column"))
        .collect();

    assert_eq!(
        tables,
        [
            "credentials",
            "database_versions",
            "migrations",
            "nodes",
            "policies",
            "users"
        ]
    );

    // The migration ledger is the original's: one row per migration it ran.
    let migrated = db
        .fetch_all("SELECT id FROM migrations", Args::new())
        .await
        .expect("the ledger to be read");
    assert!(
        !migrated.is_empty(),
        "the schema was not built by the original's migrations"
    );
}

#[tokio::test]
async fn the_columns_are_the_postgres_types() {
    if !server() {
        return;
    }

    let db = seed("columns", Access::ReadOnly).await;

    for (table, column, want) in [
        ("credentials", "hash", "bytea"),
        ("credentials", "used", "boolean"),
        ("credentials", "tags", "text"),
        ("nodes", "created_at", "timestamp with time zone"),
        ("nodes", "expiry", "timestamp with time zone"),
        ("nodes", "ipv4", "text"),
        ("nodes", "host_info", "text"),
        ("users", "created_at", "timestamp with time zone"),
    ] {
        let rows = db
            .fetch_all(
                "SELECT data_type FROM information_schema.columns
                 WHERE table_schema = current_schema()
                   AND table_name = ? AND column_name = ?",
                Args::new().text(table).text(column),
            )
            .await
            .expect("the column to be read");

        assert_eq!(rows.len(), 1, "{table}.{column} is in the schema");
        assert_eq!(
            rows[0].text("data_type").expect("a column"),
            want,
            "{table}.{column}"
        );
    }

    // And the driver hands those types to the port: a hash is bytes, a flag is
    // a boolean.
    let rows = db
        .fetch_all(
            "SELECT hash, used, reusable FROM credentials WHERE id = ?",
            Args::new().int(1),
        )
        .await
        .expect("the credential to be read");

    match rows[0].raw("hash").expect("a column") {
        RawValue::Blob(hash) => assert!(hash.starts_with(b"$sha256$"), "the original's form"),
        other => panic!("credentials.hash of a PostgreSQL row is {other:?}"),
    }
    assert_eq!(
        rows[0].raw("used").expect("a column"),
        RawValue::Bool(false)
    );
    assert_eq!(
        rows[0].raw("reusable").expect("a column"),
        RawValue::Bool(false)
    );
}

#[tokio::test]
async fn the_rows_are_the_rows_of_the_sqlite_seed() {
    if !server() {
        return;
    }

    // The two engines side by side, read through the port's own decoding: the
    // same values, whichever engine holds them. Everything the other tests
    // assert about a row of the seed rests on this.
    let on_postgres = seed("same-rows", Access::ReadOnly).await;
    let on_sqlite = sqlite("same-rows", Access::ReadOnly).await;
    assert_eq!(on_postgres.kind(), EngineKind::Postgres);
    assert_eq!(on_sqlite.kind(), EngineKind::Sqlite);

    let mut postgres = on_postgres.executor();
    let mut sqlite = on_sqlite.executor();

    let from_postgres = nodes::list_nodes(&mut postgres, &[])
        .await
        .expect("the nodes of PostgreSQL to be read");
    let from_sqlite = nodes::list_nodes(&mut sqlite, &[])
        .await
        .expect("the nodes of SQLite to be read");
    assert_eq!(from_postgres.len(), 1);
    assert_eq!(from_postgres, from_sqlite);

    let from_postgres = users::list_users(&mut postgres, &users::UserFilter::default())
        .await
        .expect("the users of PostgreSQL to be read");
    let from_sqlite = users::list_users(&mut sqlite, &users::UserFilter::default())
        .await
        .expect("the users of SQLite to be read");
    assert_eq!(from_postgres.len(), 2);
    assert_eq!(from_postgres, from_sqlite);

    for kind in [CredentialKind::PreAuthKey, CredentialKind::ApiKey] {
        let from_postgres = credentials::list_credentials(&mut postgres, kind)
            .await
            .expect("the credentials of PostgreSQL to be read");
        let from_sqlite = credentials::list_credentials(&mut sqlite, kind)
            .await
            .expect("the credentials of SQLite to be read");
        assert_eq!(from_postgres, from_sqlite, "{kind:?}");
    }
}

#[tokio::test]
async fn the_version_row_is_the_release_that_wrote_the_seed() {
    if !server() {
        return;
    }

    // `database_versions` records the release that last opened the database,
    // and the original's server reads it before it serves (it refuses a
    // database another minor version left behind). The row is copied with the
    // other rows, so a seed built here answers the same check the SQLite seed
    // does — and a build whose version is a development one makes that check a
    // no-op, which is what this asserts is not the case.
    let on_postgres = seed("version", Access::ReadOnly).await;
    let on_sqlite = sqlite("version", Access::ReadOnly).await;

    let stored = ledger::database_version(&on_postgres)
        .await
        .expect("the version of the PostgreSQL seed to be read");
    assert_eq!(
        stored,
        ledger::database_version(&on_sqlite)
            .await
            .expect("the version of the SQLite seed to be read"),
        "the two engines hold the same version row"
    );

    let stored = stored.expect("the seed carries the version row of the release that wrote it");
    assert!(
        !ledger::is_dev(&stored),
        "{stored} is a development version: the check would be skipped"
    );

    // The port's own schema and version check, against the version the seed
    // says last opened it: the migrations of the original's schema, and the
    // same minor version.
    ledger::check_schema(&on_postgres, &stored)
        .await
        .expect("the port to accept the schema and the version of the PostgreSQL seed");
}

#[tokio::test]
async fn the_ids_of_the_seed_are_not_handed_out_again() {
    if !server() {
        return;
    }

    // The rows were copied with the ids the original gave them, so the
    // sequences have to be moved past them: the next user is the third, and the
    // next credential the fourth. A sequence left where it started would hand
    // out id 1 again and the insert would collide with the seed.
    let db = seed("sequence", Access::ReadWrite).await;
    let mut ex = db.executor();

    let id = users::create_user(&mut ex, &a_user("carol"))
        .await
        .expect("the user to be created");
    assert_eq!(id, 3, "the seed holds the first two users");

    let (_, client) = credentials::create_oauth_client(
        &mut ex,
        &["auth_keys".to_owned()],
        &["tag:ci".to_owned()],
        "made by the port",
        Some(id),
    )
    .await
    .expect("the client to be made");
    assert_eq!(
        client.id, 4,
        "the seed holds three credentials: two pre-auth keys and an API key"
    );
}
