//! The version rules of the original, case for case.
//!
//! `hscontrol/db/versioncheck_test.go` is the original's own table of what
//! `checkVersionUpgradePath` and `checkMinimumMigration` answer. This file asks
//! this crate's ledger the same questions on a seed database of its own, so
//! every decision, and the sentence an operator reads when it refuses, is the
//! original's — on SQLite, or on PostgreSQL when `HEADSCALE_TEST_POSTGRES_DSN`
//! names a server (`tests/support/seed.rs`).
//!
//! The Go table reaches its rule through a copy of it that takes the version as
//! an argument; this crate's rules already take it, so the cases run against the
//! functions a server calls rather than against a second copy.

mod support;

use state_rs::Database;
use state_rs::db::{Args, ledger};
use support::seed::{Access, seed};

/// One question for a version rule: what the ledger holds, what runs, and what
/// must come back.
struct Case {
    /// The version in `database_versions`, or `None` for a database that has no
    /// row.
    stored: Option<&'static str>,
    /// The running build's version.
    current: &'static str,
    /// A piece of the original's refusal, or `None` when the rule must allow it.
    refuses: Option<&'static str>,
}

/// The rule a case asks.
#[derive(Clone, Copy)]
enum Rule {
    /// `checkVersionUpgradePath`, what a server applies as it starts.
    UpgradePath,
    /// `checkVersion`, what opening a database as it is applies.
    AsIs,
}

/// Puts a version in the ledger, or takes the row away when the case has none.
async fn store(db: &Database, version: Option<&str>) {
    let Some(version) = version else {
        db.execute("DELETE FROM database_versions", Args::new())
            .await
            .expect("the version row to be taken away");
        return;
    };

    let written = db
        .execute(
            "UPDATE database_versions SET version = ? WHERE id = 1",
            Args::new().text(version),
        )
        .await
        .expect("the stored version to be written");

    if written == 0 {
        db.execute(
            "INSERT INTO database_versions (id, version, updated_at) \
             VALUES (1, ?, CURRENT_TIMESTAMP)",
            Args::new().text(version),
        )
        .await
        .expect("the version row to be created");
    }
}

/// Asks one case and holds the answer to the original's.
async fn ask(db: &Database, rule: Rule, case: &Case) {
    store(db, case.stored).await;

    let answer = match rule {
        Rule::UpgradePath => ledger::check_version_upgrade_path(db, case.current).await,
        Rule::AsIs => ledger::check_version(db, case.current).await,
    };

    match (answer, case.refuses) {
        (Ok(()), None) => {}
        (Ok(()), Some(words)) => panic!(
            "{} allowed over {:?}, the original refuses it with {words:?}",
            case.current, case.stored
        ),
        (Err(error), None) => panic!("{} refused over {:?}: {error}", case.current, case.stored),
        (Err(error), Some(words)) => {
            let sentence = error.to_string();
            assert!(
                sentence.contains(words),
                "{:?} over {:?} does not say {words:?}: {sentence}",
                case.current,
                case.stored
            );
        }
    }
}

/// `TestCheckVersionUpgradePathDirect`: one minor version at a time, never a
/// major change, never a downgrade.
#[tokio::test]
#[allow(clippy::too_many_lines)] // the table is the original's, one case per line
async fn the_upgrade_path_decides_like_the_original() {
    const CASES: &[Case] = &[
        // A database no version has been stored in yet.
        Case {
            stored: None,
            current: "v0.28.0",
            refuses: None,
        },
        // The previous run was an unversioned build.
        Case {
            stored: Some("dev"),
            current: "v0.28.0",
            refuses: None,
        },
        Case {
            stored: Some("(devel)"),
            current: "v0.28.0",
            refuses: None,
        },
        // A development build that starts on a versioned database.
        Case {
            stored: Some("v0.28.0"),
            current: "dev",
            refuses: None,
        },
        // The same version, and patches either way.
        Case {
            stored: Some("v0.27.0"),
            current: "v0.27.0",
            refuses: None,
        },
        Case {
            stored: Some("v0.27.0"),
            current: "v0.27.3",
            refuses: None,
        },
        Case {
            stored: Some("v0.27.3"),
            current: "v0.27.0",
            refuses: None,
        },
        // One minor version up, with whatever patches.
        Case {
            stored: Some("v0.27.0"),
            current: "v0.28.0",
            refuses: None,
        },
        Case {
            stored: Some("v0.27.3"),
            current: "v0.28.1",
            refuses: None,
        },
        Case {
            stored: Some("v0.27.0"),
            current: "v0.28.0-beta.1",
            refuses: None,
        },
        // More than one minor version up.
        Case {
            stored: Some("v0.25.0"),
            current: "v0.27.0",
            refuses: Some("latest v0.26.x"),
        },
        Case {
            stored: Some("v0.25.0"),
            current: "v0.28.0",
            refuses: Some("latest v0.26.x"),
        },
        Case {
            stored: Some("v0.25.0"),
            current: "v0.27.0-rc1",
            refuses: Some("latest v0.26.x"),
        },
        // Any minor version down.
        Case {
            stored: Some("v0.28.0"),
            current: "v0.27.0",
            refuses: Some("downgrading"),
        },
        Case {
            stored: Some("v0.28.0"),
            current: "v0.25.0",
            refuses: Some("downgrading"),
        },
        // A major change, either way.
        Case {
            stored: Some("v0.28.0"),
            current: "v1.0.0",
            refuses: Some("major version"),
        },
        Case {
            stored: Some("v1.0.0"),
            current: "v0.28.0",
            refuses: Some("major version"),
        },
    ];

    let db = seed("ledger-upgrade", Access::ReadWrite).await;

    for case in CASES {
        ask(&db, Rule::UpgradePath, case).await;
    }
}

/// `TestCheckVersionUpgradePath_StoredPseudoVersion`: a main-sha build's
/// pseudo-version parses as v0.0.0, and a real release must still start on it.
#[tokio::test]
async fn a_stored_pseudo_version_is_not_a_baseline() {
    const CASES: &[Case] = &[
        Case {
            stored: Some("v0.0.0-20260520093041-e4e742c776ee"),
            current: "v0.29.0-beta.1",
            refuses: None,
        },
        Case {
            stored: Some("v0.29.0-beta.1.0.20260520093041-e4e742c776ee"),
            current: "v0.29.0",
            refuses: None,
        },
        Case {
            stored: Some("v0.28.1-0.20260520093041-e4e742c776ee"),
            current: "v0.29.0",
            refuses: None,
        },
    ];

    let db = seed("ledger-pseudo", Access::ReadWrite).await;

    for case in CASES {
        ask(&db, Rule::UpgradePath, case).await;
    }

    // And a pseudo-version that runs is a development build: it asks nothing of
    // what it finds, so the next real release still upgrades from the release
    // the ledger holds.
    ask(
        &db,
        Rule::UpgradePath,
        &Case {
            stored: Some("v0.28.0"),
            current: "v0.0.0-20260522092201-58a85b68b3d9",
            refuses: None,
        },
    )
    .await;

    assert_eq!(
        ledger::database_version(&db).await.expect("the ledger"),
        Some(String::from("v0.28.0")),
        "the check must not rewrite the stored release"
    );
}

/// Replaces the migration ledger's ids with exactly these.
async fn migrations(db: &Database, ids: &[&str]) {
    db.execute("DELETE FROM migrations", Args::new())
        .await
        .expect("the migration ledger to be cleared");

    for id in ids {
        db.execute(
            "INSERT INTO migrations (id) VALUES (?)",
            Args::new().text(*id),
        )
        .await
        .expect("a migration id to be written");
    }
}

/// Adds or removes the table of a release before v0.23.0.
async fn machines(db: &Database, present: bool) {
    let statement = if present {
        "CREATE TABLE machines (id varchar(255) PRIMARY KEY)"
    } else {
        "DROP TABLE machines"
    };

    db.execute(statement, Args::new())
        .await
        .expect("the machines table to change");
}

/// `TestCheckMinimumMigration`: the ledger's migration ids are what tell a
/// supported database from one that predates v0.29.0.
#[tokio::test]
#[allow(clippy::too_many_lines)] // the table is the original's, one case per line
async fn the_minimum_migration_decides_like_the_original() {
    let db = seed("ledger-minimum", Access::ReadWrite).await;

    // An empty ledger is still a fresh database: InitSchema is not atomic, so a
    // crashed first start leaves core tables beside no recorded migration.
    migrations(&db, &[]).await;
    assert!(
        ledger::check_minimum_migration(&db).await.is_ok(),
        "an empty ledger is fresh"
    );

    for (name, ids) in [
        (
            "the release that added the check",
            &["SCHEMA_INIT", "202605221435-clear-zero-time-node-expiry"][..],
        ),
        (
            "a database this release created",
            &["SCHEMA_INIT", "202606181200-recover-null-tags-node-user-id"][..],
        ),
        (
            "a 0.28 database",
            &["SCHEMA_INIT", "202601121700-migrate-hostinfo-request-tags"][..],
        ),
    ] {
        migrations(&db, ids).await;

        let answer = ledger::check_minimum_migration(&db).await;

        if name == "a 0.28 database" {
            let error = answer.expect_err("a 0.28 ledger predates the minimum");
            assert!(
                error
                    .to_string()
                    .contains("database predates the minimum supported version"),
                "{name}: {error}"
            );
        } else {
            answer.unwrap_or_else(|error| panic!("{name} is supported: {error}"));
        }
    }

    // A release before v0.23.0 is refused for its table, whether or not its
    // ledger was stamped.
    for ids in [
        &[][..],
        &["SCHEMA_INIT", "202605221435-clear-zero-time-node-expiry"][..],
    ] {
        migrations(&db, ids).await;
        machines(&db, true).await;

        let error = ledger::check_minimum_migration(&db)
            .await
            .expect_err("a machines table is a release before v0.23.0");
        assert!(error.to_string().contains("machines table"), "{error}");

        machines(&db, false).await;
    }

    // No migrations table at all: nothing recorded, nothing to refuse.
    db.execute("DROP TABLE migrations", Args::new())
        .await
        .expect("the migration ledger to be dropped");
    assert!(
        ledger::check_minimum_migration(&db).await.is_ok(),
        "no ledger is a fresh database"
    );
}

/// `checkVersion`: opening a database as it is takes one minor version only.
#[tokio::test]
async fn the_as_is_rule_takes_one_minor_version() {
    const CASES: &[Case] = &[
        Case {
            stored: Some("v0.29.1"),
            current: "v0.29.1",
            refuses: None,
        },
        Case {
            stored: Some("v0.29.1"),
            current: "v0.29.0",
            refuses: None,
        },
        Case {
            stored: None,
            current: "v0.29.5",
            refuses: None,
        },
        Case {
            stored: Some("dev"),
            current: "v0.30.0",
            refuses: None,
        },
        Case {
            stored: Some("v0.29.1"),
            current: "v0.30.0",
            refuses: Some("v0.29.1"),
        },
        Case {
            stored: Some("v0.29.1"),
            current: "v0.28.9",
            refuses: Some("v0.29.1"),
        },
    ];

    let db = seed("ledger-asis", Access::ReadWrite).await;

    for case in CASES {
        ask(&db, Rule::AsIs, case).await;
    }
}
