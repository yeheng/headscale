//! The seed database, on either engine.
//!
//! `rust/harness/seed/db.sqlite` is a database the original itself wrote: two
//! users, one registered node, one pre-auth key with tags, one API key and the
//! migration ledger of the release it was made by. Every test works on a seed
//! of its own, so a write never reaches the file the harness ships.
//!
//! # PostgreSQL
//!
//! When `HEADSCALE_TEST_POSTGRES_DSN` names a PostgreSQL server, a seed is a
//! database of its own on it: `rust/harness/goread -seed` creates the schema
//! with the original's own migrations and copies the rows of the SQLite seed
//! into it, so a test asserts the values the original wrote on either engine.
//! The database is dropped when the test ends, thrown or not.
//!
//! The DSN names the server, not a database a test works in: its own database is
//! only the one the test databases are created from, and nothing is written to
//! it.
//!
//! # What an engine still decides
//!
//! A datetime is text on SQLite and a `timestamptz` on PostgreSQL, so the text a
//! column holds is not the same on the two: the seed's `+08:00` is the offset the
//! original's own machine had. An assertion about a datetime therefore compares
//! the instant (`GoTime::utc()`), never the text.
//!
//! This module is shared by the test files and each of them uses only part of
//! it, so an item nothing uses yet is not a finding here.
#![allow(dead_code)]

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

use state_rs::db::Args;
use state_rs::{Database, EngineKind, PostgresPool, SqliteMode};

/// The variable that turns the seed tests to PostgreSQL: the DSN of a server
/// the tests may create databases on.
pub const POSTGRES_DSN: &str = "HEADSCALE_TEST_POSTGRES_DSN";

/// The variable that names a `goread` binary to use instead of building one.
const GOREAD_BIN: &str = "HEADSCALE_TEST_GOREAD";

/// The pool of a test: one connection, so a test that pins a session setting
/// keeps it.
const POOL: PostgresPool = PostgresPool {
    max_open: 1,
    max_idle: 1,
    idle_secs: 60,
};

/// Whether a test only reads its seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// A reader: a write is refused by the engine.
    ReadOnly,
    /// A writer: the seed is the test's to change.
    ReadWrite,
}

/// A seed a test works on, as the database itself.
///
/// It is a [`Database`] in every way a test cares about, and it is dropped when
/// the test ends: a copy of the seed file is deleted, a PostgreSQL database of
/// the test's own is dropped.
#[derive(Debug)]
pub struct SeedDb {
    db: Option<Database>,
    cleanup: Option<Cleanup>,
}

/// What the test leaves behind.
#[derive(Debug)]
enum Cleanup {
    /// A copy of the SQLite seed in the temporary directory.
    File(PathBuf),
    /// A database on the PostgreSQL server the test was given.
    Postgres {
        /// The DSN of the server, as the test was given it.
        dsn: String,
        /// The database the test worked in.
        database: String,
    },
}

impl Deref for SeedDb {
    type Target = Database;

    fn deref(&self) -> &Database {
        self.db.as_ref().expect("the seed database to be open")
    }
}

impl SeedDb {
    /// The engine the seed runs on.
    #[must_use]
    pub fn kind(&self) -> EngineKind {
        self.deref().kind()
    }
}

impl Drop for SeedDb {
    fn drop(&mut self) {
        let (Some(db), Some(cleanup)) = (self.db.take(), self.cleanup.take()) else {
            return;
        };

        match cleanup {
            Cleanup::File(path) => {
                drop(db);
                let _ = std::fs::remove_file(path);
            }
            Cleanup::Postgres { dsn, database } => {
                // The seed's own pool cannot be closed here: closing it waits
                // for connections whose tasks belong to the test's runtime, and
                // that runtime is this drop's own thread. `DROP DATABASE … WITH
                // (FORCE)` ends them from the server's side instead, so the
                // cleanup needs a thread — and a runtime — of its own.
                drop(db);

                let _ = std::thread::spawn(move || {
                    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    else {
                        return;
                    };

                    runtime.block_on(drop_database(&dsn, &database));
                })
                .join();
            }
        }
    }
}

/// The DSN the tests may create databases with, when the environment names one.
#[must_use]
pub fn postgres_dsn() -> Option<String> {
    std::env::var(POSTGRES_DSN)
        .ok()
        .filter(|dsn| !dsn.is_empty())
}

/// A seed for one test, on the engine the environment asks for.
///
/// # Panics
///
/// When the seed cannot be made: a copy that does not open, a database the
/// server refuses to create, a `goread -seed` that fails. A seed that cannot be
/// made is an environment the test cannot run in, never a test's own finding.
pub async fn seed(name: &str, access: Access) -> SeedDb {
    match postgres_dsn() {
        Some(dsn) => postgres_seed(&dsn, name, access).await,
        None => sqlite(name, access).await,
    }
}

/// A copy of the seed file, on the engine the file itself is.
///
/// [`seed`] answers this unless the environment names a PostgreSQL server; a
/// test that compares the two engines asks for it by name.
///
/// # Panics
///
/// When the seed file cannot be copied or the copy cannot be opened.
pub async fn sqlite(name: &str, access: Access) -> SeedDb {
    let path = std::env::temp_dir().join(format!(
        "state-rs-{}-{name}-{}.sqlite",
        std::process::id(),
        next()
    ));

    std::fs::copy(harness("seed/db.sqlite"), &path).expect("the seed to be copied");

    let db = Database::open_sqlite(
        &path,
        SqliteMode::AsIs {
            read_only: access == Access::ReadOnly,
        },
    )
    .await
    .expect("the copy of the seed to open");

    SeedDb {
        db: Some(db),
        cleanup: Some(Cleanup::File(path)),
    }
}

/// A database of the test's own on the PostgreSQL server, seeded by the
/// original.
async fn postgres_seed(dsn: &str, name: &str, access: Access) -> SeedDb {
    let database = database_name(name);

    let admin = Database::open_postgres(dsn, POOL, false)
        .await
        .unwrap_or_else(|error| panic!("opening the PostgreSQL server: {error}"));

    admin
        .execute(&format!(r#"CREATE DATABASE "{database}""#), Args::new())
        .await
        .unwrap_or_else(|error| panic!("creating the database {database}: {error}"));
    admin.close().await;

    let clone = dsn_for(dsn, &database);

    // Opened before the seed is written, so that a seed that fails takes the
    // database it was writing into with it.
    let db = Database::open_postgres(&clone, POOL, access == Access::ReadOnly)
        .await
        .unwrap_or_else(|error| panic!("opening the database {database}: {error}"));

    let seed = SeedDb {
        db: Some(db),
        cleanup: Some(Cleanup::Postgres {
            dsn: dsn.to_owned(),
            database: database.clone(),
        }),
    };

    if let Err(error) = write_seed(&clone) {
        panic!("seeding the database {database}: {error}");
    }

    seed
}

/// Creates the schema of `dsn` with the original's migrations and copies the
/// seed's rows into it.
fn write_seed(dsn: &str) -> Result<(), String> {
    let goread = goread_binary();
    let sqlite = harness("seed/db.sqlite");

    let output = Command::new(goread)
        .arg("-postgres")
        .arg(dsn)
        .arg("-seed")
        .arg(&sqlite)
        .output()
        .map_err(|error| format!("running {}: {error}", goread.display()))?;

    if !output.status.success() {
        return Err(format!(
            "{} -seed: {}",
            goread.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    Ok(())
}

/// The `goread` of the harness: the one an environment names, or one built from
/// `rust/harness/goread` once per test binary.
fn goread_binary() -> &'static Path {
    static GOREAD: OnceLock<PathBuf> = OnceLock::new();

    GOREAD.get_or_init(|| {
        if let Some(named) = std::env::var_os(GOREAD_BIN) {
            let named = PathBuf::from(named);
            assert!(
                named.is_file(),
                "{GOREAD_BIN} names {}, which is not a file",
                named.display()
            );

            return named;
        }

        let source = harness("goread");
        let binary = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("goread");

        // The harness builds it the same way: the module cache is what the
        // repository's own builds use, and no network is assumed.
        let output = Command::new("go")
            .arg("build")
            .arg("-o")
            .arg(&binary)
            .arg(".")
            .current_dir(&source)
            .env("GOFLAGS", "-mod=mod")
            .env("GOPROXY", "off")
            .output()
            .unwrap_or_else(|error| {
                panic!(
                    "running go build in {}: {error}; set {GOREAD_BIN} to a goread binary",
                    source.display()
                )
            });

        assert!(
            output.status.success(),
            "go build of {}: {}",
            source.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );

        binary
    })
}

/// Drops a database of the tests, with whatever connection a pool still holds.
async fn drop_database(dsn: &str, database: &str) {
    let Ok(admin) = Database::open_postgres(dsn, POOL, false).await else {
        return;
    };

    // `FORCE` ends the connections the pool of the seed may still have open:
    // PostgreSQL refuses to drop a database one is connected to.
    let _ = admin
        .execute(
            &format!(r#"DROP DATABASE IF EXISTS "{database}" WITH (FORCE)"#),
            Args::new(),
        )
        .await;

    admin.close().await;
}

/// The DSN of another database on the same server, with the same credentials.
///
/// The database is the path of the DSN: everything after the host, before the
/// query.
fn dsn_for(dsn: &str, database: &str) -> String {
    let (before, query) = match dsn.split_once('?') {
        Some((before, query)) => (before, format!("?{query}")),
        None => (dsn, String::new()),
    };

    let scheme = before.find("//").map_or(0, |index| index + 2);
    let head = match before[scheme..].rfind('/') {
        Some(index) => &before[..scheme + index],
        None => before,
    };

    format!("{head}/{database}{query}")
}

/// The name of a test's database: PostgreSQL's limit is 63 bytes, and the pid
/// and a counter keep two tests and two runs apart.
fn database_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character
            } else {
                '_'
            }
        })
        .take(24)
        .collect();

    format!("state_rs_{}_{}_{cleaned}", std::process::id(), next())
}

/// A number no other seed of this process has.
fn next() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(0);

    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// A file of the harness, relative to `rust/harness`.
fn harness(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../harness")
        .join(path)
}
