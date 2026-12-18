//! The database and the node types of the headscale control server.
//!
//! `state-rs` is the third crate of the core block (`rust/research/core-design.md`):
//! `tailcfg-rs` holds the wire types, `control-rs` the control protocol, and this
//! crate what the protocol asks for — starting with the database.
//!
//! It reads and writes the **original's** database (ADR-004, ADR-014): the same
//! schema, the same column encodings and the same datetimes, on both SQLite and
//! PostgreSQL, with explicit SQL instead of an ORM. Nothing here migrates a
//! database; see [`db::ledger`].
//!
//! ```
//! # async fn example() -> Result<(), state_rs::DbError> {
//! use state_rs::{Database, SqliteMode};
//!
//! let db = Database::open_sqlite(
//!     std::path::Path::new("db.sqlite"),
//!     SqliteMode::AsIs { read_only: true },
//! )
//! .await?;
//! db.check_schema("v0.29.1").await?;
//! # Ok(())
//! # }
//! ```

pub mod batcher;
pub mod capver;
pub mod change;
pub mod codec;
pub mod db;
pub mod error;
pub mod mapper;
pub mod node_conn;
pub mod node_store;
pub mod policy;
pub mod time;
pub mod types;
pub mod wire;

pub use db::ledger;
pub use db::{Database, EngineKind, PostgresPool, SqliteMode};
pub use error::{DbError, Result};
pub use time::GoTime;

impl Database {
    /// Refuses a database this build does not serve, with the original's
    /// words: [`db::ledger::check_schema`].
    ///
    /// `current_version` is the version of the build reading the database, as
    /// `types.GetVersionInfo().Version` is in Go.
    ///
    /// # Errors
    ///
    /// [`DbError::SchemaOlder`] when the database lacks a migration this build
    /// lists, [`DbError::NotHeadscale`] when it is not one headscale wrote,
    /// [`DbError::SchemaUnknown`] when it records a migration this build does
    /// not know, [`DbError::Version`] when another minor version last opened
    /// it, and the database's own error when a read fails.
    pub async fn check_schema(&self, current_version: &str) -> Result<()> {
        db::ledger::check_schema(self, current_version).await
    }
}
