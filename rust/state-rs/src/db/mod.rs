//! The database: one handle over both engines the original supports.
//!
//! The original reaches its database through GORM (`hscontrol/db/db.go`). This
//! port writes its SQL out (ADR-014), so every statement is one template that
//! is rendered for the engine it runs on:
//!
//! - `?` is a parameter: SQLite takes it as it is, PostgreSQL gets `$n`;
//! - `?t` is a datetime parameter: SQLite stores the text the original's
//!   driver writes ([`crate::time`]), PostgreSQL gets `CAST($n AS timestamptz)`;
//! - `t(col)` is a datetime column in a select list: SQLite reads the text,
//!   PostgreSQL reads `col::text`, so one decoder reads both.
//!
//! Every value is bound by type through [`Value`], so a query has one source
//! and one set of parameters whichever engine runs it. Timestamps are never
//! compared in SQL: SQLite stores them as text, so the original compares them
//! as instants in Go (`hscontrol/db/credential.go:49-53`) and so does this port.
//!
//! # What this slice does not do
//!
//! - **It does not migrate.** A database has to carry the schema of the
//!   current release ([`ledger::check_schema`] refuses any other), and nothing
//!   here creates or upgrades one.
//! - **It does not take the server lock.** The original holds a `flock` on
//!   `<path>.lock` for SQLite (`hscontrol/db/lock_unix.go`) and a PostgreSQL
//!   advisory lock (`hscontrol/db/lock.go`) from its start to its end; that
//!   belongs to the server, which this crate is not yet.

pub mod credentials;
pub mod ip;
pub mod ledger;
pub mod nodes;
pub mod policy;
pub mod secrets;
pub mod users;

use std::path::{Path, PathBuf};
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgRow};
use sqlx::sqlite::{
    SqliteAutoVacuum, SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteRow,
    SqliteSynchronous,
};
use sqlx::{PgPool, Postgres, Sqlite, SqlitePool};
use std::fmt::Write as _;
use std::str::FromStr;

use crate::error::{DbError, Result};
use crate::time::GoTime;

/// `sqliteconfig.DefaultBusyTimeout` (`hscontrol/db/sqliteconfig/config.go:26`).
const BUSY_TIMEOUT: Duration = Duration::from_millis(10_000);

/// The engine a statement runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineKind {
    /// SQLite: datetimes are text, booleans are `numeric`, one writer.
    Sqlite,
    /// PostgreSQL: datetimes are `timestamptz`, booleans are `boolean`.
    Postgres,
}

/// A value bound to a statement.
///
/// The variants are the column types the original's schema uses; there is no
/// float, because no column holds one.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// An integer.
    Int(i64),
    /// An integer or SQL `NULL`.
    OptInt(Option<i64>),
    /// Text.
    Text(String),
    /// Text or SQL `NULL`.
    OptText(Option<String>),
    /// Bytes: `hash` on both engines.
    Blob(Vec<u8>),
    /// Bytes or SQL `NULL`.
    OptBlob(Option<Vec<u8>>),
    /// A boolean: `numeric` on SQLite, `boolean` on PostgreSQL.
    Bool(bool),
    /// A boolean or SQL `NULL`.
    OptBool(Option<bool>),
}

/// The parameters of one statement, in order.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Args(Vec<Value>);

impl Args {
    /// No parameters.
    #[must_use]
    pub fn new() -> Self {
        Self(Vec::new())
    }

    /// Adds a value of any type.
    #[must_use]
    pub fn push(mut self, value: Value) -> Self {
        self.0.push(value);
        self
    }

    /// Adds an integer.
    #[must_use]
    pub fn int(mut self, value: i64) -> Self {
        self.0.push(Value::Int(value));
        self
    }

    /// Adds an integer or `NULL`.
    #[must_use]
    pub fn opt_int(mut self, value: Option<i64>) -> Self {
        self.0.push(Value::OptInt(value));
        self
    }

    /// Adds text.
    #[must_use]
    pub fn text(mut self, value: impl Into<String>) -> Self {
        self.0.push(Value::Text(value.into()));
        self
    }

    /// Adds text or `NULL`.
    #[must_use]
    pub fn opt_text(mut self, value: Option<String>) -> Self {
        self.0.push(Value::OptText(value));
        self
    }

    /// Adds bytes.
    #[must_use]
    pub fn blob(mut self, value: Vec<u8>) -> Self {
        self.0.push(Value::Blob(value));
        self
    }

    /// Adds bytes or `NULL`.
    #[must_use]
    pub fn opt_blob(mut self, value: Option<Vec<u8>>) -> Self {
        self.0.push(Value::OptBlob(value));
        self
    }

    /// Adds a boolean.
    #[must_use]
    pub fn bool(mut self, value: bool) -> Self {
        self.0.push(Value::Bool(value));
        self
    }

    /// Adds a boolean or `NULL`.
    #[must_use]
    pub fn opt_bool(mut self, value: Option<bool>) -> Self {
        self.0.push(Value::OptBool(value));
        self
    }

    /// Adds a datetime, for a `?t` parameter.
    ///
    /// The text is the one the original's SQLite driver writes; PostgreSQL
    /// casts it to `timestamptz` in the statement.
    #[must_use]
    pub fn time(mut self, value: &GoTime) -> Self {
        self.0.push(Value::Text(value.to_sqlite_text()));
        self
    }

    /// Adds a datetime or `NULL`, for a `?t` parameter.
    #[must_use]
    pub fn opt_time(mut self, value: Option<&GoTime>) -> Self {
        self.0.push(match value {
            Some(time) => Value::Text(time.to_sqlite_text()),
            None => Value::OptText(None),
        });
        self
    }

    /// The parameters, in order.
    #[must_use]
    pub fn values(&self) -> &[Value] {
        &self.0
    }
}

/// A column value as the driver returns it, before any decoding.
///
/// The typed accessors of [`RowExt`] decode; this one does not, so a tool that
/// compares what a database holds against what another reader reports can see
/// the storage itself — a `hash` column holding text rather than a blob, a
/// `numeric` column holding `0` rather than `false`, a datetime holding the
/// text the original's driver wrote.
#[derive(Clone, Debug, PartialEq)]
pub enum RawValue {
    /// SQL `NULL`.
    Null,
    /// An integer column.
    Int(i64),
    /// A floating point column, which the original's schema has none of.
    Float(f64),
    /// A boolean column, which only PostgreSQL has.
    Bool(bool),
    /// A text column.
    Text(String),
    /// A bytes column.
    Blob(Vec<u8>),
}

/// A row of either engine, read by column name.
pub trait RowExt {
    /// An integer column; `NULL` is an error, because no such column is
    /// nullable in the original's schema.
    ///
    /// # Errors
    ///
    /// The database's own error when the column is missing or does not hold an
    /// integer.
    fn i64(&self, column: &str) -> Result<i64>;
    /// An integer column or `NULL`.
    ///
    /// # Errors
    ///
    /// The database's own error when the column is missing or does not hold an
    /// integer.
    fn opt_i64(&self, column: &str) -> Result<Option<i64>>;
    /// A text column; `NULL` reads as `""`, the zero value Go scans it into.
    ///
    /// # Errors
    ///
    /// The database's own error when the column is missing or does not hold
    /// text.
    fn text(&self, column: &str) -> Result<String>;
    /// A text column or `NULL`.
    ///
    /// # Errors
    ///
    /// The database's own error when the column is missing or does not hold
    /// text.
    fn opt_text(&self, column: &str) -> Result<Option<String>>;
    /// A bytes column or `NULL`.
    ///
    /// # Errors
    ///
    /// The database's own error when the column is missing or does not hold
    /// bytes.
    fn opt_blob(&self, column: &str) -> Result<Option<Vec<u8>>>;
    /// A boolean column; `NULL` reads as `false`, the zero value Go scans it
    /// into.
    ///
    /// # Errors
    ///
    /// The database's own error when the column is missing or does not hold a
    /// boolean.
    fn bool(&self, column: &str) -> Result<bool>;
    /// A boolean column or `NULL`.
    ///
    /// # Errors
    ///
    /// The database's own error when the column is missing or does not hold a
    /// boolean.
    fn opt_bool(&self, column: &str) -> Result<Option<bool>>;
    /// A datetime column or `NULL`.
    ///
    /// The column must be selected as `t(col)`, so both engines hand back the
    /// text the original's driver writes. Text that is not a datetime is
    /// [`DbError::UnreadableColumn`], never a silent default.
    ///
    /// # Errors
    ///
    /// The database's own error when the column is missing or does not hold
    /// text, and [`DbError::UnreadableColumn`] when the text is not a datetime
    /// the original's driver writes.
    fn opt_time(&self, column: &str) -> Result<Option<GoTime>>;
    /// A datetime column that is never `NULL`.
    ///
    /// # Errors
    ///
    /// The database's own error when the column is missing or does not hold
    /// text, and [`DbError::UnreadableColumn`] when the text is not a datetime
    /// the original's driver writes or the column is `NULL`.
    fn time(&self, column: &str) -> Result<GoTime> {
        self.opt_time(column)?.ok_or_else(|| {
            DbError::unreadable(
                column,
                "NULL",
                "the column is never NULL in the original's schema",
            )
        })
    }
    /// The column as the driver returns it, without decoding it.
    ///
    /// A storage class this port does not know is an error, never a default.
    ///
    /// # Errors
    ///
    /// The database's own error when the column is missing, and
    /// [`DbError::UnreadableColumn`] when the value has a storage class (on
    /// SQLite) or a type (on PostgreSQL) this port does not read raw.
    fn raw(&self, column: &str) -> Result<RawValue>;
}

macro_rules! row_ext {
    ($row:ty, $raw:path) => {
        impl RowExt for $row {
            fn i64(&self, column: &str) -> Result<i64> {
                Ok(sqlx::Row::try_get(self, column)?)
            }

            fn opt_i64(&self, column: &str) -> Result<Option<i64>> {
                Ok(sqlx::Row::try_get(self, column)?)
            }

            fn text(&self, column: &str) -> Result<String> {
                Ok(self.opt_text(column)?.unwrap_or_default())
            }

            fn opt_text(&self, column: &str) -> Result<Option<String>> {
                Ok(sqlx::Row::try_get(self, column)?)
            }

            fn opt_blob(&self, column: &str) -> Result<Option<Vec<u8>>> {
                Ok(sqlx::Row::try_get(self, column)?)
            }

            fn bool(&self, column: &str) -> Result<bool> {
                Ok(self.opt_bool(column)?.unwrap_or(false))
            }

            fn opt_bool(&self, column: &str) -> Result<Option<bool>> {
                Ok(sqlx::Row::try_get(self, column)?)
            }

            fn opt_time(&self, column: &str) -> Result<Option<GoTime>> {
                let Some(text) = self.opt_text(column)? else {
                    return Ok(None);
                };
                GoTime::parse(&text).map(Some).ok_or_else(|| {
                    DbError::unreadable(
                        column,
                        &text,
                        "not a datetime the original's driver writes",
                    )
                })
            }

            fn raw(&self, column: &str) -> Result<RawValue> {
                $raw(self, column)
            }
        }
    };
}

/// The raw value of a SQLite column.
///
/// SQLite has no column types, only storage classes, and that is what is
/// reported here: a `numeric` column holding `0` is [`RawValue::Int`], not
/// `false`, and a `blob` column holding text is [`RawValue::Text`].
fn sqlite_raw(row: &SqliteRow, column: &str) -> Result<RawValue> {
    use sqlx::{TypeInfo, ValueRef};

    let value = sqlx::Row::try_get_raw(row, column)?;
    if value.is_null() {
        return Ok(RawValue::Null);
    }

    // The storage class of the value, which `type_info` answers from the value
    // itself; the declared type is only what a NULL falls back to.
    let class = value.type_info().name().to_owned();

    Ok(match class.as_str() {
        "INTEGER" => RawValue::Int(raw_decode(decode_sqlite(value), column, &class)?),
        "REAL" => RawValue::Float(raw_decode(decode_sqlite(value), column, &class)?),
        "TEXT" => RawValue::Text(raw_decode(decode_sqlite(value), column, &class)?),
        "BLOB" => RawValue::Blob(raw_decode(decode_sqlite(value), column, &class)?),
        other => {
            return Err(DbError::unreadable(
                column,
                other,
                "not a storage class SQLite returns",
            ));
        }
    })
}

/// The raw value of a PostgreSQL column, by the type the server reports.
fn postgres_raw(row: &PgRow, column: &str) -> Result<RawValue> {
    use sqlx::{TypeInfo, ValueRef};

    let value = sqlx::Row::try_get_raw(row, column)?;
    if value.is_null() {
        return Ok(RawValue::Null);
    }

    let name = value.type_info().name().to_owned();

    Ok(match name.as_str() {
        "BOOL" => RawValue::Bool(raw_decode(decode_postgres(value), column, &name)?),
        "INT2" | "INT4" | "INT8" => {
            RawValue::Int(raw_decode(decode_postgres(value), column, &name)?)
        }
        "FLOAT4" | "FLOAT8" => RawValue::Float(raw_decode(decode_postgres(value), column, &name)?),
        "TEXT" | "VARCHAR" | "BPCHAR" | "NAME" | "UNKNOWN" => {
            RawValue::Text(raw_decode(decode_postgres(value), column, &name)?)
        }
        "BYTEA" => RawValue::Blob(raw_decode(decode_postgres(value), column, &name)?),
        other => {
            return Err(DbError::unreadable(
                column,
                other,
                "not a type this port reads raw",
            ));
        }
    })
}

/// A decode that failed, as the error of the column it failed on.
fn raw_decode<T>(
    decoded: std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>,
    column: &str,
    class: &str,
) -> Result<T> {
    decoded.map_err(|error| DbError::unreadable(column, class, error.to_string()))
}

fn decode_sqlite<'r, T>(
    value: sqlx::sqlite::SqliteValueRef<'r>,
) -> std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>
where
    T: sqlx::Decode<'r, Sqlite>,
{
    T::decode(value)
}

fn decode_postgres<'r, T>(
    value: sqlx::postgres::PgValueRef<'r>,
) -> std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>
where
    T: sqlx::Decode<'r, Postgres>,
{
    T::decode(value)
}

row_ext!(SqliteRow, sqlite_raw);
row_ext!(PgRow, postgres_raw);

/// A row of either engine.
pub type AnyRow = Box<dyn RowExt + Send>;

/// What a statement is run on: a pool, or a connection inside a transaction.
///
/// Every ported function takes one of these, so the same function serves a
/// single statement on the pool and a step inside a transaction.
pub enum Executor<'a> {
    /// The SQLite pool.
    SqlitePool(&'a SqlitePool),
    /// A SQLite connection inside a transaction.
    SqliteConn(&'a mut sqlx::SqliteConnection),
    /// The PostgreSQL pool.
    PostgresPool(&'a PgPool),
    /// A PostgreSQL connection inside a transaction.
    PostgresConn(&'a mut sqlx::PgConnection),
}

impl Executor<'_> {
    /// The engine this handle runs on.
    /// The engine this executor runs on.
    #[must_use]
    pub const fn kind(&self) -> EngineKind {
        match self {
            Self::SqlitePool(_) | Self::SqliteConn(_) => EngineKind::Sqlite,
            Self::PostgresPool(_) | Self::PostgresConn(_) => EngineKind::Postgres,
        }
    }

    /// Every row the statement returns.
    ///
    /// # Errors
    ///
    /// The database's own error when the statement fails.
    pub async fn fetch_all(&mut self, template: &str, args: Args) -> Result<Vec<AnyRow>> {
        let sql = render_sql(template, self.kind());
        match self {
            Self::SqlitePool(pool) => {
                let mut query = sqlx::query(&sql);
                for value in args.values() {
                    query = bind_sqlite(query, value);
                }
                let rows = query.fetch_all(*pool).await?;
                Ok(rows
                    .into_iter()
                    .map(|row| Box::new(row) as AnyRow)
                    .collect())
            }
            Self::SqliteConn(conn) => {
                let mut query = sqlx::query(&sql);
                for value in args.values() {
                    query = bind_sqlite(query, value);
                }
                let rows = query.fetch_all(&mut **conn).await?;
                Ok(rows
                    .into_iter()
                    .map(|row| Box::new(row) as AnyRow)
                    .collect())
            }
            Self::PostgresPool(pool) => {
                let mut query = sqlx::query(&sql);
                for value in args.values() {
                    query = bind_postgres(query, value);
                }
                let rows = query.fetch_all(*pool).await?;
                Ok(rows
                    .into_iter()
                    .map(|row| Box::new(row) as AnyRow)
                    .collect())
            }
            Self::PostgresConn(conn) => {
                let mut query = sqlx::query(&sql);
                for value in args.values() {
                    query = bind_postgres(query, value);
                }
                let rows = query.fetch_all(&mut **conn).await?;
                Ok(rows
                    .into_iter()
                    .map(|row| Box::new(row) as AnyRow)
                    .collect())
            }
        }
    }

    /// The first row the statement returns, if any.
    ///
    /// # Errors
    ///
    /// The database's own error when the statement fails.
    pub async fn fetch_optional(&mut self, template: &str, args: Args) -> Result<Option<AnyRow>> {
        let sql = render_sql(template, self.kind());
        match self {
            Self::SqlitePool(pool) => {
                let mut query = sqlx::query(&sql);
                for value in args.values() {
                    query = bind_sqlite(query, value);
                }
                let row = query.fetch_optional(*pool).await?;
                Ok(row.map(|row| Box::new(row) as AnyRow))
            }
            Self::SqliteConn(conn) => {
                let mut query = sqlx::query(&sql);
                for value in args.values() {
                    query = bind_sqlite(query, value);
                }
                let row = query.fetch_optional(&mut **conn).await?;
                Ok(row.map(|row| Box::new(row) as AnyRow))
            }
            Self::PostgresPool(pool) => {
                let mut query = sqlx::query(&sql);
                for value in args.values() {
                    query = bind_postgres(query, value);
                }
                let row = query.fetch_optional(*pool).await?;
                Ok(row.map(|row| Box::new(row) as AnyRow))
            }
            Self::PostgresConn(conn) => {
                let mut query = sqlx::query(&sql);
                for value in args.values() {
                    query = bind_postgres(query, value);
                }
                let row = query.fetch_optional(&mut **conn).await?;
                Ok(row.map(|row| Box::new(row) as AnyRow))
            }
        }
    }

    /// Runs a statement that returns no rows; the answer is the number of rows
    /// it changed, which the original reads as `RowsAffected`.
    ///
    /// # Errors
    ///
    /// The database's own error when the statement fails.
    pub async fn execute(&mut self, template: &str, args: Args) -> Result<u64> {
        let sql = render_sql(template, self.kind());
        match self {
            Self::SqlitePool(pool) => {
                let mut query = sqlx::query(&sql);
                for value in args.values() {
                    query = bind_sqlite(query, value);
                }
                Ok(query.execute(*pool).await?.rows_affected())
            }
            Self::SqliteConn(conn) => {
                let mut query = sqlx::query(&sql);
                for value in args.values() {
                    query = bind_sqlite(query, value);
                }
                Ok(query.execute(&mut **conn).await?.rows_affected())
            }
            Self::PostgresPool(pool) => {
                let mut query = sqlx::query(&sql);
                for value in args.values() {
                    query = bind_postgres(query, value);
                }
                Ok(query.execute(*pool).await?.rows_affected())
            }
            Self::PostgresConn(conn) => {
                let mut query = sqlx::query(&sql);
                for value in args.values() {
                    query = bind_postgres(query, value);
                }
                Ok(query.execute(&mut **conn).await?.rows_affected())
            }
        }
    }
}

fn bind_sqlite<'q>(
    query: sqlx::query::Query<'q, Sqlite, sqlx::sqlite::SqliteArguments<'q>>,
    value: &Value,
) -> sqlx::query::Query<'q, Sqlite, sqlx::sqlite::SqliteArguments<'q>> {
    match value {
        Value::Int(v) => query.bind(*v),
        Value::OptInt(v) => query.bind(*v),
        Value::Text(v) => query.bind(v.clone()),
        Value::OptText(v) => query.bind(v.clone()),
        Value::Blob(v) => query.bind(v.clone()),
        Value::OptBlob(v) => query.bind(v.clone()),
        Value::Bool(v) => query.bind(*v),
        Value::OptBool(v) => query.bind(*v),
    }
}

fn bind_postgres<'q>(
    query: sqlx::query::Query<'q, Postgres, sqlx::postgres::PgArguments>,
    value: &Value,
) -> sqlx::query::Query<'q, Postgres, sqlx::postgres::PgArguments> {
    match value {
        Value::Int(v) => query.bind(*v),
        Value::OptInt(v) => query.bind(*v),
        Value::Text(v) => query.bind(v.clone()),
        Value::OptText(v) => query.bind(v.clone()),
        Value::Blob(v) => query.bind(v.clone()),
        Value::OptBlob(v) => query.bind(v.clone()),
        Value::Bool(v) => query.bind(*v),
        Value::OptBool(v) => query.bind(*v),
    }
}

/// Renders a statement template for an engine.
///
/// - `?` becomes `?` on SQLite and `$n` on PostgreSQL;
/// - `?t` becomes `?` on SQLite and `CAST($n AS timestamptz)` on PostgreSQL;
/// - `t(col)` becomes `col` on SQLite and `(col)::text` on PostgreSQL.
///
/// The markers are only recognised outside string literals and quoted
/// identifiers, and `t(` only where a name could start, so `count(*)` and
/// `"t(x)"` are left alone; [`render_sql_keeps_literals`] and
/// [`render_sql_keeps_words_ending_in_t`] prove it.
#[must_use]
pub fn render_sql(template: &str, kind: EngineKind) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut index = 0_usize;
    let mut parameters = 0_usize;
    let mut in_literal = false;
    let mut in_quoted = false;

    while index < template.len() {
        let byte = template.as_bytes()[index];

        if byte == b'\'' && !in_quoted {
            in_literal = !in_literal;
            out.push('\'');
            index += 1;
            continue;
        }

        if byte == b'"' && !in_literal {
            in_quoted = !in_quoted;
            out.push('"');
            index += 1;
            continue;
        }

        if in_literal || in_quoted {
            // Copy the whole character, so a multi-byte literal stays intact.
            let end = next_boundary(template, index);
            out.push_str(&template[index..end]);
            index = end;
            continue;
        }

        match byte {
            b'?' => {
                parameters += 1;
                let is_time = template.as_bytes().get(index + 1) == Some(&b't');
                index += if is_time { 2 } else { 1 };
                match kind {
                    EngineKind::Sqlite => out.push('?'),
                    EngineKind::Postgres if is_time => {
                        // Writing to a `String` cannot fail.
                        write!(out, "CAST(${parameters} AS timestamptz)")
                            .expect("writing to a String cannot fail");
                    }
                    EngineKind::Postgres => {
                        write!(out, "${parameters}").expect("writing to a String cannot fail");
                    }
                }
            }
            // `t(` is the datetime marker only where a name could start: the
            // `t` of `count(` is the end of a word, and rewriting it would
            // corrupt the statement.
            b't' if template.as_bytes().get(index + 1) == Some(&b'(')
                && !index
                    .checked_sub(1)
                    .and_then(|previous| template.as_bytes().get(previous))
                    .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_') =>
            {
                let start = index + 2;
                let end = matching_paren(template, start);
                let inner = &template[start..end];
                match kind {
                    EngineKind::Sqlite => out.push_str(inner),
                    EngineKind::Postgres => {
                        out.push('(');
                        out.push_str(inner);
                        out.push_str(")::text");
                    }
                }
                index = end + 1;
            }
            _ => {
                let end = next_boundary(template, index);
                out.push_str(&template[index..end]);
                index = end;
            }
        }
    }

    out
}

/// The byte index of the character after the one at `index`.
fn next_boundary(text: &str, index: usize) -> usize {
    let mut end = index + 1;
    while end < text.len() && !text.is_char_boundary(end) {
        end += 1;
    }
    end.min(text.len())
}

/// The index of the `)` that closes the `(` before `start`.
fn matching_paren(text: &str, start: usize) -> usize {
    let mut depth = 1_usize;
    let mut index = start;
    while index < text.len() {
        match text.as_bytes()[index] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return index;
                }
            }
            _ => {}
        }
        index += 1;
    }
    text.len()
}

/// How a SQLite database is opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqliteMode {
    /// The server's own open (`hscontrol/db/db.go:994-1053`): the original's
    /// pragmas, and one connection, which is what makes its `TxLock=IMMEDIATE`
    /// unnecessary here.
    Server {
        /// `database.sqlite.write_ahead_log`: WAL with `synchronous=NORMAL`,
        /// or a rollback journal with `synchronous=FULL`.
        write_ahead_log: bool,
        /// `database.sqlite.wal_autocheckpoint`; `0` leaves the pragma out, as
        /// the original's URL builder does.
        wal_autocheckpoint: i32,
    },
    /// A tool's open on a stopped server's database (`OpenAsIs`,
    /// `hscontrol/db/db.go:308-385`): no journal mode, auto vacuum or
    /// synchronous setting, because each is kept in the file or changes it.
    AsIs {
        /// A read-only open: `query_only=1` and `mode=ro`.
        read_only: bool,
    },
}

/// The pool limits of a PostgreSQL connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PostgresPool {
    /// `database.postgres.max_open_connections`.
    pub max_open: u32,
    /// `database.postgres.max_idle_connections`.
    pub max_idle: u32,
    /// `database.postgres.conn_max_idle_time_secs`.
    pub idle_secs: u64,
}

impl Default for PostgresPool {
    fn default() -> Self {
        // `hscontrol/config/default.go:50-55`.
        Self {
            max_open: 10,
            max_idle: 10,
            idle_secs: 3600,
        }
    }
}

/// A database of the original's schema, on either engine.
#[derive(Debug)]
pub struct Database {
    engine: Engine,
    /// The SQLite path, for the errors that name it.
    path: Option<PathBuf>,
}

#[derive(Debug)]
enum Engine {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

impl Database {
    /// Opens a database the proof tools name by argument: a `postgres://` or
    /// `postgresql://` DSN, or the path of a SQLite database.
    ///
    /// This is the tools' entry point (`examples/dump.rs`, `write.rs`,
    /// `allocator.rs`), not the server's: the server knows its engine from the
    /// configuration. The PostgreSQL pool holds one connection, because the
    /// tools pin session settings that a pooled second connection would not
    /// see.
    ///
    /// # Errors
    ///
    /// What [`Database::open_sqlite`] and [`Database::open_postgres`] report.
    pub async fn open_target(target: &str, read_only: bool) -> Result<Self> {
        if target.starts_with("postgres://") || target.starts_with("postgresql://") {
            let pool = PostgresPool {
                max_open: 1,
                max_idle: 1,
                idle_secs: 60,
            };

            return Self::open_postgres(target, pool, read_only).await;
        }

        Self::open_sqlite(Path::new(target), SqliteMode::AsIs { read_only }).await
    }

    /// Opens a SQLite database.
    ///
    /// The file has to exist: creating one is a migration, and this crate does
    /// not migrate. The pool holds one connection, as the original's does
    /// (`hscontrol/db/db.go:1049-1051`).
    ///
    /// # Errors
    ///
    /// [`DbError::DatabaseMissing`] when the file is not there, and the
    /// database's own error when the pool cannot be opened.
    pub async fn open_sqlite(path: &Path, mode: SqliteMode) -> Result<Self> {
        if !path.exists() {
            return Err(DbError::DatabaseMissing {
                path: path.display().to_string(),
            });
        }

        let mut options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(false)
            .busy_timeout(BUSY_TIMEOUT);

        options = match mode {
            SqliteMode::Server {
                write_ahead_log,
                wal_autocheckpoint,
            } => {
                let options = options
                    .foreign_keys(true)
                    .auto_vacuum(SqliteAutoVacuum::Incremental)
                    .journal_mode(if write_ahead_log {
                        SqliteJournalMode::Wal
                    } else {
                        SqliteJournalMode::Delete
                    })
                    .synchronous(if write_ahead_log {
                        SqliteSynchronous::Normal
                    } else {
                        SqliteSynchronous::Full
                    });
                if wal_autocheckpoint > 0 {
                    options.pragma("wal_autocheckpoint", wal_autocheckpoint.to_string())
                } else {
                    options
                }
            }
            SqliteMode::AsIs { read_only } => {
                if read_only {
                    options.read_only(true).pragma("query_only", "1")
                } else {
                    options.foreign_keys(true)
                }
            }
        };

        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .idle_timeout(Duration::from_secs(3600))
            .connect_with(options)
            .await?;

        Ok(Self {
            engine: Engine::Sqlite(pool),
            path: Some(path.to_path_buf()),
        })
    }

    /// Opens a PostgreSQL database from a DSN.
    ///
    /// The DSN is built by the configuration layer, as the original builds it
    /// in `types.DatabaseConfig.DSN()`; this crate only connects.
    ///
    /// # Errors
    ///
    /// The database's own error when the DSN cannot be read or the pool cannot
    /// be opened.
    pub async fn open_postgres(dsn: &str, pool: PostgresPool, read_only: bool) -> Result<Self> {
        let mut options = PgConnectOptions::from_str(dsn)?;
        if read_only {
            options = options.options([("default_transaction_read_only", "on")]);
        }

        let pool = PgPoolOptions::new()
            .max_connections(pool.max_open)
            .min_connections(pool.max_idle.min(pool.max_open))
            .idle_timeout(Duration::from_secs(pool.idle_secs))
            .connect_with(options)
            .await?;

        Ok(Self {
            engine: Engine::Postgres(pool),
            path: None,
        })
    }

    /// The engine this database runs on.
    #[must_use]
    pub const fn kind(&self) -> EngineKind {
        match self.engine {
            Engine::Sqlite(_) => EngineKind::Sqlite,
            Engine::Postgres(_) => EngineKind::Postgres,
        }
    }

    /// The SQLite path, when this is a SQLite database.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// An executor that runs statements outside a transaction.
    #[must_use]
    pub fn executor(&self) -> Executor<'_> {
        match &self.engine {
            Engine::Sqlite(pool) => Executor::SqlitePool(pool),
            Engine::Postgres(pool) => Executor::PostgresPool(pool),
        }
    }

    /// Every row a statement returns.
    ///
    /// # Errors
    ///
    /// The database's own error when the statement fails.
    pub async fn fetch_all(&self, template: &str, args: Args) -> Result<Vec<AnyRow>> {
        self.executor().fetch_all(template, args).await
    }

    /// The first row a statement returns, if any.
    ///
    /// # Errors
    ///
    /// The database's own error when the statement fails.
    pub async fn fetch_optional(&self, template: &str, args: Args) -> Result<Option<AnyRow>> {
        self.executor().fetch_optional(template, args).await
    }

    /// Runs a statement that returns no rows; the answer is the number of rows
    /// it changed.
    ///
    /// # Errors
    ///
    /// The database's own error when the statement fails.
    pub async fn execute(&self, template: &str, args: Args) -> Result<u64> {
        self.executor().execute(template, args).await
    }

    /// Begins a transaction.
    ///
    /// A transaction that is dropped without [`Tx::commit`] is rolled back, so
    /// a caller that returns early leaves nothing half written.
    ///
    /// # Errors
    ///
    /// The database's own error when the transaction cannot be begun.
    pub async fn begin(&self) -> Result<Tx<'_>> {
        match &self.engine {
            Engine::Sqlite(pool) => Ok(Tx {
                inner: TxInner::Sqlite(pool.begin().await?),
            }),
            Engine::Postgres(pool) => Ok(Tx {
                inner: TxInner::Postgres(pool.begin().await?),
            }),
        }
    }

    /// Whether the database answers, as `PingDB` does (`db.go:1160-1170`).
    ///
    /// # Errors
    ///
    /// The database's own error when the query fails.
    pub async fn ping(&self) -> Result<()> {
        match &self.engine {
            Engine::Sqlite(pool) => {
                sqlx::query("SELECT count(*) FROM sqlite_master")
                    .execute(pool)
                    .await?;
            }
            Engine::Postgres(pool) => {
                sqlx::query("SELECT count(*) FROM pg_catalog.pg_tables")
                    .execute(pool)
                    .await?;
            }
        }
        Ok(())
    }

    /// Closes the pool.
    pub async fn close(&self) {
        match &self.engine {
            Engine::Sqlite(pool) => pool.close().await,
            Engine::Postgres(pool) => pool.close().await,
        }
    }
}

/// A transaction.
#[derive(Debug)]
pub struct Tx<'a> {
    inner: TxInner<'a>,
}

#[derive(Debug)]
enum TxInner<'a> {
    Sqlite(sqlx::Transaction<'a, Sqlite>),
    Postgres(sqlx::Transaction<'a, Postgres>),
}

impl Tx<'_> {
    /// An executor that runs statements inside the transaction.
    #[must_use]
    pub fn executor(&mut self) -> Executor<'_> {
        match &mut self.inner {
            TxInner::Sqlite(tx) => Executor::SqliteConn(tx),
            TxInner::Postgres(tx) => Executor::PostgresConn(tx),
        }
    }

    /// Every row a statement returns.
    ///
    /// # Errors
    ///
    /// The database's own error when the statement fails.
    pub async fn fetch_all(&mut self, template: &str, args: Args) -> Result<Vec<AnyRow>> {
        self.executor().fetch_all(template, args).await
    }

    /// The first row a statement returns, if any.
    ///
    /// # Errors
    ///
    /// The database's own error when the statement fails.
    pub async fn fetch_optional(&mut self, template: &str, args: Args) -> Result<Option<AnyRow>> {
        self.executor().fetch_optional(template, args).await
    }

    /// Runs a statement that returns no rows; the answer is the number of rows
    /// it changed.
    ///
    /// # Errors
    ///
    /// The database's own error when the statement fails.
    pub async fn execute(&mut self, template: &str, args: Args) -> Result<u64> {
        self.executor().execute(template, args).await
    }

    /// Commits the transaction.
    ///
    /// # Errors
    ///
    /// The database's own error when the transaction cannot be committed.
    pub async fn commit(self) -> Result<()> {
        match self.inner {
            TxInner::Sqlite(tx) => tx.commit().await?,
            TxInner::Postgres(tx) => tx.commit().await?,
        }
        Ok(())
    }

    /// Rolls the transaction back.
    ///
    /// # Errors
    ///
    /// The database's own error when the transaction cannot be rolled back.
    pub async fn rollback(self) -> Result<()> {
        match self.inner {
            TxInner::Sqlite(tx) => tx.rollback().await?,
            TxInner::Postgres(tx) => tx.rollback().await?,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_are_numbered_for_postgres() {
        let template = "SELECT * FROM nodes WHERE id = ? AND node_key = ?";
        assert_eq!(
            render_sql(template, EngineKind::Sqlite),
            "SELECT * FROM nodes WHERE id = ? AND node_key = ?"
        );
        assert_eq!(
            render_sql(template, EngineKind::Postgres),
            "SELECT * FROM nodes WHERE id = $1 AND node_key = $2"
        );
    }

    #[test]
    fn datetime_parameters_are_cast_for_postgres() {
        let template = "UPDATE nodes SET expiry = ?t, updated_at = ?t WHERE id = ?";
        assert_eq!(
            render_sql(template, EngineKind::Sqlite),
            "UPDATE nodes SET expiry = ?, updated_at = ? WHERE id = ?"
        );
        assert_eq!(
            render_sql(template, EngineKind::Postgres),
            "UPDATE nodes SET expiry = CAST($1 AS timestamptz), \
             updated_at = CAST($2 AS timestamptz) WHERE id = $3"
        );
    }

    #[test]
    fn datetime_columns_are_read_as_text_on_postgres() {
        let template = "SELECT id, t(created_at), t(last_seen) FROM nodes";
        assert_eq!(
            render_sql(template, EngineKind::Sqlite),
            "SELECT id, created_at, last_seen FROM nodes"
        );
        assert_eq!(
            render_sql(template, EngineKind::Postgres),
            "SELECT id, (created_at)::text, (last_seen)::text FROM nodes"
        );
    }

    #[test]
    fn render_sql_keeps_words_ending_in_t() {
        // `count(` is not the datetime marker: the `t` ends a word. The
        // statement the ledger counts tables with is the one that found this.
        let template = "SELECT count(*) AS n FROM sqlite_master WHERE name = ?";
        assert_eq!(
            render_sql(template, EngineKind::Sqlite),
            "SELECT count(*) AS n FROM sqlite_master WHERE name = ?"
        );
        assert_eq!(
            render_sql(template, EngineKind::Postgres),
            "SELECT count(*) AS n FROM sqlite_master WHERE name = $1"
        );

        // A quoted identifier is a name, markers and all.
        let quoted = "SELECT \"t(created_at)\" FROM nodes";
        assert_eq!(
            render_sql(quoted, EngineKind::Postgres),
            "SELECT \"t(created_at)\" FROM nodes"
        );

        // A marker at the very start of a template is still a marker.
        assert_eq!(
            render_sql("t(created_at)", EngineKind::Postgres),
            "(created_at)::text"
        );
    }

    #[test]
    fn render_sql_keeps_literals() {
        // A `?` or a `t(` inside a literal is data, not a marker: the tag
        // filter's `NOT LIKE '%"'` and a JSON literal must survive untouched.
        let template = "SELECT * FROM credentials WHERE kind = 'authkey' \
                        AND (tags IS NULL OR tags NOT LIKE '%\"') AND id > ?";
        assert_eq!(
            render_sql(template, EngineKind::Postgres),
            "SELECT * FROM credentials WHERE kind = 'authkey' \
             AND (tags IS NULL OR tags NOT LIKE '%\"') AND id > $1"
        );

        let with_t = "SELECT * FROM nodes WHERE hostname = 't(not-a-marker)' AND id = ?";
        assert_eq!(
            render_sql(with_t, EngineKind::Postgres),
            "SELECT * FROM nodes WHERE hostname = 't(not-a-marker)' AND id = $1"
        );
    }

    #[test]
    fn nested_parentheses_in_a_datetime_column_stay_balanced() {
        let template = "SELECT t(COALESCE(expiry, created_at)) FROM nodes";
        assert_eq!(
            render_sql(template, EngineKind::Postgres),
            "SELECT (COALESCE(expiry, created_at))::text FROM nodes"
        );
    }

    #[test]
    fn args_keep_their_order_and_types() {
        let args = Args::new()
            .int(7)
            .opt_text(None)
            .text("authkey")
            .opt_bool(Some(true))
            .blob(vec![1, 2, 3]);
        assert_eq!(
            args.values(),
            [
                Value::Int(7),
                Value::OptText(None),
                Value::Text("authkey".to_owned()),
                Value::OptBool(Some(true)),
                Value::Blob(vec![1, 2, 3]),
            ]
        );
    }
}
