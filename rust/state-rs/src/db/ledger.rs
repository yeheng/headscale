//! The migration ledger and the version rules.
//!
//! The original records every migration it runs in a `migrations` table
//! (`gormigrate`, `hscontrol/db/db.go:114`) and the version of the build that
//! last opened the database in `database_versions` (`hscontrol/db/versioncheck.go`).
//! This module reads both and refuses what the original refuses, with the
//! original's words.
//!
//! It **applies** no migration: a database has to carry the schema of the
//! current release already. That is the scope of this slice; the migration
//! history is the next one.

use crate::db::{Args, Database};
use crate::error::{DbError, Result};

/// The id `gormigrate` records for the schema a fresh database is created with
/// (`gormigrate.go`, `initSchemaMigrationID`).
pub const SCHEMA_INIT: &str = "SCHEMA_INIT";

/// The migrations this build lists, in the order it runs them
/// (`migrationList()`, `hscontrol/db/db.go:564-959`).
pub const CURRENT_MIGRATIONS: [&str; 15] = [
    "202606181200-recover-null-tags-node-user-id",
    "202606191500-api-key-user-id",
    "202606191501-pre-auth-key-description",
    "202606201200-pre-auth-key-revoked",
    "202606211200-oauth-clients-and-tokens",
    "202607241200-clear-tagged-node-expiry",
    "202609231200-create-credentials",
    "202609231300-migrate-to-credentials",
    "202610211200-node-auto-approved-routes",
    "202610211300-node-ephemeral",
    "202610221200-credential-created-by-token",
    "202611041200-node-last-control-address",
    "202611171200-node-key-expiry-disabled",
    "202611201200-created-by-user",
    "202611252300-credential-first-used",
];

/// The migrations releases up to v0.29 ran, which this build no longer lists: a
/// database that went through them records them, and that is not an error
/// (`releasedMigrations`, `hscontrol/db/db.go:265-296`).
pub const RELEASED_MIGRATIONS: [&str; 27] = [
    "202312101416",
    "202312101430",
    "202402151347",
    "2024041121742",
    "202406021630",
    "202407191627",
    "202408181235",
    "202409271400",
    "202412131220",
    "202501221827",
    "202501311657",
    "202502070949",
    "202502131714",
    "202502171819",
    "202505091439",
    "202505141324",
    "202505211519-node-user-optional-tags",
    "202505231615-preauthkey-user-optional-tags-user",
    "202507021200",
    "202510311551",
    "202511011637-preauthkey-bcrypt",
    "202511101554-drop-old-idx",
    "202511122344-remove-newline-index",
    "202511131445-node-forced-tags-to-tags",
    "202601121700-migrate-hostinfo-request-tags",
    "202602201200-clear-tagged-node-user-id",
    "202605221435-clear-zero-time-node-expiry",
];

/// The last released migration: a database that records nothing at or after it
/// predates the minimum supported version (`versioncheck.go:193-236`).
pub const MINIMUM_MIGRATION_ID: &str = "202605221435-clear-zero-time-node-expiry";

/// What the original tells an operator to do about a database that is too old
/// (`versioncheck.go:196-198`).
pub const UPGRADE_PATH: &str = "upgrade one minor release at a time, using the latest patch of each, \
     to the latest v0.29.x first, release page: \
     https://github.com/juanfont/headscale/releases";

/// `errDatabaseTooOld` (`versioncheck.go:199`).
const DATABASE_TOO_OLD: &str = "database predates the minimum supported version";

/// The ids the `migrations` table records, sorted, so two readers agree.
///
/// # Errors
///
/// The database's own error when the read fails, and [`DbError::UnreadableColumn`]
/// when the `id` column does not hold text.
pub async fn migration_ids(db: &Database) -> Result<Vec<String>> {
    let mut ids: Vec<String> = db
        .fetch_all("SELECT id FROM migrations", Args::new())
        .await?
        .iter()
        .map(|row| row.text("id"))
        .collect::<Result<Vec<String>>>()?;
    ids.sort();
    Ok(ids)
}

/// Whether a table exists.
///
/// # Errors
///
/// The database's own error when the read fails, [`DbError::Other`] when the
/// count returns no row, and [`DbError::UnreadableColumn`] when the `n` column
/// does not hold an integer.
pub async fn has_table(db: &Database, name: &str) -> Result<bool> {
    let template = match db.kind() {
        crate::db::EngineKind::Sqlite => {
            "SELECT count(*) AS n FROM sqlite_master WHERE type = 'table' AND name = ?"
        }
        crate::db::EngineKind::Postgres => {
            "SELECT count(*) AS n FROM pg_catalog.pg_tables \
             WHERE schemaname = current_schema() AND tablename = ?"
        }
    };
    let row = db
        .fetch_optional(template, Args::new().text(name))
        .await?
        .ok_or_else(|| DbError::Other("counting tables returned no row".to_owned()))?;
    Ok(row.i64("n")? > 0)
}

/// The version stored in `database_versions`, when there is one.
///
/// `None` when the table does not exist (a database from before the feature),
/// when it holds no row for `id = 1`, or when the stored version is empty; the
/// original reads all three as "no version" (`versioncheck.go:111-124`).
///
/// # Errors
///
/// The database's own error when the read fails, and [`DbError::UnreadableColumn`]
/// when the `version` column does not hold text.
pub async fn database_version(db: &Database) -> Result<Option<String>> {
    if !has_table(db, "database_versions").await? {
        return Ok(None);
    }

    let row = db
        .fetch_optional(
            "SELECT version FROM database_versions WHERE id = ?",
            Args::new().int(1),
        )
        .await?;

    match row {
        Some(row) => {
            let version = row.text("version")?;
            Ok(if version.is_empty() {
                None
            } else {
                Some(version)
            })
        }
        None => Ok(None),
    }
}

/// `checkMinimumMigration` (`versioncheck.go:193-236`).
///
/// A database with a `machines` table is from before v0.23.0; a database whose
/// ledger records nothing at or after [`MINIMUM_MIGRATION_ID`] predates the
/// minimum supported version. A database without a `migrations` table, or with
/// an empty one, is fresh and passes.
///
/// # Errors
///
/// [`DbError::Other`] when the database predates the minimum supported version,
/// and the database's own error when a read fails.
pub async fn check_minimum_migration(db: &Database) -> Result<()> {
    if has_table(db, "machines").await? {
        return Err(DbError::Other(format!(
            "database has the machines table of a release before v0.23.0, \
             if a later release has started on it, restore the backup taken before that, \
             then {UPGRADE_PATH}: {DATABASE_TOO_OLD}"
        )));
    }

    if !has_table(db, "migrations").await? {
        return Ok(());
    }

    let total = db
        .fetch_optional("SELECT count(*) AS n FROM migrations", Args::new())
        .await?
        .ok_or_else(|| DbError::Other("counting migrations returned no row".to_owned()))?
        .i64("n")?;
    if total == 0 {
        // Still fresh: InitSchema is not atomic, so a crashed first start
        // leaves core tables beside an empty migrations table.
        return Ok(());
    }

    let found = db
        .fetch_optional(
            "SELECT count(*) AS n FROM migrations WHERE id >= ? AND id != ?",
            Args::new().text(MINIMUM_MIGRATION_ID).text(SCHEMA_INIT),
        )
        .await?
        .ok_or_else(|| DbError::Other("counting migrations returned no row".to_owned()))?
        .i64("n")?;

    if found == 0 {
        return Err(DbError::Other(format!(
            "{UPGRADE_PATH}: {DATABASE_TOO_OLD}"
        )));
    }

    Ok(())
}

/// `checkSchema` (`hscontrol/db/db.go:489-526`): the checks the original runs
/// on a database it opens as it is.
///
/// It refuses a database that is not one headscale wrote, one that lacks a
/// migration this build lists, one that records a migration this build does not
/// know, and one that a headscale of another minor version last opened.
///
/// # Errors
///
/// [`DbError::SchemaOlder`] when the database lacks a migration this build
/// lists, [`DbError::NotHeadscale`] when it is not one headscale wrote,
/// [`DbError::SchemaUnknown`] when it records a migration this build does not
/// know, [`DbError::Version`] when another minor version last opened it, and
/// the database's own error when a read fails.
pub async fn check_schema(db: &Database, current_version: &str) -> Result<()> {
    check_minimum_migration(db)
        .await
        .map_err(|error| DbError::SchemaOlder {
            detail: error.to_string(),
        })?;

    if !has_table(db, "migrations").await? {
        return Err(DbError::NotHeadscale {
            detail: "it has no migrations table".to_owned(),
        });
    }

    let ids = migration_ids(db)
        .await
        .map_err(|error| DbError::Other(format!("reading migrations: {error}")))?;

    if ids.is_empty() {
        return Err(DbError::NotHeadscale {
            detail: "it records no migration".to_owned(),
        });
    }

    for migration in CURRENT_MIGRATIONS {
        if !ids.iter().any(|id| id == migration) {
            return Err(DbError::SchemaOlder {
                detail: format!("it lacks the migration {migration}"),
            });
        }
    }

    for id in &ids {
        if id == SCHEMA_INIT {
            continue;
        }
        let known =
            CURRENT_MIGRATIONS.contains(&id.as_str()) || RELEASED_MIGRATIONS.contains(&id.as_str());
        if !known {
            return Err(DbError::SchemaUnknown { id: id.clone() });
        }
    }

    check_version(db, current_version).await
}

/// `checkVersion` (`hscontrol/db/db.go:532-558`): the version rule of a
/// database opened as it is — the same major and minor version, or nothing.
///
/// # Errors
///
/// [`DbError::Version`] when another minor version last opened the database,
/// [`DbError::Other`] when a version does not parse, and the database's own
/// error when a read fails.
pub async fn check_version(db: &Database, current_version: &str) -> Result<()> {
    if is_dev(current_version) {
        return Ok(());
    }
    if !has_table(db, "database_versions").await? {
        return Ok(());
    }

    let Some(stored) = database_version(db).await? else {
        return Ok(());
    };
    if is_dev(&stored) {
        return Ok(());
    }

    let stored_version = parse_version(&stored)
        .map_err(|error| DbError::Other(format!("parsing stored database version: {error}")))?;
    let current = parse_version(current_version)
        .map_err(|error| DbError::Other(format!("parsing current version: {error}")))?;

    if current.major != stored_version.major || current.minor != stored_version.minor {
        return Err(DbError::Version {
            stored,
            current: current_version.to_owned(),
        });
    }

    Ok(())
}

/// `checkVersionUpgradePath` (`versioncheck.go:248-341`): the version rule a
/// **server** applies when it starts — one minor version up or down at most,
/// and never a major change.
///
/// Unlike the original it does not create `database_versions` when it is
/// missing: this crate creates nothing.
///
/// # Errors
///
/// [`DbError::Other`] when the change of version is not one the original
/// allows — a major change, more than one minor version up, or a downgrade —
/// and the database's own error when a read fails.
pub async fn check_version_upgrade_path(db: &Database, current_version: &str) -> Result<()> {
    if is_dev(current_version) {
        // A development build skips the check and preserves the stored
        // version for the next real versioned binary.
        return Ok(());
    }

    let Some(stored) = database_version(db).await? else {
        return Ok(());
    };
    if is_dev(&stored) {
        return Ok(());
    }

    let stored_version = parse_version(&stored)
        .map_err(|error| DbError::Other(format!("parsing stored database version: {error}")))?;
    let current = parse_version(current_version)
        .map_err(|error| DbError::Other(format!("parsing current version: {error}")))?;

    if current.major != stored_version.major {
        return Err(DbError::Other(format!(
            "headscale version {current_version} cannot be used with a database last used by \
             {stored}: major version change not supported"
        )));
    }

    let difference = i128::from(current.minor) - i128::from(stored_version.minor);
    match difference {
        0 | 1 => Ok(()),
        difference if difference > 1 => Err(DbError::Other(format!(
            "headscale version {current_version} cannot be used with a database last used by \
             {stored}, upgrading more than one minor version at a time is not supported, \
             please upgrade to the latest v{}.{}.x release first, then to {}, release page: \
             https://github.com/juanfont/headscale/releases: version upgrade not supported",
            stored_version.major,
            stored_version.minor + 1,
            current.as_string(),
        ))),
        _ => Err(DbError::Other(format!(
            "headscale version {current_version} cannot be used with a database last used by \
             {stored}, downgrading to a previous minor version is not supported, release page: \
             https://github.com/juanfont/headscale/releases: version downgrade not supported"
        ))),
    }
}

/// A parsed `major.minor.patch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    /// The major version.
    pub major: u64,
    /// The minor version.
    pub minor: u64,
    /// The patch version.
    pub patch: u64,
}

impl Version {
    /// `v<major>.<minor>.<patch>`, which is what the original's
    /// `current.String()` prints in the upgrade message.
    #[must_use]
    pub fn as_string(&self) -> String {
        format!("v{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// `parseVersion` (`versioncheck.go:62-174`): a leading `v`, then three
/// integers, with everything from the first `-` or `+` cut off.
///
/// The error text is the original's, because it reaches the operator.
///
/// # Errors
///
/// A `String` with the original's wording, when the text is empty, is `dev`,
/// does not hold three dot-separated numbers, or holds a number that does not
/// parse.
pub fn parse_version(text: &str) -> std::result::Result<Version, String> {
    if text.is_empty() || text == "dev" {
        return Err(format!("{text:?}: cannot parse version"));
    }

    let without_v = text.strip_prefix('v').unwrap_or(text);
    let core = without_v.split(['-', '+']).next().unwrap_or(without_v);

    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return Err(format!(
            "{text:?}: version does not follow semver major.minor.patch format"
        ));
    }

    let mut numbers = [0_u64; 3];
    for (index, (part, name)) in parts.iter().zip(["major", "minor", "patch"]).enumerate() {
        numbers[index] = part
            .parse::<u64>()
            .map_err(|error| format!("invalid {name} version in {text:?}: {error}"))?;
    }

    Ok(Version {
        major: numbers[0],
        minor: numbers[1],
        patch: numbers[2],
    })
}

/// `isDev` (`versioncheck.go:176-191`): a build without a version number.
///
/// A Go pseudo-version (`v0.29.1-0.20261203200604-f0c10b2a80a6`) counts as a
/// development build when its 14-digit timestamp is a real UTC time.
#[must_use]
pub fn is_dev(version: &str) -> bool {
    // `[-.](\d{14})-[0-9a-f]{12}$`: the 14 digits are preceded by a `-` or a
    // `.`, which is what tells a pseudo-version from a version that merely ends
    // in digits.
    const TIMESTAMP: usize = 14;

    if version.is_empty() || version == "dev" || version == "(devel)" {
        return true;
    }

    // `[-.](\d{14})-[0-9a-f]{12}$`
    let Some((head, tail)) = version.rsplit_once('-') else {
        return false;
    };
    if tail.len() != 12
        || !tail
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }

    let boundary = head.len() - TIMESTAMP;
    if !matches!(head.as_bytes()[boundary - 1], b'-' | b'.') {
        return false;
    }
    let digits = &head[boundary..];
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }

    pseudo_version_time_is_real(digits)
}

/// Whether 14 digits are a real `YYYYMMDDHHMMSS` in UTC, as
/// `time.Parse("20060102150405", …)` answers.
fn pseudo_version_time_is_real(digits: &str) -> bool {
    let Ok(year) = digits[0..4].parse::<i32>() else {
        return false;
    };
    let Ok(month) = digits[4..6].parse::<u32>() else {
        return false;
    };
    let Ok(day) = digits[6..8].parse::<u32>() else {
        return false;
    };
    let Ok(hour) = digits[8..10].parse::<u32>() else {
        return false;
    };
    let Ok(minute) = digits[10..12].parse::<u32>() else {
        return false;
    };
    let Ok(second) = digits[12..14].parse::<u32>() else {
        return false;
    };

    chrono::NaiveDate::from_ymd_opt(year, month, day).is_some()
        && chrono::NaiveTime::from_hms_opt(hour, minute, second).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ledger_lists_every_migration_of_the_current_build() {
        assert_eq!(CURRENT_MIGRATIONS.len(), 15);
        assert_eq!(RELEASED_MIGRATIONS.len(), 27);
        // The last released migration is the minimum the original accepts.
        assert_eq!(RELEASED_MIGRATIONS.last(), Some(&MINIMUM_MIGRATION_ID));
        // Nothing is in both lists.
        for released in RELEASED_MIGRATIONS {
            assert!(!CURRENT_MIGRATIONS.contains(&released), "{released}");
        }
    }

    #[test]
    fn versions_parse_the_way_the_original_parses_them() {
        assert_eq!(
            parse_version("v0.29.1"),
            Ok(Version {
                major: 0,
                minor: 29,
                patch: 1
            })
        );
        // Everything from the first `-` or `+` is cut off.
        assert_eq!(
            parse_version("v0.29.1-0.20261203200604-f0c10b2a80a6+dirty"),
            Ok(Version {
                major: 0,
                minor: 29,
                patch: 1
            })
        );
        assert_eq!(
            parse_version("0.30.0"),
            Ok(Version {
                major: 0,
                minor: 30,
                patch: 0
            })
        );
    }

    #[test]
    fn versions_that_are_not_semver_are_refused_with_the_originals_words() {
        assert_eq!(
            parse_version(""),
            Err("\"\": cannot parse version".to_owned())
        );
        assert_eq!(
            parse_version("dev"),
            Err("\"dev\": cannot parse version".to_owned())
        );
        assert_eq!(
            parse_version("v0.29"),
            Err("\"v0.29\": version does not follow semver major.minor.patch format".to_owned())
        );
        assert!(
            parse_version("v0.x.1")
                .unwrap_err()
                .starts_with("invalid minor version in \"v0.x.1\": ")
        );
    }

    #[test]
    fn development_builds_are_recognised() {
        assert!(is_dev(""));
        assert!(is_dev("dev"));
        assert!(is_dev("(devel)"));
        // A Go pseudo-version with a real timestamp.
        assert!(is_dev("v0.29.1-0.20261203200604-f0c10b2a80a6"));
        // A pseudo-version whose timestamp is not a time.
        assert!(!is_dev("v0.29.1-0.20261303200604-f0c10b2a80a6"));
        // A release, and a dirty build of one: the `+dirty` breaks the suffix.
        assert!(!is_dev("v0.29.1"));
        assert!(!is_dev("v0.29.1-0.20261203200604-f0c10b2a80a6+dirty"));
    }

    #[test]
    fn the_upgrade_message_names_the_release_to_stop_at() {
        let stored = parse_version("v0.28.3").expect("parses");
        let current = parse_version("v0.30.0").expect("parses");
        assert_eq!(current.as_string(), "v0.30.0");
        assert_eq!(stored.minor + 1, 29);
    }
}
