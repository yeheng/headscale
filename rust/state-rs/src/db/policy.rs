//! The policy of the control server: the original's `hscontrol/db/policy.go`.
//!
//! Only the newest row of `policies` is ever read, so a new policy replaces
//! the old ones instead of piling up: the original deletes every row with a
//! smaller id, and it deletes them hard (`Unscoped()`), so a soft-deleted row
//! goes too.

use crate::db::{Args, Database, Executor};
use crate::error::{DbError, Result};
use crate::time::GoTime;
use crate::types::{self, Policy};

/// A read of the `policies` table: the column list comes from `types::`.
fn policy_select(predicate: &str, tail: &str) -> String {
    format!(
        "SELECT {} FROM policies WHERE {predicate}{tail}",
        types::select_list(&types::POLICY_COLUMNS)
    )
}

/// `GetPolicy` (`hscontrol/db/policy.go:50-68`).
///
/// It answers the newest policy: the row with the greatest id that is not
/// soft-deleted.
///
/// # Errors
///
/// [`DbError::PolicyNotFound`] when there is no policy, and the database's own
/// error when the read fails.
pub async fn get_policy(ex: &mut Executor<'_>) -> Result<Policy> {
    let sql = policy_select("deleted_at IS NULL", " ORDER BY id DESC LIMIT 1");
    let row = ex
        .fetch_optional(&sql, Args::new())
        .await?
        .ok_or(DbError::PolicyNotFound)?;

    Policy::from_row(&row)
}

/// `SetPolicyContext` (`hscontrol/db/policy.go:20-40`).
///
/// It replaces the policy in the database, in one transaction: the row is
/// written and read back, and every older row is removed. Only the newest row
/// is ever read, so the older ones are removed rather than kept as history.
///
/// It takes the database and not an executor, because it owns the transaction:
/// the write and the removal of the older rows belong together. A caller that
/// already holds a transaction uses [`set_policy_in`].
///
/// # Errors
///
/// The database's own error when the write, the read or the removal fails.
pub async fn set_policy(db: &Database, data: &str) -> Result<Policy> {
    let mut tx = db.begin().await?;
    let policy = set_policy_in(&mut tx.executor(), data).await?;
    tx.commit().await?;

    Ok(policy)
}

/// `SetPolicyContext` (`hscontrol/db/policy.go:20-40`) on an executor the
/// caller owns.
///
/// It writes the row, reads it back and removes every older row. The caller
/// holds the transaction; [`set_policy`] is the variant that opens one.
///
/// # Errors
///
/// The database's own error when the write, the read or the removal fails.
pub async fn set_policy_in(ex: &mut Executor<'_>, data: &str) -> Result<Policy> {
    let now = GoTime::now_local();
    let policy = Policy {
        id: 0,
        created_at: Some(now.clone()),
        updated_at: Some(now),
        deleted_at: None,
        data: data.to_owned(),
    };

    let sql = types::insert_sql("policies", &types::POLICY_INSERT_COLUMNS);
    let args = types::policy_insert_args(&policy)?;
    let row = ex
        .fetch_optional(&sql, args)
        .await?
        .ok_or_else(|| DbError::Other("inserting the policy returned no row".to_owned()))?;
    let id = row.i64("id")?;

    let sql = policy_select("id = ? AND deleted_at IS NULL", "");
    let row = ex
        .fetch_optional(&sql, Args::new().int(id))
        .await?
        .ok_or(DbError::PolicyNotFound)?;

    // Unscoped: a soft delete would keep the data. Deleting by id never
    // removes a newer row from a concurrent writer.
    ex.execute("DELETE FROM policies WHERE id < ?", Args::new().int(id))
        .await?;

    Policy::from_row(&row)
}

/// `PolicyBytes` in the database mode (`hscontrol/db/policy.go:74-106`).
///
/// It answers the policy document, or nothing: a database without a policy and
/// a policy with an empty document both mean "no policy".
///
/// # Errors
///
/// The database's own error when the read fails.
pub async fn policy_data(ex: &mut Executor<'_>) -> Result<Option<String>> {
    match get_policy(ex).await {
        Ok(policy) => Ok(if policy.data.is_empty() {
            None
        } else {
            Some(policy.data)
        }),
        Err(DbError::PolicyNotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{EngineKind, render_sql};

    #[test]
    fn the_policy_statements_are_the_originals_shapes() {
        let newest = render_sql(
            &policy_select("deleted_at IS NULL", " ORDER BY id DESC LIMIT 1"),
            EngineKind::Sqlite,
        );
        assert_eq!(
            newest,
            "SELECT id, created_at, updated_at, deleted_at, data FROM policies \
             WHERE deleted_at IS NULL ORDER BY id DESC LIMIT 1"
        );

        let insert = render_sql(
            &types::insert_sql("policies", &types::POLICY_INSERT_COLUMNS),
            EngineKind::Postgres,
        );
        assert_eq!(
            insert,
            "INSERT INTO policies (created_at, updated_at, deleted_at, data) \
             VALUES (CAST($1 AS timestamptz), CAST($2 AS timestamptz), CAST($3 AS timestamptz), $4) \
             RETURNING id"
        );
    }
}
