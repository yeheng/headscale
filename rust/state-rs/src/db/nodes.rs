//! The node statements of the original's database.
//!
//! The original reaches its nodes through GORM (`hscontrol/db/node.go`); this
//! port writes its SQL out (ADR-014). Every statement is one template, built
//! from the column lists in [`crate::types`], and every value is bound by type
//! through [`crate::db::Args`], so a column can never drift out of order
//! between the SQL and its arguments.
//!
//! # What this port does not do
//!
//! - **It does not preload the associations.** The original reads a node with
//!   its `AuthKey`, the key's `User` and the node's `User` loaded
//!   (`preloadNode`, `hscontrol/db/node.go:35-40`). Those are associations the
//!   state layer resolves; this crate owns the columns of `nodes` alone.
//! - **It does not filter `deleted_at`.** A node is never soft-deleted: the
//!   column is in the schema but the original never writes it, and a delete is
//!   a hard `DELETE` (`hscontrol/types/node.go:221`).
//! - **It does not assume `given_name` is unique.** The gorm tag says
//!   `unique_index` (`hscontrol/types/node.go:163`), but the shipped schema
//!   has no such index, so the port neither relies on it nor adds it.
//!
//! Every function takes an [`Executor`], so the same statement serves a pool
//! and a step inside a transaction.

use tailcfg_rs::{MachineKey, NodeKey};

use crate::codec::GoAddr;
use crate::db::{Args, Executor};
use crate::error::{DbError, Result};
use crate::time::GoTime;
use crate::types::{self, Node};

/// The select list of a node row: every column of `nodes`, with the datetimes
/// marked so both engines hand them back as text.
fn select_columns() -> String {
    types::select_list(&types::NODE_COLUMNS)
}

/// The select list of a node row, with every column qualified by its table.
///
/// The ephemeral read joins `credentials`, which has columns of its own with
/// the same names (`id`, `created_at`), so an unqualified list would be
/// ambiguous.
fn qualified_select_columns() -> String {
    types::NODE_COLUMNS
        .iter()
        .map(|column| {
            let qualified = format!("nodes.{column}");
            if types::TIME_COLUMNS.contains(column) {
                format!("t({qualified})")
            } else {
                qualified
            }
        })
        .collect::<Vec<String>>()
        .join(", ")
}

/// `SELECT <node columns> FROM nodes<clause>`.
fn select_sql(clause: &str) -> String {
    format!("SELECT {} FROM nodes{clause}", select_columns())
}

/// The parameter marks of an `IN (…)` list: one `?` per id.
fn id_marks(count: usize) -> String {
    std::iter::repeat_n("?", count)
        .collect::<Vec<&str>>()
        .join(", ")
}

/// The ids as arguments, in the order of the marks.
fn id_args(ids: &[i64]) -> Args {
    let mut args = Args::new();
    for id in ids {
        args = args.int(*id);
    }
    args
}

/// The arguments of a peer read: the node itself first, then the peer ids,
/// in the order the statement names them.
fn peer_args(node_id: i64, peer_ids: &[i64]) -> Args {
    let mut args = Args::new().int(node_id);
    for id in peer_ids {
        args = args.int(*id);
    }
    args
}

/// Every node, or only the ones whose id is in `ids`.
///
/// `ListNodes` (`hscontrol/db/node.go:84-94`): gorm's `Where` with an empty
/// slice of ids emits no `WHERE` clause at all, so an empty `ids` reads every
/// node. The original does not order the rows, so this does not either.
///
/// # Errors
///
/// The database's own failure, or a column the port cannot read.
pub async fn list_nodes(ex: &mut Executor<'_>, ids: &[i64]) -> Result<Vec<Node>> {
    let (sql, args) = if ids.is_empty() {
        (select_sql(""), Args::new())
    } else {
        (
            select_sql(&format!(" WHERE id IN ({})", id_marks(ids.len()))),
            id_args(ids),
        )
    };

    let rows = ex.fetch_all(&sql, args).await?;
    rows.iter()
        .map(Node::from_row)
        .collect::<Result<Vec<Node>>>()
}

/// The peers of a node: every node but the node itself.
///
/// `ListPeers` (`hscontrol/db/node.go:61-74`). With no peer ids every other
/// node is a peer; with peer ids only those are. The original sorts the
/// result by id in Go (`hscontrol/db/node.go:71`), so this does too: the
/// database never orders a node list.
///
/// # Errors
///
/// The database's own failure, or a column the port cannot read.
pub async fn list_peers(
    ex: &mut Executor<'_>,
    node_id: i64,
    peer_ids: &[i64],
) -> Result<Vec<Node>> {
    let (clause, args) = if peer_ids.is_empty() {
        (" WHERE id <> ?".to_owned(), Args::new().int(node_id))
    } else {
        (
            format!(" WHERE id <> ? AND id IN ({})", id_marks(peer_ids.len())),
            peer_args(node_id, peer_ids),
        )
    };

    let rows = ex.fetch_all(&select_sql(&clause), args).await?;
    let mut nodes = rows
        .iter()
        .map(Node::from_row)
        .collect::<Result<Vec<Node>>>()?;
    nodes.sort_by_key(|node| node.id);
    Ok(nodes)
}

/// The nodes a user owns.
///
/// `State.ListNodesByUser` (`hscontrol/state/state.go:1803-1805`) answers this
/// from the in-memory `NodeStore`; the original has no database-level
/// counterpart, and this is the statement that serves it. A tagged node has no
/// `user_id` and belongs to no user, so it is not returned.
///
/// # Errors
///
/// The database's own failure, or a column the port cannot read.
pub async fn list_nodes_by_user(ex: &mut Executor<'_>, user_id: i64) -> Result<Vec<Node>> {
    let rows = ex
        .fetch_all(&select_sql(" WHERE user_id = ?"), Args::new().int(user_id))
        .await?;
    rows.iter()
        .map(Node::from_row)
        .collect::<Result<Vec<Node>>>()
}

/// The ephemeral nodes.
///
/// `ListEphemeralNodes` (`hscontrol/db/node.go:96-107`): the original joins
/// the node's `AuthKey`, so a node without a pre-auth key is not returned,
/// ephemeral or not. The join is the same one, on the credential the node's
/// `auth_key_id` points at.
///
/// # Errors
///
/// The database's own failure, or a column the port cannot read.
pub async fn list_ephemeral_nodes(ex: &mut Executor<'_>) -> Result<Vec<Node>> {
    let sql = format!(
        "SELECT {} FROM nodes \
         INNER JOIN credentials ON credentials.id = nodes.auth_key_id \
         WHERE nodes.ephemeral = true",
        qualified_select_columns()
    );

    let rows = ex.fetch_all(&sql, Args::new()).await?;
    rows.iter()
        .map(Node::from_row)
        .collect::<Result<Vec<Node>>>()
}

/// The node with this id.
///
/// `GetNodeByID` (`hscontrol/db/node.go:140-148`). The original does not
/// translate the miss, so a node that is not there is
/// [`DbError::RecordNotFound`], the text of `gorm.ErrRecordNotFound`.
///
/// # Errors
///
/// [`DbError::RecordNotFound`] when there is no node with that id, or the
/// database's own failure.
pub async fn get_node_by_id(ex: &mut Executor<'_>, id: i64) -> Result<Node> {
    let row = ex
        .fetch_optional(&select_sql(" WHERE id = ?"), Args::new().int(id))
        .await?;

    let Some(row) = row else {
        return Err(DbError::RecordNotFound);
    };

    Node::from_row(&row)
}

/// The node with this node key.
///
/// `GetNodeByNodeKey` (`hscontrol/db/node.go:155-166`). The column holds the
/// key as it goes on the wire, `nodekey:<64 hex digits>`. A node that is not
/// there is [`DbError::RecordNotFound`], as in the original.
///
/// # Errors
///
/// [`DbError::RecordNotFound`] when there is no node with that node key, or
/// the database's own failure.
pub async fn get_node_by_node_key(ex: &mut Executor<'_>, node_key: &NodeKey) -> Result<Node> {
    let row = ex
        .fetch_optional(
            &select_sql(" WHERE node_key = ?"),
            Args::new().text(node_key.to_wire()),
        )
        .await?;

    let Some(row) = row else {
        return Err(DbError::RecordNotFound);
    };

    Node::from_row(&row)
}

/// The node with this machine key, if there is one.
///
/// The original does not look a machine key up in the database during a
/// registration: the state layer answers from the in-memory `NodeStore`
/// index (`hscontrol/state/node_store.go:224,1109-1113`,
/// `hscontrol/state/state.go:4371`), which is built from the nodes the
/// database holds. The only database-level machine-key lookup of the original
/// is the one of the test registration helper, which matches a machine key
/// **and** a user (`hscontrol/db/node.go:249`).
///
/// This is that lookup, narrowed to the machine key, for a caller that holds
/// no `NodeStore`: it answers with the first node of the machine key, in id
/// order, the way gorm's `First` answers. A machine key can belong to several
/// nodes — one per user (`hscontrol/db/node.go:244-245`) — so a caller that
/// needs all of them has to ask for them.
///
/// # Errors
///
/// The database's own failure, or a column the port cannot read.
pub async fn find_node_by_machine_key(
    ex: &mut Executor<'_>,
    machine_key: &MachineKey,
) -> Result<Option<Node>> {
    let row = ex
        .fetch_optional(
            &select_sql(" WHERE machine_key = ? ORDER BY id"),
            Args::new().text(machine_key.to_wire()),
        )
        .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    Ok(Some(Node::from_row(&row)?))
}

/// The node a user owns under this hostname.
///
/// `getNode` (`hscontrol/db/node.go:116-133`). The original translates the
/// miss, so a node that is not there is [`DbError::NodeNotFound`].
///
/// # Errors
///
/// [`DbError::NodeNotFound`] when the user owns no node with that hostname,
/// or the database's own failure.
pub async fn get_node_by_user_and_hostname(
    ex: &mut Executor<'_>,
    user_id: i64,
    hostname: &str,
) -> Result<Node> {
    let row = ex
        .fetch_optional(
            &select_sql(" WHERE user_id = ? AND hostname = ?"),
            Args::new().int(user_id).text(hostname),
        )
        .await?;

    let Some(row) = row else {
        return Err(DbError::NodeNotFound);
    };

    Node::from_row(&row)
}

/// Writes a node and answers with its new id.
///
/// The registration writes the node with `Save`
/// (`hscontrol/state/state.go:4043-4047`), which is an insert for a node that
/// has no id yet. GORM sets `created_at` and `updated_at` itself for a new
/// row, so this does too when the node carries none: the port writes
/// [`GoTime::now_local()`], the local time gorm's clock writes.
///
/// `auth_key_id` and `created_by_user_id` are written here and only here: the
/// update leaves them alone (`hscontrol/state/state.go:96-99`).
///
/// # Errors
///
/// The database's own failure, or a column of the node the port cannot write.
pub async fn insert_node(ex: &mut Executor<'_>, node: &Node) -> Result<i64> {
    let mut node = node.clone();
    let now = GoTime::now_local();
    if node.created_at.is_none() {
        node.created_at = Some(now.clone());
    }
    if node.updated_at.is_none() {
        node.updated_at = Some(now);
    }

    let sql = types::insert_sql("nodes", &types::NODE_INSERT_COLUMNS);
    let args = types::node_insert_args(&node)?;

    let row = ex.fetch_optional(&sql, args).await?;

    let Some(row) = row else {
        // INFALLIBLE: the insert succeeded, so RETURNING gives the new id.
        return Err(DbError::Other(
            "the insert of a node returned no id".to_owned(),
        ));
    };

    row.i64("id")
}

/// Writes the node's columns and answers with the number of rows changed.
///
/// The original writes the node with the column list of
/// `nodeUpdateColumns` (`hscontrol/state/state.go:101-122`), through
/// `tx.Select(columns).Updates(node)` (`hscontrol/state/state.go:1297-1298`).
/// The list is [`types::NODE_UPDATE_COLUMNS`], so `auth_key_id` and
/// `created_by_user_id` are not written back.
///
/// The caller sets `updated_at`: the column is in the list, and the original's
/// write carries the value the caller put on the node.
///
/// # Errors
///
/// The database's own failure, or a column of the node the port cannot write.
pub async fn update_node(ex: &mut Executor<'_>, node: &Node) -> Result<u64> {
    let sql = types::update_sql("nodes", &types::NODE_UPDATE_COLUMNS);
    let args = types::node_update_args(node)?;

    ex.execute(&sql, args).await
}

/// Writes the node's `last_seen`.
///
/// `SetLastSeen` (`hscontrol/db/node.go:178-180`). GORM's `Update` also
/// writes `updated_at`, so this does.
///
/// # Errors
///
/// The database's own failure.
pub async fn set_last_seen(ex: &mut Executor<'_>, node_id: i64, last_seen: &GoTime) -> Result<u64> {
    let now = GoTime::now_local();
    let args = Args::new().time(last_seen).time(&now).int(node_id);

    ex.execute(
        "UPDATE nodes SET last_seen = ?t, updated_at = ?t WHERE id = ?",
        args,
    )
    .await
}

/// Writes the node's `expiry`, or clears it.
///
/// `NodeSetExpiry` (`hscontrol/db/node.go:190-192`): a `nil` expiry disables
/// the node's expiry. GORM's `Update` also writes `updated_at`, so this does.
///
/// # Errors
///
/// The database's own failure.
pub async fn set_expiry(
    ex: &mut Executor<'_>,
    node_id: i64,
    expiry: Option<&GoTime>,
) -> Result<u64> {
    let now = GoTime::now_local();
    let args = Args::new().opt_time(expiry).time(&now).int(node_id);

    ex.execute(
        "UPDATE nodes SET expiry = ?t, updated_at = ?t WHERE id = ?",
        args,
    )
    .await
}

/// Writes the node's `node_key`.
///
/// `NodeSetNodeKey` (`hscontrol/db/node.go:308-312`). GORM's `Updates` also
/// writes `updated_at`, so this does.
///
/// # Errors
///
/// The database's own failure.
pub async fn set_node_key(ex: &mut Executor<'_>, node_id: i64, node_key: &NodeKey) -> Result<u64> {
    let now = GoTime::now_local();
    let args = Args::new().text(node_key.to_wire()).time(&now).int(node_id);

    ex.execute(
        "UPDATE nodes SET node_key = ?, updated_at = ?t WHERE id = ?",
        args,
    )
    .await
}

/// Writes the node's `machine_key`.
///
/// `NodeSetMachineKey` (`hscontrol/db/node.go:324-332`). GORM's `Updates` also
/// writes `updated_at`, so this does.
///
/// # Errors
///
/// The database's own failure.
pub async fn set_machine_key(
    ex: &mut Executor<'_>,
    node_id: i64,
    machine_key: &MachineKey,
) -> Result<u64> {
    let now = GoTime::now_local();
    let args = Args::new()
        .text(machine_key.to_wire())
        .time(&now)
        .int(node_id);

    ex.execute(
        "UPDATE nodes SET machine_key = ?, updated_at = ?t WHERE id = ?",
        args,
    )
    .await
}

/// Writes the node's `last_control_address`.
///
/// `State.SetLastControlAddress` (`hscontrol/state/state.go:127-156`) persists
/// that one column only (`hscontrol/state/state.go:153`). GORM's `Updates`
/// also writes `updated_at`, even when the write is restricted to one column,
/// so this does.
///
/// # Errors
///
/// The database's own failure.
pub async fn set_last_control_address(
    ex: &mut Executor<'_>,
    node_id: i64,
    address: &GoAddr,
) -> Result<u64> {
    let now = GoTime::now_local();
    let args = Args::new()
        .text(address.to_string())
        .time(&now)
        .int(node_id);

    ex.execute(
        "UPDATE nodes SET last_control_address = ?, updated_at = ?t WHERE id = ?",
        args,
    )
    .await
}

/// Deletes the node.
///
/// `DeleteNode` (`hscontrol/db/node.go:204-218`): the original deletes the
/// row for real (`Unscoped`), because a node is never soft-deleted. A node
/// that is already gone is [`DbError::NodeNotFound`], so only the call that
/// removed it acts on the deletion.
///
/// # Errors
///
/// [`DbError::NodeNotFound`] when there is no node with that id, or the
/// database's own failure.
pub async fn delete_node(ex: &mut Executor<'_>, id: i64) -> Result<()> {
    let affected = ex
        .execute("DELETE FROM nodes WHERE id = ?", Args::new().int(id))
        .await?;

    if affected == 0 {
        return Err(DbError::NodeNotFound);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::EngineKind;

    #[test]
    fn an_empty_id_list_marks_nothing() {
        assert_eq!(id_marks(0), "");
        assert_eq!(id_marks(1), "?");
        assert_eq!(id_marks(3), "?, ?, ?");
    }

    #[test]
    fn a_read_without_a_clause_has_no_where() {
        let sql = select_sql("");
        assert!(sql.starts_with("SELECT id, machine_key, node_key,"));
        assert!(sql.ends_with(" FROM nodes"));
        assert!(!sql.contains("WHERE"));

        let filtered = select_sql(" WHERE id IN (?, ?)");
        assert!(filtered.ends_with(" FROM nodes WHERE id IN (?, ?)"));
    }

    #[test]
    fn the_id_arguments_follow_the_marks() {
        let args = id_args(&[3, 5]);
        assert_eq!(
            args.values(),
            [crate::db::Value::Int(3), crate::db::Value::Int(5)]
        );
    }

    #[test]
    fn the_joined_select_list_is_qualified() {
        let list = qualified_select_columns();
        assert!(list.starts_with("nodes.id, nodes.machine_key,"));
        // The datetimes stay marked, so PostgreSQL hands them back as text.
        assert!(list.contains("t(nodes.created_at)"));
        assert!(list.contains("t(nodes.updated_at)"));
        assert!(list.contains("t(nodes.last_seen)"));
    }

    #[test]
    fn the_ephemeral_read_joins_the_credential() {
        let sql = format!(
            "SELECT {} FROM nodes \
             INNER JOIN credentials ON credentials.id = nodes.auth_key_id \
             WHERE nodes.ephemeral = true",
            qualified_select_columns()
        );

        assert!(sql.contains("INNER JOIN credentials ON credentials.id = nodes.auth_key_id"));
        assert!(sql.contains("WHERE nodes.ephemeral = true"));

        // The join makes `id` and `created_at` ambiguous, so the columns are
        // qualified and the datetimes are still marked.
        assert!(sql.contains("nodes.id"));
        assert!(sql.contains("t(nodes.created_at)"));
    }

    #[test]
    fn the_statements_render_for_both_engines() {
        let sql = select_sql(" WHERE id IN (?)");

        // SQLite reads the datetimes as the text it stored them as.
        let sqlite = crate::db::render_sql(&sql, EngineKind::Sqlite);
        assert!(!sqlite.contains("t("));
        assert!(sqlite.ends_with("FROM nodes WHERE id IN (?)"));
        assert!(sqlite.contains("created_at, updated_at, deleted_at"));

        // PostgreSQL hands them back as text.
        let postgres = crate::db::render_sql(&sql, EngineKind::Postgres);
        assert!(postgres.ends_with("FROM nodes WHERE id IN ($1)"));
        assert!(postgres.contains("(created_at)::text"));

        let update = "UPDATE nodes SET last_seen = ?t, updated_at = ?t WHERE id = ?";
        assert_eq!(
            crate::db::render_sql(update, EngineKind::Postgres),
            "UPDATE nodes SET last_seen = CAST($1 AS timestamptz), \
             updated_at = CAST($2 AS timestamptz) WHERE id = $3"
        );
    }
}
