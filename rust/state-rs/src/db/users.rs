//! The users of the control server: the original's `hscontrol/db/users.go`.
//!
//! The original reaches its users through GORM, which soft-deletes them: every
//! read filters `deleted_at IS NULL`, and only an `Unscoped()` delete removes
//! the row. The port writes its SQL out (ADR-014), so the filter is in every
//! statement here.
//!
//! A user is named by three texts — the name, the email and the provider
//! identifier — and the policy matches a user by them. Two users may not hold
//! the same text: [`check_local_user_texts`] refuses it, and the schema's three
//! unique indexes (`idx_provider_identifier`, `idx_name_provider_identifier`,
//! `idx_name_no_provider_identifier`) enforce it underneath.
//!
//! The synthetic "tagged devices" user (`types.TaggedDevices`, id 2147455555)
//! is never a row in `users`: it is a rendering of the tagged nodes, and
//! nothing here creates one.

use crate::db::{Args, EngineKind, Executor};
use crate::error::{DbError, Result};
use crate::time::GoTime;
use crate::types::{self, Credential, CredentialKind, Node, User};

/// `util.RegisterMethodOIDC` (`hscontrol/util/const.go:5`).
const REGISTER_METHOD_OIDC: &str = "oidc";

/// `idsPerStatement` (`hscontrol/db/credential.go:109`): how many ids one
/// statement binds.
const IDS_PER_STATEMENT: usize = 1000;

/// What a user's delete removes with it (`hscontrol/db/users.go:140-147`).
///
/// The nodes and the keys are in id order, revoked and expired keys included.
/// A tagged key is owned by its tags, so it is not in `auth_keys` and the
/// delete leaves it alone.
#[derive(Clone, Debug, PartialEq)]
pub struct UserContents {
    /// The user itself.
    pub user: User,
    /// The nodes the user owns, in id order.
    pub nodes: Vec<Node>,
    /// The ids of the user's untagged pre-auth keys, in id order.
    pub auth_keys: Vec<i64>,
    /// The ids of the user's API keys, in id order.
    pub api_keys: Vec<i64>,
}

/// The filter [`list_users`] and [`list_users_page`] apply.
///
/// It is the original's `*types.User` filter (`hscontrol/db/users.go:369`):
/// every field that is not its zero value adds an `=` condition. An empty text
/// is a zero value and does not filter, and the id `0` does not filter.
///
/// `provider_identifier` is the original's `sql.NullString`: `None` is its zero
/// value and does not filter, `Some("")` filters on the empty text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserFilter {
    /// `id`.
    pub id: i64,
    /// `name`.
    pub name: String,
    /// `display_name`.
    pub display_name: String,
    /// `email`.
    pub email: String,
    /// `provider_identifier`.
    pub provider_identifier: Option<String>,
    /// `provider`.
    pub provider: String,
    /// `profile_pic_url`.
    pub profile_pic_url: String,
}

impl UserFilter {
    /// The conditions of the filter, and their parameters, in the order the
    /// conditions are written.
    fn conditions(&self) -> (Vec<&'static str>, Args) {
        let mut columns: Vec<&'static str> = Vec::new();
        let mut args = Args::new();

        if self.id != 0 {
            columns.push("id");
            args = args.int(self.id);
        }
        if !self.name.is_empty() {
            columns.push("name");
            args = args.text(self.name.clone());
        }
        if !self.display_name.is_empty() {
            columns.push("display_name");
            args = args.text(self.display_name.clone());
        }
        if !self.email.is_empty() {
            columns.push("email");
            args = args.text(self.email.clone());
        }
        if let Some(identifier) = &self.provider_identifier {
            columns.push("provider_identifier");
            args = args.text(identifier.clone());
        }
        if !self.provider.is_empty() {
            columns.push("provider");
            args = args.text(self.provider.clone());
        }
        if !self.profile_pic_url.is_empty() {
            columns.push("profile_pic_url");
            args = args.text(self.profile_pic_url.clone());
        }

        (columns, args)
    }
}

/// The predicate of a filtered read: the filter's conditions and the
/// soft-delete filter, in the original's order.
fn filter_predicate(columns: &[&str]) -> String {
    let mut parts: Vec<String> = columns
        .iter()
        .map(|column| format!("{column} = ?"))
        .collect();
    parts.push("deleted_at IS NULL".to_owned());
    parts.join(" AND ")
}

/// A read of the `users` table: the column list comes from `types::`.
fn user_select(predicate: &str, tail: &str) -> String {
    format!(
        "SELECT {} FROM users WHERE {predicate}{tail}",
        types::select_list(&types::USER_COLUMNS)
    )
}

/// A read of the `nodes` table: the column list comes from `types::`.
fn node_select(predicate: &str, tail: &str) -> String {
    format!(
        "SELECT {} FROM nodes WHERE {predicate}{tail}",
        types::select_list(&types::NODE_COLUMNS)
    )
}

/// A read of the `credentials` table: the column list comes from `types::`.
fn credential_select(predicate: &str, tail: &str) -> String {
    format!(
        "SELECT {} FROM credentials WHERE {predicate}{tail}",
        types::select_list(&types::CREDENTIAL_COLUMNS)
    )
}

/// The `FOR UPDATE` the original's lock clause adds (`hscontrol/db/users.go:170-176`).
///
/// Only PostgreSQL has it: the SQLite driver drops the clause, so it is
/// rendered for PostgreSQL only.
fn lock_clause(kind: EngineKind, lock: bool) -> &'static str {
    if lock && kind == EngineKind::Postgres {
        " FOR UPDATE"
    } else {
        ""
    }
}

/// The placeholders of an `IN` list of `count` ids.
fn placeholders(count: usize) -> String {
    vec!["?"; count].join(", ")
}

/// `util.ValidateUsername` (`hscontrol/util/dns.go:31-61`).
///
/// A username is at least two characters long, starts with a letter and holds
/// only letters, digits, `-`, `.`, `_` and one `@`.
///
/// This duplicates the export `rust/util-rs` already has
/// (`port::validate_username`): that crate declares `rust-version = 1.97` and
/// this one declares `1.92`, so the dependency cannot be taken yet (see
/// `rust/MAP.md`, open question 3). When the MSRV question is settled, this
/// becomes a call into `util-rs`.
///
/// # Errors
///
/// The original's errors, with the original's words:
/// [`DbError::UsernameTooShort`], [`DbError::UsernameMustStartLetter`],
/// [`DbError::UsernameTooManyAt`] and [`DbError::UsernameInvalidChar`].
pub fn validate_username(name: &str) -> Result<()> {
    // `utf8.DecodeRuneInString`'s width against the string's length in bytes:
    // the test counts runes, not bytes, so one rune of any width is too short.
    let first = name.chars().next();
    let width = first.map_or(0, char::len_utf8);
    if width == name.len() {
        return Err(DbError::UsernameTooShort);
    }

    if !first.is_some_and(is_letter) {
        return Err(DbError::UsernameMustStartLetter);
    }

    let mut at_count = 0_usize;

    for character in name.chars() {
        if is_letter(character) || is_digit(character) || matches!(character, '-' | '.' | '_') {
            continue;
        }
        if character == '@' {
            at_count += 1;
            if at_count > 1 {
                return Err(DbError::UsernameTooManyAt);
            }
            continue;
        }
        return Err(DbError::UsernameInvalidChar { character });
    }

    Ok(())
}

/// `CheckLocalUserTexts` (`hscontrol/db/users.go:63-96`).
///
/// It refuses the name or the email of the local user `id` (0 for a new one)
/// when it equals the name, the email or the provider identifier of another
/// user. The policy names a user by these texts, and a second user with one of
/// them either takes the rule or makes it match nobody. An empty text is not
/// checked: the caller passes only what it changes, so old rows that clash
/// already can still be edited and repaired. The name is checked first. Case
/// is ignored, which is wider than the policy's exact compare: the safe side.
///
/// It reads every live user, as the policy manager holds them all anyway.
///
/// # Errors
///
/// [`DbError::UserNameTaken`] when the name is taken, [`DbError::UserEmailTaken`]
/// when the email is taken, and the database's own error when the read fails.
pub async fn check_local_user_texts(
    ex: &mut Executor<'_>,
    id: i64,
    name: &str,
    email: &str,
) -> Result<()> {
    if name.is_empty() && email.is_empty() {
        return Ok(());
    }

    let rows = ex
        .fetch_all(&user_select("deleted_at IS NULL", ""), Args::new())
        .await?;

    for (text, error) in [
        (name, DbError::UserNameTaken),
        (email, DbError::UserEmailTaken),
    ] {
        if text.is_empty() {
            continue;
        }

        for row in &rows {
            let other = User::from_row(row)?;
            if other.id == id {
                continue;
            }

            if equal_fold(&other.name, text)
                || equal_fold(&other.email, text)
                || other
                    .provider_identifier
                    .as_deref()
                    .is_some_and(|identifier| equal_fold(identifier, text))
            {
                return Err(error);
            }
        }
    }

    Ok(())
}

/// `CreateUser` (`hscontrol/db/users.go:106-118`).
///
/// It validates the name and writes the row, and answers the id the database
/// gave it. The original sets `created_at` and `updated_at` itself, so the
/// port does the same.
///
/// # Errors
///
/// The original's errors, with the original's words: the errors of
/// [`validate_username`], and the database's own error when the write fails.
/// A name that another user holds is refused by the database's unique index,
/// and the driver's error surfaces as it is.
pub async fn create_user(ex: &mut Executor<'_>, user: &User) -> Result<i64> {
    validate_username(&user.name)?;

    let now = GoTime::now_local();
    let mut row = user.clone();
    if row.created_at.is_none() {
        row.created_at = Some(now.clone());
    }
    if row.updated_at.is_none() {
        row.updated_at = Some(now);
    }

    let sql = types::insert_sql("users", &types::USER_INSERT_COLUMNS);
    let args = types::user_insert_args(&row)?;
    let row = ex
        .fetch_optional(&sql, args)
        .await?
        .ok_or_else(|| DbError::Other("inserting the user returned no row".to_owned()))?;

    row.i64("id")
}

/// `GetUserByID` (`hscontrol/db/users.go:335-337`).
///
/// # Errors
///
/// [`DbError::UserNotFound`] when there is no such user, and the database's
/// own error when the read fails.
pub async fn get_user_by_id(ex: &mut Executor<'_>, id: i64) -> Result<User> {
    let sql = user_select("id = ? AND deleted_at IS NULL", " ORDER BY id LIMIT 1");
    let row = ex
        .fetch_optional(&sql, Args::new().int(id))
        .await?
        .ok_or(DbError::UserNotFound)?;

    User::from_row(&row)
}

/// `GetUserByName` (`hscontrol/db/users.go:398-413`).
///
/// It answers a user if the name is unique, and refuses it otherwise.
///
/// # Errors
///
/// [`DbError::UserNotFound`] when no user holds the name,
/// [`DbError::UserNotUnique`] when more than one does, and the database's own
/// error when the read fails.
pub async fn get_user_by_name(ex: &mut Executor<'_>, name: &str) -> Result<User> {
    let sql = user_select("name = ? AND deleted_at IS NULL", "");
    let rows = ex.fetch_all(&sql, Args::new().text(name)).await?;

    match rows.len() {
        0 => Err(DbError::UserNotFound),
        1 => User::from_row(&rows[0]),
        found => Err(DbError::UserNotUnique { found }),
    }
}

/// `GetUserByOIDCIdentifier` (`hscontrol/db/users.go:345-347`).
///
/// # Errors
///
/// [`DbError::UserNotFound`] when there is no such user, and the database's
/// own error when the read fails.
pub async fn get_user_by_oidc_identifier(ex: &mut Executor<'_>, identifier: &str) -> Result<User> {
    let sql = user_select(
        "provider_identifier = ? AND deleted_at IS NULL",
        " ORDER BY id LIMIT 1",
    );
    let row = ex
        .fetch_optional(&sql, Args::new().text(identifier))
        .await?
        .ok_or(DbError::UserNotFound)?;

    User::from_row(&row)
}

/// `ListUsers` (`hscontrol/db/users.go:369-378`).
///
/// It answers the live users that match every field of the filter that is not
/// its zero value, in no particular order.
///
/// # Errors
///
/// The database's own error when the read fails.
pub async fn list_users(ex: &mut Executor<'_>, filter: &UserFilter) -> Result<Vec<User>> {
    let (columns, args) = filter.conditions();
    let sql = user_select(&filter_predicate(&columns), "");
    let rows = ex.fetch_all(&sql, args).await?;

    rows.iter().map(User::from_row).collect()
}

/// `ListUsersPage` (`hscontrol/db/users.go:383-392`).
///
/// It answers at most `limit` users that match every non-empty field of the
/// filter, in id order, from the first id above `after`. A caller asks for one
/// row more than it shows, to learn whether more follow.
///
/// # Errors
///
/// The database's own error when the read fails.
pub async fn list_users_page(
    ex: &mut Executor<'_>,
    filter: &UserFilter,
    after: i64,
    limit: i64,
) -> Result<Vec<User>> {
    let (columns, args) = filter.conditions();
    let sql = user_select(
        &filter_predicate(&columns),
        " AND id > ? ORDER BY id LIMIT ?",
    );
    let rows = ex.fetch_all(&sql, args.int(after).int(limit)).await?;

    rows.iter().map(User::from_row).collect()
}

/// `GetUsersByIDs` (`hscontrol/db/users.go:354-366`).
///
/// It reads the users with the ids in one query. An empty list answers an
/// empty list without a query at all.
///
/// # Errors
///
/// The database's own error when the read fails.
pub async fn get_users_by_ids(ex: &mut Executor<'_>, ids: &[i64]) -> Result<Vec<User>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }

    let sql = user_select(
        &format!("id IN ({}) AND deleted_at IS NULL", placeholders(ids.len())),
        "",
    );
    let mut args = Args::new();
    for id in ids {
        args = args.int(*id);
    }

    let rows = ex.fetch_all(&sql, args).await?;

    rows.iter().map(User::from_row).collect()
}

/// The update of a user (`hscontrol/state/state.go:846`).
///
/// It writes every column, as the original's `Select("*")` does, so a field
/// cleared to its zero value is written too. The original sets `updated_at`
/// itself, so the port does the same.
///
/// # Errors
///
/// [`DbError::UserNotFound`] when the row is gone — a delete that committed
/// after the read leaves nothing to update — and the database's own error
/// when the write fails.
pub async fn update_user(ex: &mut Executor<'_>, user: &User) -> Result<u64> {
    let now = GoTime::now_local();

    let mut args = Args::new();
    for column in types::USER_UPDATE_COLUMNS {
        if column == "updated_at" {
            args = args.time(&now);
        } else {
            args = args.push(user.column_value(column)?);
        }
    }
    args = args.int(user.id);

    let sql = types::update_sql("users", &types::USER_UPDATE_COLUMNS);
    let affected = ex.execute(&sql, args).await?;

    if affected == 0 {
        return Err(DbError::UserNotFound);
    }

    Ok(affected)
}

/// `RenameUser` (`hscontrol/db/users.go:307-329`).
///
/// It renames a user. A user of an identity provider takes its name from the
/// provider, so it cannot be renamed.
///
/// # Errors
///
/// The original's errors, with the original's words: the errors of
/// [`validate_username`], [`DbError::CannotChangeOidcUser`] for a user of an
/// identity provider, [`DbError::UserNotFound`] when there is no such user,
/// and the database's own error when the write fails.
pub async fn rename_user(ex: &mut Executor<'_>, id: i64, new_name: &str) -> Result<()> {
    let user = get_user_by_id(ex, id).await?;

    validate_username(new_name)?;

    if user.provider == REGISTER_METHOD_OIDC {
        return Err(DbError::CannotChangeOidcUser);
    }

    let now = GoTime::now_local();
    ex.execute(
        "UPDATE users SET name = ?, updated_at = ?t WHERE id = ?",
        Args::new().text(new_name).time(&now).int(id),
    )
    .await?;

    Ok(())
}

/// The soft delete of a user.
///
/// The original deletes a user hard (`hscontrol/db/users.go:274`), but the
/// schema soft-deletes it: `users.deleted_at` is there, and every read filters
/// it. This is the write that sets it.
///
/// # Errors
///
/// The database's own error when the write fails.
pub async fn soft_delete_user(ex: &mut Executor<'_>, id: i64) -> Result<u64> {
    let now = GoTime::now_local();

    ex.execute(
        "UPDATE users SET deleted_at = ?t, updated_at = ?t WHERE id = ? AND deleted_at IS NULL",
        Args::new().time(&now).time(&now).int(id),
    )
    .await
}

/// `userContents` (`hscontrol/db/users.go:169-210`).
///
/// It reads the user and what its delete removes: the nodes the user owns and
/// the keys it owns. With `lock`, the rows of the user and of its keys are
/// locked for update, so a write that names the user waits and then finds it
/// gone.
///
/// The nodes are sorted by id here, in Rust: the original sorts them in Go
/// (`hscontrol/db/users.go:188`), and a sort in SQL would compare the ids as
/// they are stored.
///
/// # Errors
///
/// [`DbError::UserNotFound`] when there is no such user, the database's own
/// error when a read fails, and the original's wrapper — "reading the keys of
/// the user: …" — around the read of the keys.
pub async fn user_contents(ex: &mut Executor<'_>, id: i64, lock: bool) -> Result<UserContents> {
    let locking = lock_clause(ex.kind(), lock);

    let user_sql = user_select(
        "id = ? AND deleted_at IS NULL",
        &format!(" ORDER BY id LIMIT 1{locking}"),
    );
    let row = ex
        .fetch_optional(&user_sql, Args::new().int(id))
        .await?
        .ok_or(DbError::UserNotFound)?;
    let user = User::from_row(&row)?;

    let nodes_sql = node_select("user_id = ?", "");
    let rows = ex.fetch_all(&nodes_sql, Args::new().int(id)).await?;
    let mut nodes = rows
        .iter()
        .map(Node::from_row)
        .collect::<Result<Vec<Node>>>()?;
    nodes.sort_by_key(|node| node.id);

    let keys_sql = credential_select(
        "user_id = ? AND kind IN (?, ?)",
        &format!(" ORDER BY id{locking}"),
    );
    let rows = ex
        .fetch_all(
            &keys_sql,
            Args::new()
                .int(id)
                .text(CredentialKind::PreAuthKey.as_str())
                .text(CredentialKind::ApiKey.as_str()),
        )
        .await
        .map_err(|error| DbError::wrapped("reading the keys of the user", error))?;
    let keys = rows
        .iter()
        .map(Credential::from_row)
        .collect::<Result<Vec<Credential>>>()?;

    let mut auth_keys: Vec<i64> = Vec::new();
    let mut api_keys: Vec<i64> = Vec::new();
    for key in keys {
        if key.kind == CredentialKind::ApiKey {
            api_keys.push(key.id);
        } else if !key.is_tagged() {
            // A tagged key belongs to its tags, not to the user.
            auth_keys.push(key.id);
        }
    }

    Ok(UserContents {
        user,
        nodes,
        auth_keys,
        api_keys,
    })
}

/// `DestroyUserContents` (`hscontrol/db/users.go:239-274`).
///
/// It removes the user's nodes and its keys, and then the user. A node that
/// still refers to one of the auth keys loses the reference; the nodes and
/// keys the user made stay and no longer know by whom.
///
/// The ids go in pieces of [`IDS_PER_STATEMENT`], as the original's `inPieces`
/// does, so that no statement binds more ids than a database takes.
///
/// # Errors
///
/// The original's wrappers, with the original's words — "deleting the nodes of
/// the user: …", "clearing `auth_key_id` on nodes: …", "deleting the keys of
/// the user: …" and "forgetting the user in `<table>.created_by_user_id`: …"
/// — and the database's own error when the delete of the user fails.
pub async fn destroy_user_contents(ex: &mut Executor<'_>, contents: &UserContents) -> Result<()> {
    let mut node_ids: Vec<i64> = contents.nodes.iter().map(|node| node.id).collect();
    node_ids.sort_unstable();

    for piece in node_ids.chunks(IDS_PER_STATEMENT) {
        ex.execute(
            &format!(
                "DELETE FROM nodes WHERE id IN ({})",
                placeholders(piece.len())
            ),
            ids_args(piece),
        )
        .await
        .map_err(|error| DbError::wrapped("deleting the nodes of the user", error))?;
    }

    let mut auth_key_ids = contents.auth_keys.clone();
    auth_key_ids.sort_unstable();

    for piece in auth_key_ids.chunks(IDS_PER_STATEMENT) {
        ex.execute(
            &format!(
                "UPDATE nodes SET auth_key_id = NULL WHERE auth_key_id IN ({})",
                placeholders(piece.len())
            ),
            ids_args(piece),
        )
        .await
        .map_err(|error| DbError::wrapped("clearing auth_key_id on nodes", error))?;
    }

    let mut key_ids = contents.auth_keys.clone();
    key_ids.extend(contents.api_keys.iter().copied());
    key_ids.sort_unstable();

    for piece in key_ids.chunks(IDS_PER_STATEMENT) {
        ex.execute(
            &format!(
                "DELETE FROM credentials WHERE id IN ({})",
                placeholders(piece.len())
            ),
            ids_args(piece),
        )
        .await
        .map_err(|error| DbError::wrapped("deleting the keys of the user", error))?;
    }

    for table in ["nodes", "credentials"] {
        ex.execute(
            &format!("UPDATE {table} SET created_by_user_id = NULL WHERE created_by_user_id = ?"),
            Args::new().int(contents.user.id),
        )
        .await
        .map_err(|error| {
            DbError::wrapped(
                format!("forgetting the user in {table}.created_by_user_id"),
                error,
            )
        })?;
    }

    ex.execute(
        "DELETE FROM users WHERE id = ?",
        Args::new().int(contents.user.id),
    )
    .await?;

    Ok(())
}

/// The parameters of a statement that binds a piece of ids.
fn ids_args(ids: &[i64]) -> Args {
    let mut args = Args::new();
    for id in ids {
        args = args.int(*id);
    }
    args
}

/// Go's `strings.EqualFold` (`hscontrol/db/users.go:88`).
///
/// The original compares the texts of two users case-insensitively, and Go's
/// compare folds the case of every rune, not only of the ASCII ones. This
/// folds the case the same way: two runes are equal when they are the same,
/// or when their single-character case mappings are the same.
fn equal_fold(left: &str, right: &str) -> bool {
    let mut left_chars = left.chars();
    let mut right_chars = right.chars();

    loop {
        match (left_chars.next(), right_chars.next()) {
            (None, None) => return true,
            (Some(one), Some(other)) => {
                if !simple_fold_equal(one, other) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Whether two runes are the same under the case folding.
fn simple_fold_equal(one: char, other: char) -> bool {
    if one == other {
        return true;
    }

    folds_to_same(one, other, |character| character.to_lowercase().to_string())
        || folds_to_same(one, other, |character| character.to_uppercase().to_string())
}

/// Whether the two runes fold to the same one character.
fn folds_to_same(one: char, other: char, fold: impl Fn(char) -> String) -> bool {
    match (
        single_char(fold(one).chars()),
        single_char(fold(other).chars()),
    ) {
        (Some(one), Some(other)) => one == other,
        _ => false,
    }
}

/// The one character of a case mapping, when it has exactly one.
fn single_char(text: impl Iterator<Item = char>) -> Option<char> {
    let mut chars = text;
    let first = chars.next()?;
    if chars.next().is_some() {
        return None;
    }
    Some(first)
}

/// The ranges of `unicode.IsLetter` (general category L), as Go 1.27's tables
/// hold them (Unicode 17.0.0). Sorted and disjoint;
/// `the_go_unicode_tables_are_sorted_and_disjoint` proves it.
///
/// This is a copy of the table `rust/util-rs` has (`port.rs`), for the same
/// reason the username check is: that crate declares `rust-version = 1.97` and
/// this one declares `1.92`.
const LETTERS: &[(u32, u32)] = &[
    (0x0041, 0x005A),
    (0x0061, 0x007A),
    (0x00AA, 0x00AA),
    (0x00B5, 0x00B5),
    (0x00BA, 0x00BA),
    (0x00C0, 0x00D6),
    (0x00D8, 0x00F6),
    (0x00F8, 0x02C1),
    (0x02C6, 0x02D1),
    (0x02E0, 0x02E4),
    (0x02EC, 0x02EC),
    (0x02EE, 0x02EE),
    (0x0370, 0x0374),
    (0x0376, 0x0377),
    (0x037A, 0x037D),
    (0x037F, 0x037F),
    (0x0386, 0x0386),
    (0x0388, 0x038A),
    (0x038C, 0x038C),
    (0x038E, 0x03A1),
    (0x03A3, 0x03F5),
    (0x03F7, 0x0481),
    (0x048A, 0x052F),
    (0x0531, 0x0556),
    (0x0559, 0x0559),
    (0x0560, 0x0588),
    (0x05D0, 0x05EA),
    (0x05EF, 0x05F2),
    (0x0620, 0x064A),
    (0x066E, 0x066F),
    (0x0671, 0x06D3),
    (0x06D5, 0x06D5),
    (0x06E5, 0x06E6),
    (0x06EE, 0x06EF),
    (0x06FA, 0x06FC),
    (0x06FF, 0x06FF),
    (0x0710, 0x0710),
    (0x0712, 0x072F),
    (0x074D, 0x07A5),
    (0x07B1, 0x07B1),
    (0x07CA, 0x07EA),
    (0x07F4, 0x07F5),
    (0x07FA, 0x07FA),
    (0x0800, 0x0815),
    (0x081A, 0x081A),
    (0x0824, 0x0824),
    (0x0828, 0x0828),
    (0x0840, 0x0858),
    (0x0860, 0x086A),
    (0x0870, 0x0887),
    (0x0889, 0x088F),
    (0x08A0, 0x08C9),
    (0x0904, 0x0939),
    (0x093D, 0x093D),
    (0x0950, 0x0950),
    (0x0958, 0x0961),
    (0x0971, 0x0980),
    (0x0985, 0x098C),
    (0x098F, 0x0990),
    (0x0993, 0x09A8),
    (0x09AA, 0x09B0),
    (0x09B2, 0x09B2),
    (0x09B6, 0x09B9),
    (0x09BD, 0x09BD),
    (0x09CE, 0x09CE),
    (0x09DC, 0x09DD),
    (0x09DF, 0x09E1),
    (0x09F0, 0x09F1),
    (0x09FC, 0x09FC),
    (0x0A05, 0x0A0A),
    (0x0A0F, 0x0A10),
    (0x0A13, 0x0A28),
    (0x0A2A, 0x0A30),
    (0x0A32, 0x0A33),
    (0x0A35, 0x0A36),
    (0x0A38, 0x0A39),
    (0x0A59, 0x0A5C),
    (0x0A5E, 0x0A5E),
    (0x0A72, 0x0A74),
    (0x0A85, 0x0A8D),
    (0x0A8F, 0x0A91),
    (0x0A93, 0x0AA8),
    (0x0AAA, 0x0AB0),
    (0x0AB2, 0x0AB3),
    (0x0AB5, 0x0AB9),
    (0x0ABD, 0x0ABD),
    (0x0AD0, 0x0AD0),
    (0x0AE0, 0x0AE1),
    (0x0AF9, 0x0AF9),
    (0x0B05, 0x0B0C),
    (0x0B0F, 0x0B10),
    (0x0B13, 0x0B28),
    (0x0B2A, 0x0B30),
    (0x0B32, 0x0B33),
    (0x0B35, 0x0B39),
    (0x0B3D, 0x0B3D),
    (0x0B5C, 0x0B5D),
    (0x0B5F, 0x0B61),
    (0x0B71, 0x0B71),
    (0x0B83, 0x0B83),
    (0x0B85, 0x0B8A),
    (0x0B8E, 0x0B90),
    (0x0B92, 0x0B95),
    (0x0B99, 0x0B9A),
    (0x0B9C, 0x0B9C),
    (0x0B9E, 0x0B9F),
    (0x0BA3, 0x0BA4),
    (0x0BA8, 0x0BAA),
    (0x0BAE, 0x0BB9),
    (0x0BD0, 0x0BD0),
    (0x0C05, 0x0C0C),
    (0x0C0E, 0x0C10),
    (0x0C12, 0x0C28),
    (0x0C2A, 0x0C39),
    (0x0C3D, 0x0C3D),
    (0x0C58, 0x0C5A),
    (0x0C5C, 0x0C5D),
    (0x0C60, 0x0C61),
    (0x0C80, 0x0C80),
    (0x0C85, 0x0C8C),
    (0x0C8E, 0x0C90),
    (0x0C92, 0x0CA8),
    (0x0CAA, 0x0CB3),
    (0x0CB5, 0x0CB9),
    (0x0CBD, 0x0CBD),
    (0x0CDC, 0x0CDE),
    (0x0CE0, 0x0CE1),
    (0x0CF1, 0x0CF2),
    (0x0D04, 0x0D0C),
    (0x0D0E, 0x0D10),
    (0x0D12, 0x0D3A),
    (0x0D3D, 0x0D3D),
    (0x0D4E, 0x0D4E),
    (0x0D54, 0x0D56),
    (0x0D5F, 0x0D61),
    (0x0D7A, 0x0D7F),
    (0x0D85, 0x0D96),
    (0x0D9A, 0x0DB1),
    (0x0DB3, 0x0DBB),
    (0x0DBD, 0x0DBD),
    (0x0DC0, 0x0DC6),
    (0x0E01, 0x0E30),
    (0x0E32, 0x0E33),
    (0x0E40, 0x0E46),
    (0x0E81, 0x0E82),
    (0x0E84, 0x0E84),
    (0x0E86, 0x0E8A),
    (0x0E8C, 0x0EA3),
    (0x0EA5, 0x0EA5),
    (0x0EA7, 0x0EB0),
    (0x0EB2, 0x0EB3),
    (0x0EBD, 0x0EBD),
    (0x0EC0, 0x0EC4),
    (0x0EC6, 0x0EC6),
    (0x0EDC, 0x0EDF),
    (0x0F00, 0x0F00),
    (0x0F40, 0x0F47),
    (0x0F49, 0x0F6C),
    (0x0F88, 0x0F8C),
    (0x1000, 0x102A),
    (0x103F, 0x103F),
    (0x1050, 0x1055),
    (0x105A, 0x105D),
    (0x1061, 0x1061),
    (0x1065, 0x1066),
    (0x106E, 0x1070),
    (0x1075, 0x1081),
    (0x108E, 0x108E),
    (0x10A0, 0x10C5),
    (0x10C7, 0x10C7),
    (0x10CD, 0x10CD),
    (0x10D0, 0x10FA),
    (0x10FC, 0x1248),
    (0x124A, 0x124D),
    (0x1250, 0x1256),
    (0x1258, 0x1258),
    (0x125A, 0x125D),
    (0x1260, 0x1288),
    (0x128A, 0x128D),
    (0x1290, 0x12B0),
    (0x12B2, 0x12B5),
    (0x12B8, 0x12BE),
    (0x12C0, 0x12C0),
    (0x12C2, 0x12C5),
    (0x12C8, 0x12D6),
    (0x12D8, 0x1310),
    (0x1312, 0x1315),
    (0x1318, 0x135A),
    (0x1380, 0x138F),
    (0x13A0, 0x13F5),
    (0x13F8, 0x13FD),
    (0x1401, 0x166C),
    (0x166F, 0x167F),
    (0x1681, 0x169A),
    (0x16A0, 0x16EA),
    (0x16F1, 0x16F8),
    (0x1700, 0x1711),
    (0x171F, 0x1731),
    (0x1740, 0x1751),
    (0x1760, 0x176C),
    (0x176E, 0x1770),
    (0x1780, 0x17B3),
    (0x17D7, 0x17D7),
    (0x17DC, 0x17DC),
    (0x1820, 0x1878),
    (0x1880, 0x1884),
    (0x1887, 0x18A8),
    (0x18AA, 0x18AA),
    (0x18B0, 0x18F5),
    (0x1900, 0x191E),
    (0x1950, 0x196D),
    (0x1970, 0x1974),
    (0x1980, 0x19AB),
    (0x19B0, 0x19C9),
    (0x1A00, 0x1A16),
    (0x1A20, 0x1A54),
    (0x1AA7, 0x1AA7),
    (0x1B05, 0x1B33),
    (0x1B45, 0x1B4C),
    (0x1B83, 0x1BA0),
    (0x1BAE, 0x1BAF),
    (0x1BBA, 0x1BE5),
    (0x1C00, 0x1C23),
    (0x1C4D, 0x1C4F),
    (0x1C5A, 0x1C7D),
    (0x1C80, 0x1C8A),
    (0x1C90, 0x1CBA),
    (0x1CBD, 0x1CBF),
    (0x1CE9, 0x1CEC),
    (0x1CEE, 0x1CF3),
    (0x1CF5, 0x1CF6),
    (0x1CFA, 0x1CFA),
    (0x1D00, 0x1DBF),
    (0x1E00, 0x1F15),
    (0x1F18, 0x1F1D),
    (0x1F20, 0x1F45),
    (0x1F48, 0x1F4D),
    (0x1F50, 0x1F57),
    (0x1F59, 0x1F59),
    (0x1F5B, 0x1F5B),
    (0x1F5D, 0x1F5D),
    (0x1F5F, 0x1F7D),
    (0x1F80, 0x1FB4),
    (0x1FB6, 0x1FBC),
    (0x1FBE, 0x1FBE),
    (0x1FC2, 0x1FC4),
    (0x1FC6, 0x1FCC),
    (0x1FD0, 0x1FD3),
    (0x1FD6, 0x1FDB),
    (0x1FE0, 0x1FEC),
    (0x1FF2, 0x1FF4),
    (0x1FF6, 0x1FFC),
    (0x2071, 0x2071),
    (0x207F, 0x207F),
    (0x2090, 0x209C),
    (0x2102, 0x2102),
    (0x2107, 0x2107),
    (0x210A, 0x2113),
    (0x2115, 0x2115),
    (0x2119, 0x211D),
    (0x2124, 0x2124),
    (0x2126, 0x2126),
    (0x2128, 0x2128),
    (0x212A, 0x212D),
    (0x212F, 0x2139),
    (0x213C, 0x213F),
    (0x2145, 0x2149),
    (0x214E, 0x214E),
    (0x2183, 0x2184),
    (0x2C00, 0x2CE4),
    (0x2CEB, 0x2CEE),
    (0x2CF2, 0x2CF3),
    (0x2D00, 0x2D25),
    (0x2D27, 0x2D27),
    (0x2D2D, 0x2D2D),
    (0x2D30, 0x2D67),
    (0x2D6F, 0x2D6F),
    (0x2D80, 0x2D96),
    (0x2DA0, 0x2DA6),
    (0x2DA8, 0x2DAE),
    (0x2DB0, 0x2DB6),
    (0x2DB8, 0x2DBE),
    (0x2DC0, 0x2DC6),
    (0x2DC8, 0x2DCE),
    (0x2DD0, 0x2DD6),
    (0x2DD8, 0x2DDE),
    (0x2E2F, 0x2E2F),
    (0x3005, 0x3006),
    (0x3031, 0x3035),
    (0x303B, 0x303C),
    (0x3041, 0x3096),
    (0x309D, 0x309F),
    (0x30A1, 0x30FA),
    (0x30FC, 0x30FF),
    (0x3105, 0x312F),
    (0x3131, 0x318E),
    (0x31A0, 0x31BF),
    (0x31F0, 0x31FF),
    (0x3400, 0x4DBF),
    (0x4E00, 0xA48C),
    (0xA4D0, 0xA4FD),
    (0xA500, 0xA60C),
    (0xA610, 0xA61F),
    (0xA62A, 0xA62B),
    (0xA640, 0xA66E),
    (0xA67F, 0xA69D),
    (0xA6A0, 0xA6E5),
    (0xA717, 0xA71F),
    (0xA722, 0xA788),
    (0xA78B, 0xA7DC),
    (0xA7F1, 0xA801),
    (0xA803, 0xA805),
    (0xA807, 0xA80A),
    (0xA80C, 0xA822),
    (0xA840, 0xA873),
    (0xA882, 0xA8B3),
    (0xA8F2, 0xA8F7),
    (0xA8FB, 0xA8FB),
    (0xA8FD, 0xA8FE),
    (0xA90A, 0xA925),
    (0xA930, 0xA946),
    (0xA960, 0xA97C),
    (0xA984, 0xA9B2),
    (0xA9CF, 0xA9CF),
    (0xA9E0, 0xA9E4),
    (0xA9E6, 0xA9EF),
    (0xA9FA, 0xA9FE),
    (0xAA00, 0xAA28),
    (0xAA40, 0xAA42),
    (0xAA44, 0xAA4B),
    (0xAA60, 0xAA76),
    (0xAA7A, 0xAA7A),
    (0xAA7E, 0xAAAF),
    (0xAAB1, 0xAAB1),
    (0xAAB5, 0xAAB6),
    (0xAAB9, 0xAABD),
    (0xAAC0, 0xAAC0),
    (0xAAC2, 0xAAC2),
    (0xAADB, 0xAADD),
    (0xAAE0, 0xAAEA),
    (0xAAF2, 0xAAF4),
    (0xAB01, 0xAB06),
    (0xAB09, 0xAB0E),
    (0xAB11, 0xAB16),
    (0xAB20, 0xAB26),
    (0xAB28, 0xAB2E),
    (0xAB30, 0xAB5A),
    (0xAB5C, 0xAB69),
    (0xAB70, 0xABE2),
    (0xAC00, 0xD7A3),
    (0xD7B0, 0xD7C6),
    (0xD7CB, 0xD7FB),
    (0xF900, 0xFA6D),
    (0xFA70, 0xFAD9),
    (0xFB00, 0xFB06),
    (0xFB13, 0xFB17),
    (0xFB1D, 0xFB1D),
    (0xFB1F, 0xFB28),
    (0xFB2A, 0xFB36),
    (0xFB38, 0xFB3C),
    (0xFB3E, 0xFB3E),
    (0xFB40, 0xFB41),
    (0xFB43, 0xFB44),
    (0xFB46, 0xFBB1),
    (0xFBD3, 0xFD3D),
    (0xFD50, 0xFD8F),
    (0xFD92, 0xFDC7),
    (0xFDF0, 0xFDFB),
    (0xFE70, 0xFE74),
    (0xFE76, 0xFEFC),
    (0xFF21, 0xFF3A),
    (0xFF41, 0xFF5A),
    (0xFF66, 0xFFBE),
    (0xFFC2, 0xFFC7),
    (0xFFCA, 0xFFCF),
    (0xFFD2, 0xFFD7),
    (0xFFDA, 0xFFDC),
    (0x10000, 0x1000B),
    (0x1000D, 0x10026),
    (0x10028, 0x1003A),
    (0x1003C, 0x1003D),
    (0x1003F, 0x1004D),
    (0x10050, 0x1005D),
    (0x10080, 0x100FA),
    (0x10280, 0x1029C),
    (0x102A0, 0x102D0),
    (0x10300, 0x1031F),
    (0x1032D, 0x10340),
    (0x10342, 0x10349),
    (0x10350, 0x10375),
    (0x10380, 0x1039D),
    (0x103A0, 0x103C3),
    (0x103C8, 0x103CF),
    (0x10400, 0x1049D),
    (0x104B0, 0x104D3),
    (0x104D8, 0x104FB),
    (0x10500, 0x10527),
    (0x10530, 0x10563),
    (0x10570, 0x1057A),
    (0x1057C, 0x1058A),
    (0x1058C, 0x10592),
    (0x10594, 0x10595),
    (0x10597, 0x105A1),
    (0x105A3, 0x105B1),
    (0x105B3, 0x105B9),
    (0x105BB, 0x105BC),
    (0x105C0, 0x105F3),
    (0x10600, 0x10736),
    (0x10740, 0x10755),
    (0x10760, 0x10767),
    (0x10780, 0x10785),
    (0x10787, 0x107B0),
    (0x107B2, 0x107BA),
    (0x10800, 0x10805),
    (0x10808, 0x10808),
    (0x1080A, 0x10835),
    (0x10837, 0x10838),
    (0x1083C, 0x1083C),
    (0x1083F, 0x10855),
    (0x10860, 0x10876),
    (0x10880, 0x1089E),
    (0x108E0, 0x108F2),
    (0x108F4, 0x108F5),
    (0x10900, 0x10915),
    (0x10920, 0x10939),
    (0x10940, 0x10959),
    (0x10980, 0x109B7),
    (0x109BE, 0x109BF),
    (0x10A00, 0x10A00),
    (0x10A10, 0x10A13),
    (0x10A15, 0x10A17),
    (0x10A19, 0x10A35),
    (0x10A60, 0x10A7C),
    (0x10A80, 0x10A9C),
    (0x10AC0, 0x10AC7),
    (0x10AC9, 0x10AE4),
    (0x10B00, 0x10B35),
    (0x10B40, 0x10B55),
    (0x10B60, 0x10B72),
    (0x10B80, 0x10B91),
    (0x10C00, 0x10C48),
    (0x10C80, 0x10CB2),
    (0x10CC0, 0x10CF2),
    (0x10D00, 0x10D23),
    (0x10D4A, 0x10D65),
    (0x10D6F, 0x10D85),
    (0x10E80, 0x10EA9),
    (0x10EB0, 0x10EB1),
    (0x10EC2, 0x10EC7),
    (0x10F00, 0x10F1C),
    (0x10F27, 0x10F27),
    (0x10F30, 0x10F45),
    (0x10F70, 0x10F81),
    (0x10FB0, 0x10FC4),
    (0x10FE0, 0x10FF6),
    (0x11003, 0x11037),
    (0x11071, 0x11072),
    (0x11075, 0x11075),
    (0x11083, 0x110AF),
    (0x110D0, 0x110E8),
    (0x11103, 0x11126),
    (0x11144, 0x11144),
    (0x11147, 0x11147),
    (0x11150, 0x11172),
    (0x11176, 0x11176),
    (0x11183, 0x111B2),
    (0x111C1, 0x111C4),
    (0x111DA, 0x111DA),
    (0x111DC, 0x111DC),
    (0x11200, 0x11211),
    (0x11213, 0x1122B),
    (0x1123F, 0x11240),
    (0x11280, 0x11286),
    (0x11288, 0x11288),
    (0x1128A, 0x1128D),
    (0x1128F, 0x1129D),
    (0x1129F, 0x112A8),
    (0x112B0, 0x112DE),
    (0x11305, 0x1130C),
    (0x1130F, 0x11310),
    (0x11313, 0x11328),
    (0x1132A, 0x11330),
    (0x11332, 0x11333),
    (0x11335, 0x11339),
    (0x1133D, 0x1133D),
    (0x11350, 0x11350),
    (0x1135D, 0x11361),
    (0x11380, 0x11389),
    (0x1138B, 0x1138B),
    (0x1138E, 0x1138E),
    (0x11390, 0x113B5),
    (0x113B7, 0x113B7),
    (0x113D1, 0x113D1),
    (0x113D3, 0x113D3),
    (0x11400, 0x11434),
    (0x11447, 0x1144A),
    (0x1145F, 0x11461),
    (0x11480, 0x114AF),
    (0x114C4, 0x114C5),
    (0x114C7, 0x114C7),
    (0x11580, 0x115AE),
    (0x115D8, 0x115DB),
    (0x11600, 0x1162F),
    (0x11644, 0x11644),
    (0x11680, 0x116AA),
    (0x116B8, 0x116B8),
    (0x11700, 0x1171A),
    (0x11740, 0x11746),
    (0x11800, 0x1182B),
    (0x118A0, 0x118DF),
    (0x118FF, 0x11906),
    (0x11909, 0x11909),
    (0x1190C, 0x11913),
    (0x11915, 0x11916),
    (0x11918, 0x1192F),
    (0x1193F, 0x1193F),
    (0x11941, 0x11941),
    (0x119A0, 0x119A7),
    (0x119AA, 0x119D0),
    (0x119E1, 0x119E1),
    (0x119E3, 0x119E3),
    (0x11A00, 0x11A00),
    (0x11A0B, 0x11A32),
    (0x11A3A, 0x11A3A),
    (0x11A50, 0x11A50),
    (0x11A5C, 0x11A89),
    (0x11A9D, 0x11A9D),
    (0x11AB0, 0x11AF8),
    (0x11BC0, 0x11BE0),
    (0x11C00, 0x11C08),
    (0x11C0A, 0x11C2E),
    (0x11C40, 0x11C40),
    (0x11C72, 0x11C8F),
    (0x11D00, 0x11D06),
    (0x11D08, 0x11D09),
    (0x11D0B, 0x11D30),
    (0x11D46, 0x11D46),
    (0x11D60, 0x11D65),
    (0x11D67, 0x11D68),
    (0x11D6A, 0x11D89),
    (0x11D98, 0x11D98),
    (0x11DB0, 0x11DDB),
    (0x11EE0, 0x11EF2),
    (0x11F02, 0x11F02),
    (0x11F04, 0x11F10),
    (0x11F12, 0x11F33),
    (0x11FB0, 0x11FB0),
    (0x12000, 0x12399),
    (0x12480, 0x12543),
    (0x12F90, 0x12FF0),
    (0x13000, 0x1342F),
    (0x13441, 0x13446),
    (0x13460, 0x143FA),
    (0x14400, 0x14646),
    (0x16100, 0x1611D),
    (0x16800, 0x16A38),
    (0x16A40, 0x16A5E),
    (0x16A70, 0x16ABE),
    (0x16AD0, 0x16AED),
    (0x16B00, 0x16B2F),
    (0x16B40, 0x16B43),
    (0x16B63, 0x16B77),
    (0x16B7D, 0x16B8F),
    (0x16D40, 0x16D6C),
    (0x16E40, 0x16E7F),
    (0x16EA0, 0x16EB8),
    (0x16EBB, 0x16ED3),
    (0x16F00, 0x16F4A),
    (0x16F50, 0x16F50),
    (0x16F93, 0x16F9F),
    (0x16FE0, 0x16FE1),
    (0x16FE3, 0x16FE3),
    (0x16FF2, 0x16FF3),
    (0x17000, 0x18CD5),
    (0x18CFF, 0x18D1E),
    (0x18D80, 0x18DF2),
    (0x1AFF0, 0x1AFF3),
    (0x1AFF5, 0x1AFFB),
    (0x1AFFD, 0x1AFFE),
    (0x1B000, 0x1B122),
    (0x1B132, 0x1B132),
    (0x1B150, 0x1B152),
    (0x1B155, 0x1B155),
    (0x1B164, 0x1B167),
    (0x1B170, 0x1B2FB),
    (0x1BC00, 0x1BC6A),
    (0x1BC70, 0x1BC7C),
    (0x1BC80, 0x1BC88),
    (0x1BC90, 0x1BC99),
    (0x1D400, 0x1D454),
    (0x1D456, 0x1D49C),
    (0x1D49E, 0x1D49F),
    (0x1D4A2, 0x1D4A2),
    (0x1D4A5, 0x1D4A6),
    (0x1D4A9, 0x1D4AC),
    (0x1D4AE, 0x1D4B9),
    (0x1D4BB, 0x1D4BB),
    (0x1D4BD, 0x1D4C3),
    (0x1D4C5, 0x1D505),
    (0x1D507, 0x1D50A),
    (0x1D50D, 0x1D514),
    (0x1D516, 0x1D51C),
    (0x1D51E, 0x1D539),
    (0x1D53B, 0x1D53E),
    (0x1D540, 0x1D544),
    (0x1D546, 0x1D546),
    (0x1D54A, 0x1D550),
    (0x1D552, 0x1D6A5),
    (0x1D6A8, 0x1D6C0),
    (0x1D6C2, 0x1D6DA),
    (0x1D6DC, 0x1D6FA),
    (0x1D6FC, 0x1D714),
    (0x1D716, 0x1D734),
    (0x1D736, 0x1D74E),
    (0x1D750, 0x1D76E),
    (0x1D770, 0x1D788),
    (0x1D78A, 0x1D7A8),
    (0x1D7AA, 0x1D7C2),
    (0x1D7C4, 0x1D7CB),
    (0x1DF00, 0x1DF1E),
    (0x1DF25, 0x1DF2A),
    (0x1E030, 0x1E06D),
    (0x1E100, 0x1E12C),
    (0x1E137, 0x1E13D),
    (0x1E14E, 0x1E14E),
    (0x1E290, 0x1E2AD),
    (0x1E2C0, 0x1E2EB),
    (0x1E4D0, 0x1E4EB),
    (0x1E5D0, 0x1E5ED),
    (0x1E5F0, 0x1E5F0),
    (0x1E6C0, 0x1E6DE),
    (0x1E6E0, 0x1E6E2),
    (0x1E6E4, 0x1E6E5),
    (0x1E6E7, 0x1E6ED),
    (0x1E6F0, 0x1E6F4),
    (0x1E6FE, 0x1E6FF),
    (0x1E7E0, 0x1E7E6),
    (0x1E7E8, 0x1E7EB),
    (0x1E7ED, 0x1E7EE),
    (0x1E7F0, 0x1E7FE),
    (0x1E800, 0x1E8C4),
    (0x1E900, 0x1E943),
    (0x1E94B, 0x1E94B),
    (0x1EE00, 0x1EE03),
    (0x1EE05, 0x1EE1F),
    (0x1EE21, 0x1EE22),
    (0x1EE24, 0x1EE24),
    (0x1EE27, 0x1EE27),
    (0x1EE29, 0x1EE32),
    (0x1EE34, 0x1EE37),
    (0x1EE39, 0x1EE39),
    (0x1EE3B, 0x1EE3B),
    (0x1EE42, 0x1EE42),
    (0x1EE47, 0x1EE47),
    (0x1EE49, 0x1EE49),
    (0x1EE4B, 0x1EE4B),
    (0x1EE4D, 0x1EE4F),
    (0x1EE51, 0x1EE52),
    (0x1EE54, 0x1EE54),
    (0x1EE57, 0x1EE57),
    (0x1EE59, 0x1EE59),
    (0x1EE5B, 0x1EE5B),
    (0x1EE5D, 0x1EE5D),
    (0x1EE5F, 0x1EE5F),
    (0x1EE61, 0x1EE62),
    (0x1EE64, 0x1EE64),
    (0x1EE67, 0x1EE6A),
    (0x1EE6C, 0x1EE72),
    (0x1EE74, 0x1EE77),
    (0x1EE79, 0x1EE7C),
    (0x1EE7E, 0x1EE7E),
    (0x1EE80, 0x1EE89),
    (0x1EE8B, 0x1EE9B),
    (0x1EEA1, 0x1EEA3),
    (0x1EEA5, 0x1EEA9),
    (0x1EEAB, 0x1EEBB),
    (0x20000, 0x2A6DF),
    (0x2A700, 0x2B81D),
    (0x2B820, 0x2CEAD),
    (0x2CEB0, 0x2EBE0),
    (0x2EBF0, 0x2EE5D),
    (0x2F800, 0x2FA1D),
    (0x30000, 0x3134A),
    (0x31350, 0x33479),
];

/// The ranges of `unicode.IsDigit` (general category Nd), from the same tables.
const DIGITS: &[(u32, u32)] = &[
    (0x0030, 0x0039),
    (0x0660, 0x0669),
    (0x06F0, 0x06F9),
    (0x07C0, 0x07C9),
    (0x0966, 0x096F),
    (0x09E6, 0x09EF),
    (0x0A66, 0x0A6F),
    (0x0AE6, 0x0AEF),
    (0x0B66, 0x0B6F),
    (0x0BE6, 0x0BEF),
    (0x0C66, 0x0C6F),
    (0x0CE6, 0x0CEF),
    (0x0D66, 0x0D6F),
    (0x0DE6, 0x0DEF),
    (0x0E50, 0x0E59),
    (0x0ED0, 0x0ED9),
    (0x0F20, 0x0F29),
    (0x1040, 0x1049),
    (0x1090, 0x1099),
    (0x17E0, 0x17E9),
    (0x1810, 0x1819),
    (0x1946, 0x194F),
    (0x19D0, 0x19D9),
    (0x1A80, 0x1A89),
    (0x1A90, 0x1A99),
    (0x1B50, 0x1B59),
    (0x1BB0, 0x1BB9),
    (0x1C40, 0x1C49),
    (0x1C50, 0x1C59),
    (0xA620, 0xA629),
    (0xA8D0, 0xA8D9),
    (0xA900, 0xA909),
    (0xA9D0, 0xA9D9),
    (0xA9F0, 0xA9F9),
    (0xAA50, 0xAA59),
    (0xABF0, 0xABF9),
    (0xFF10, 0xFF19),
    (0x104A0, 0x104A9),
    (0x10D30, 0x10D39),
    (0x10D40, 0x10D49),
    (0x11066, 0x1106F),
    (0x110F0, 0x110F9),
    (0x11136, 0x1113F),
    (0x111D0, 0x111D9),
    (0x112F0, 0x112F9),
    (0x11450, 0x11459),
    (0x114D0, 0x114D9),
    (0x11650, 0x11659),
    (0x116C0, 0x116C9),
    (0x116D0, 0x116E3),
    (0x11730, 0x11739),
    (0x118E0, 0x118E9),
    (0x11950, 0x11959),
    (0x11BF0, 0x11BF9),
    (0x11C50, 0x11C59),
    (0x11D50, 0x11D59),
    (0x11DA0, 0x11DA9),
    (0x11DE0, 0x11DE9),
    (0x11F50, 0x11F59),
    (0x16130, 0x16139),
    (0x16A60, 0x16A69),
    (0x16AC0, 0x16AC9),
    (0x16B50, 0x16B59),
    (0x16D70, 0x16D79),
    (0x1CCF0, 0x1CCF9),
    (0x1D7CE, 0x1D7FF),
    (0x1E140, 0x1E149),
    (0x1E2F0, 0x1E2F9),
    (0x1E4F0, 0x1E4F9),
    (0x1E5F1, 0x1E5FA),
    (0x1E950, 0x1E959),
    (0x1FBF0, 0x1FBF9),
];

/// Whether `c` lies in one of `table`'s ranges, which are sorted and disjoint.
fn in_ranges(table: &[(u32, u32)], c: char) -> bool {
    let code = c as u32;
    let after = table.partition_point(|&(first, _)| first <= code);
    after > 0 && code <= table[after - 1].1
}

/// `unicode.IsLetter`: the general category L.
fn is_letter(c: char) -> bool {
    in_ranges(LETTERS, c)
}

/// `unicode.IsDigit`: the general category Nd.
fn is_digit(c: char) -> bool {
    in_ranges(DIGITS, c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::render_sql;

    #[test]
    fn a_username_is_valid_the_way_the_original_asks_for_it() {
        for name in [
            "ab",
            "alice",
            "alice@example.com",
            "a-b.c_d",
            "alice1",
            "Ålice",
            "a@b",
        ] {
            assert_eq!(validate_username(name), Ok(()), "{name}");
        }
    }

    #[test]
    fn a_username_that_is_too_short_is_refused() {
        // The test counts runes, not bytes: one rune of any width is too short.
        assert_eq!(validate_username(""), Err(DbError::UsernameTooShort));
        assert_eq!(validate_username("a"), Err(DbError::UsernameTooShort));
        assert_eq!(validate_username("å"), Err(DbError::UsernameTooShort));
        assert_eq!(
            validate_username("a").unwrap_err().to_string(),
            "username must be at least 2 characters long"
        );
    }

    #[test]
    fn a_username_that_does_not_start_with_a_letter_is_refused() {
        assert_eq!(
            validate_username("1alice"),
            Err(DbError::UsernameMustStartLetter)
        );
        assert_eq!(
            validate_username("-alice"),
            Err(DbError::UsernameMustStartLetter)
        );
        assert_eq!(
            validate_username(" alice"),
            Err(DbError::UsernameMustStartLetter)
        );
        assert_eq!(
            validate_username("1alice").unwrap_err().to_string(),
            "username must start with a letter"
        );
    }

    #[test]
    fn a_username_with_two_at_signs_is_refused() {
        assert_eq!(validate_username("a@b@c"), Err(DbError::UsernameTooManyAt));
        assert_eq!(
            validate_username("a@b@c").unwrap_err().to_string(),
            "username cannot contain more than one '@'"
        );
    }

    #[test]
    fn a_username_with_an_invalid_character_is_refused_with_that_character() {
        assert_eq!(
            validate_username("a:b"),
            Err(DbError::UsernameInvalidChar { character: ':' })
        );
        assert_eq!(
            validate_username("a b").unwrap_err().to_string(),
            "username contains invalid character: ' '"
        );
        // The character is the one the original names, not the byte.
        assert_eq!(
            validate_username("a😀").unwrap_err().to_string(),
            "username contains invalid character: '😀'"
        );
    }

    #[test]
    fn the_go_unicode_tables_are_sorted_and_disjoint() {
        for table in [LETTERS, DIGITS] {
            let mut previous_end: Option<u32> = None;
            for (first, last) in table {
                assert!(first <= last, "{first:#x}..{last:#x}");
                if let Some(end) = previous_end {
                    assert!(*first > end, "{first:#x} follows {end:#x}");
                }
                previous_end = Some(*last);
            }
        }
    }

    #[test]
    fn a_letter_is_the_go_category_and_not_the_rust_one() {
        // `U+2160` is a number in Rust and a letter in Go's table.
        assert!(is_letter('Å'));
        assert!(!is_letter('1'));
        assert!(is_digit('1'));
        // `U+00B2` is a number in Rust and not a digit in Go's table.
        assert!(!is_digit('²'));
    }

    #[test]
    fn the_case_folding_folds_the_case_of_every_rune() {
        assert!(equal_fold("alice", "ALICE"));
        assert!(equal_fold("alice", "Alice"));
        assert!(!equal_fold("alice", "alicf"));
        assert!(!equal_fold("alice", "alice "));
        // The long s folds to the s, as it does in Go.
        assert!(equal_fold("ſ", "s"));
        // The Kelvin sign folds to the k.
        assert!(equal_fold("K", "k"));
        // A dotted capital I does not fold to the i.
        assert!(!equal_fold("İ", "i"));
    }

    #[test]
    fn the_statements_are_the_originals_shapes() {
        let by_id = render_sql(
            &user_select("id = ? AND deleted_at IS NULL", " ORDER BY id LIMIT 1"),
            EngineKind::Sqlite,
        );
        assert_eq!(
            by_id,
            "SELECT id, created_at, updated_at, deleted_at, name, display_name, email, \
             provider_identifier, provider, profile_pic_url FROM users \
             WHERE id = ? AND deleted_at IS NULL ORDER BY id LIMIT 1"
        );

        let by_name = render_sql(
            &user_select("name = ? AND deleted_at IS NULL", ""),
            EngineKind::Postgres,
        );
        assert!(by_name.starts_with("SELECT id, (created_at)::text,"));
        assert!(by_name.ends_with("FROM users WHERE name = $1 AND deleted_at IS NULL"));

        let page = render_sql(
            &user_select(
                &filter_predicate(&["name"]),
                " AND id > ? ORDER BY id LIMIT ?",
            ),
            EngineKind::Postgres,
        );
        assert!(
            page.ends_with(
                "WHERE name = $1 AND deleted_at IS NULL AND id > $2 ORDER BY id LIMIT $3"
            )
        );
    }

    #[test]
    fn the_lock_clause_is_postgres_only() {
        assert_eq!(lock_clause(EngineKind::Postgres, true), " FOR UPDATE");
        assert_eq!(lock_clause(EngineKind::Postgres, false), "");
        assert_eq!(lock_clause(EngineKind::Sqlite, true), "");
        assert_eq!(lock_clause(EngineKind::Sqlite, false), "");
    }

    #[test]
    fn a_filter_adds_one_condition_per_field_that_is_not_its_zero_value() {
        let (columns, args) = UserFilter::default().conditions();
        assert_eq!(columns, Vec::<&str>::new());
        assert_eq!(args.values(), []);

        let filter = UserFilter {
            id: 7,
            name: "alice".to_owned(),
            provider_identifier: Some(String::new()),
            ..UserFilter::default()
        };
        let (columns, args) = filter.conditions();
        assert_eq!(columns, ["id", "name", "provider_identifier"]);
        assert_eq!(args.values().len(), 3);
        assert_eq!(
            filter_predicate(&columns),
            "id = ? AND name = ? AND provider_identifier = ? AND deleted_at IS NULL"
        );
    }

    #[test]
    fn an_empty_id_list_binds_nothing() {
        assert_eq!(placeholders(0), "");
        assert_eq!(placeholders(3), "?, ?, ?");
    }
}
