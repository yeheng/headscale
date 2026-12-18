//! The rows of the original's schema, and the statements that write them.
//!
//! Every table has three lists here — the columns a read selects, the columns
//! an insert writes and the columns an update writes — and one
//! `column_value`/`from_row` pair per row type. The statements are *built* from
//! those lists and the parameters are bound by walking the same list, so a
//! column can never drift out of order between the SQL and its arguments. A
//! column a list names and the row type does not handle is an error, never a
//! silently missing value.
//!
//! # The columns
//!
//! | Table | Soft delete | Notes |
//! | --- | --- | --- |
//! | `nodes` | no | `deleted_at` exists but is never written; a delete is a hard `DELETE` (`hscontrol/types/node.go:221`) |
//! | `users` | yes | every read filters `deleted_at IS NULL` |
//! | `policies` | yes | only the newest row is read |
//! | `credentials` | no | no `deleted_at` column at all |
//!
//! # What is stored as what
//!
//! See [`crate::codec`] for the addresses, prefixes and JSON lists, and
//! [`crate::time`] for the datetimes. `nodes.host_info` is kept as the exact
//! JSON text the column holds: it is `tailcfg.Hostinfo` written by Go's
//! `encoding/json`, and rewriting it would change bytes the original wrote.

use tailcfg_rs::{DiscoKey, MachineKey, NodeKey};

use crate::codec::{
    GoAddr, GoAddrPort, GoPrefix, decode_json_list, decode_text_list, encode_json_list,
    encode_text_list,
};
use crate::db::{AnyRow, Args, Value};
use crate::error::{DbError, Result};
use crate::time::GoTime;

/// The datetime columns of the schema, which are bound as `?t` and read as
/// `t(col)`.
pub const TIME_COLUMNS: [&str; 9] = [
    "created_at",
    "updated_at",
    "deleted_at",
    "expiry",
    "last_seen",
    "revoked",
    "expiration",
    "first_used",
    "database_versions.updated_at",
];

/// The mark of a column in a statement: `?t` for a datetime, `?` otherwise.
#[must_use]
pub fn placeholder(column: &str) -> &'static str {
    if TIME_COLUMNS.contains(&column) {
        "?t"
    } else {
        "?"
    }
}

/// The select list of a table: every column, with the datetimes marked so
/// PostgreSQL hands them back as text.
#[must_use]
pub fn select_list(columns: &[&str]) -> String {
    columns
        .iter()
        .map(|column| {
            if TIME_COLUMNS.contains(column) {
                format!("t({column})")
            } else {
                (*column).to_owned()
            }
        })
        .collect::<Vec<String>>()
        .join(", ")
}

/// `INSERT INTO <table> (<columns>) VALUES (<marks>) RETURNING id`.
///
/// `RETURNING` works on both engines: the bundled SQLite is 3.46, and the
/// original relies on it too (`hscontrol/db/policy.go:26`).
#[must_use]
pub fn insert_sql(table: &str, columns: &[&str]) -> String {
    let marks = columns
        .iter()
        .map(|column| placeholder(column))
        .collect::<Vec<&str>>()
        .join(", ");
    format!(
        "INSERT INTO {table} ({}) VALUES ({marks}) RETURNING id",
        columns.join(", ")
    )
}

/// `UPDATE <table> SET <column> = <mark>, … WHERE id = ?`.
#[must_use]
pub fn update_sql(table: &str, columns: &[&str]) -> String {
    let assignments = columns
        .iter()
        .map(|column| format!("{column} = {}", placeholder(column)))
        .collect::<Vec<String>>()
        .join(", ");
    format!("UPDATE {table} SET {assignments} WHERE id = ?")
}

/// The parameters of a write, in the order of `columns`.
fn args_for(columns: &[&str], value: impl Fn(&str) -> Result<Value>) -> Result<Args> {
    let mut args = Args::new();
    for column in columns {
        args = args.push(value(column)?);
    }
    Ok(args)
}

/// A value for a nullable column of a row type that stores `Option<T>`.
fn opt_text(value: Option<&str>) -> Value {
    Value::OptText(value.map(ToOwned::to_owned))
}

fn opt_time(value: Option<&GoTime>) -> Value {
    match value {
        Some(time) => Value::Text(time.to_sqlite_text()),
        None => Value::OptText(None),
    }
}

/// The kind of a credential (`hscontrol/types/credential.go:11-16`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CredentialKind {
    /// An API key: `api`.
    ApiKey,
    /// A pre-auth key: `authkey`.
    PreAuthKey,
    /// An OAuth client: `oauth_client`.
    OAuthClient,
    /// An OAuth access token: `oauth_token`.
    OAuthToken,
}

impl CredentialKind {
    /// The text the `kind` column holds.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api",
            Self::PreAuthKey => "authkey",
            Self::OAuthClient => "oauth_client",
            Self::OAuthToken => "oauth_token",
        }
    }

    /// The kind a `kind` column holds; `None` for anything else, which the
    /// table's `CHECK` constraint forbids.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "api" => Some(Self::ApiKey),
            "authkey" => Some(Self::PreAuthKey),
            "oauth_client" => Some(Self::OAuthClient),
            "oauth_token" => Some(Self::OAuthToken),
            _ => None,
        }
    }
}

/// A row of `nodes` (`hscontrol/types/node.go:135-260`).
#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    /// `id`.
    pub id: i64,
    /// `machine_key`: the machine key of the Noise session, as `mkey:<hex>`.
    pub machine_key: MachineKey,
    /// `node_key`: the node's `WireGuard` key, as `nodekey:<hex>`.
    pub node_key: NodeKey,
    /// `disco_key`, as `discokey:<hex>`.
    pub disco_key: DiscoKey,
    /// `endpoints`: a JSON array of `netip.AddrPort` text, or `NULL`.
    pub endpoints: Option<Vec<GoAddrPort>>,
    /// `host_info`: the JSON text of `tailcfg.Hostinfo`, or `NULL`.
    ///
    /// Kept as text: rewriting it would change bytes the original wrote.
    pub host_info: Option<String>,
    /// `ipv4`, as `netip.Addr` text.
    pub ipv4: Option<GoAddr>,
    /// `ipv6`, as `netip.Addr` text.
    pub ipv6: Option<GoAddr>,
    /// `last_control_address`, as `netip.Addr` text.
    pub last_control_address: Option<GoAddr>,
    /// `hostname`, what the node calls itself.
    pub hostname: String,
    /// `given_name`, the name inside the tailnet.
    pub given_name: String,
    /// `user_id`: `NULL` for a tagged node, which the tags own.
    pub user_id: Option<i64>,
    /// `register_method`: `authkey`, `oidc` or `cli`.
    pub register_method: String,
    /// `created_by_user_id`: who registered the node, which says nothing of who
    /// owns it.
    pub created_by_user_id: Option<i64>,
    /// `tags`: a JSON array of ACL tags, or `NULL`.
    pub tags: Option<Vec<String>>,
    /// `auth_key_id`: the pre-auth key the node registered with.
    pub auth_key_id: Option<i64>,
    /// `ephemeral`: whether the node is removed when it goes inactive.
    pub ephemeral: bool,
    /// `expiry`: when the node's key expires.
    pub expiry: Option<GoTime>,
    /// `key_expiry_disabled`.
    pub key_expiry_disabled: bool,
    /// `last_seen`.
    pub last_seen: Option<GoTime>,
    /// `approved_routes`: a JSON array of `netip.Prefix` text, or `NULL`.
    pub approved_routes: Option<Vec<GoPrefix>>,
    /// `auto_approved_routes`: a JSON array of `netip.Prefix` text, or `NULL`.
    pub auto_approved_routes: Option<Vec<GoPrefix>>,
    /// `created_at`.
    pub created_at: Option<GoTime>,
    /// `updated_at`, rewritten on every write.
    pub updated_at: Option<GoTime>,
    /// `deleted_at`: in the schema, never written by the original.
    pub deleted_at: Option<GoTime>,

    /// The original's runtime fields (`gorm:"-"`), which no column holds and
    /// [`NodeStore`] reads: `IsOnline`, the last known connectivity, `None`
    /// when unknown, which is offline.
    pub is_online: Option<bool>,
    /// `Unhealthy`: the HA prober declared the node unreachable, which keeps
    /// it out of a primary-route election.
    pub unhealthy: bool,
    /// `Approved` (`node.go:201`): the machine is approved to be on the
    /// tailnet. Only an approved router serves its routes.
    pub approved: bool,
    /// `SessionStart`: when the node's current run of control sessions began;
    /// `None` is the original's zero time. The oldest session wins an election.
    pub session_start: Option<GoTime>,
    /// `Hostinfo.RoutableIPs`: the routes the node announces. A route is
    /// served once it is approved and announced.
    pub announced_routes: Vec<GoPrefix>,
}

/// A node as the tests build one: every column empty, the keys derived from
/// the ID, and the name both its hostname and its given name.
#[doc(hidden)]
pub fn test_node(id: i64, given_name: &str) -> Node {
    Node {
        id,
        machine_key: MachineKey::parse(&format!("mkey:{id:064x}")).expect("a key"),
        node_key: NodeKey::parse(&format!("nodekey:{id:064x}")).expect("a key"),
        disco_key: DiscoKey::default(),
        endpoints: None,
        host_info: None,
        ipv4: None,
        ipv6: None,
        last_control_address: None,
        hostname: given_name.to_owned(),
        given_name: given_name.to_owned(),
        user_id: None,
        register_method: String::new(),
        created_by_user_id: None,
        tags: None,
        auth_key_id: None,
        ephemeral: false,
        expiry: None,
        key_expiry_disabled: false,
        last_seen: None,
        approved_routes: None,
        auto_approved_routes: None,
        created_at: None,
        updated_at: None,
        deleted_at: None,
        is_online: None,
        unhealthy: false,
        approved: false,
        session_start: None,
        announced_routes: Vec::new(),
    }
}

/// The columns a node read selects.
pub const NODE_COLUMNS: [&str; 25] = [
    "id",
    "machine_key",
    "node_key",
    "disco_key",
    "endpoints",
    "host_info",
    "ipv4",
    "ipv6",
    "last_control_address",
    "hostname",
    "given_name",
    "user_id",
    "register_method",
    "created_by_user_id",
    "tags",
    "auth_key_id",
    "ephemeral",
    "expiry",
    "key_expiry_disabled",
    "last_seen",
    "approved_routes",
    "auto_approved_routes",
    "created_at",
    "updated_at",
    "deleted_at",
];

/// The columns a node insert writes; `id` is the table's own.
pub const NODE_INSERT_COLUMNS: [&str; 24] = [
    "machine_key",
    "node_key",
    "disco_key",
    "endpoints",
    "host_info",
    "ipv4",
    "ipv6",
    "last_control_address",
    "hostname",
    "given_name",
    "user_id",
    "register_method",
    "created_by_user_id",
    "tags",
    "auth_key_id",
    "ephemeral",
    "expiry",
    "key_expiry_disabled",
    "last_seen",
    "approved_routes",
    "auto_approved_routes",
    "created_at",
    "updated_at",
    "deleted_at",
];

/// The columns the original's node update writes (`nodeUpdateColumns`,
/// `hscontrol/state/state.go:101-122`).
///
/// `auth_key_id` is left out on purpose: the original found that a stale
/// pre-auth-key reference was being written back (#2862), and `created_by_user_id`
/// is not in the list either.
pub const NODE_UPDATE_COLUMNS: [&str; 20] = [
    "machine_key",
    "node_key",
    "disco_key",
    "endpoints",
    "host_info",
    "ipv4",
    "ipv6",
    "last_control_address",
    "hostname",
    "given_name",
    "user_id",
    "register_method",
    "tags",
    "ephemeral",
    "expiry",
    "key_expiry_disabled",
    "last_seen",
    "approved_routes",
    "auto_approved_routes",
    "updated_at",
];

impl Node {
    /// Whether ACL tags define the node's identity.
    ///
    /// Go's `Node.IsTagged` (`hscontrol/types/node.go`): the tags, when there
    /// are any, and not the user, own the node. A tagged node has no `user_id`.
    #[must_use]
    pub fn is_tagged(&self) -> bool {
        self.tags.as_ref().is_some_and(|tags| !tags.is_empty())
    }

    /// The value of one column, for a write.
    ///
    /// An unknown column is an error: a list that names a column this type does
    /// not carry would otherwise write a default.
    ///
    /// # Errors
    ///
    /// [`DbError::Other`] when the column is one this type does not carry, and
    /// the database's own error when a list column cannot be encoded.
    pub fn column_value(&self, column: &str) -> Result<Value> {
        Ok(match column {
            "id" => Value::Int(self.id),
            "machine_key" => Value::Text(self.machine_key.to_wire()),
            "node_key" => Value::Text(self.node_key.to_wire()),
            "disco_key" => Value::Text(self.disco_key.to_wire()),
            "endpoints" => Value::OptText(encode_text_list(self.endpoints.as_deref())?),
            "host_info" => opt_text(self.host_info.as_deref()),
            "ipv4" => opt_text(self.ipv4.as_ref().map(ToString::to_string).as_deref()),
            "ipv6" => opt_text(self.ipv6.as_ref().map(ToString::to_string).as_deref()),
            "last_control_address" => opt_text(
                self.last_control_address
                    .as_ref()
                    .map(ToString::to_string)
                    .as_deref(),
            ),
            "hostname" => Value::Text(self.hostname.clone()),
            "given_name" => Value::Text(self.given_name.clone()),
            "user_id" => Value::OptInt(self.user_id),
            "register_method" => Value::Text(self.register_method.clone()),
            "created_by_user_id" => Value::OptInt(self.created_by_user_id),
            "tags" => Value::OptText(encode_json_list(self.tags.as_deref())?),
            "auth_key_id" => Value::OptInt(self.auth_key_id),
            "ephemeral" => Value::Bool(self.ephemeral),
            "expiry" => opt_time(self.expiry.as_ref()),
            "key_expiry_disabled" => Value::Bool(self.key_expiry_disabled),
            "last_seen" => opt_time(self.last_seen.as_ref()),
            "approved_routes" => Value::OptText(encode_text_list(self.approved_routes.as_deref())?),
            "auto_approved_routes" => {
                Value::OptText(encode_text_list(self.auto_approved_routes.as_deref())?)
            }
            "created_at" => opt_time(self.created_at.as_ref()),
            "updated_at" => opt_time(self.updated_at.as_ref()),
            "deleted_at" => opt_time(self.deleted_at.as_ref()),
            other => {
                return Err(DbError::Other(format!(
                    "nodes has no column {other} in this port"
                )));
            }
        })
    }

    /// Reads a node row.
    ///
    /// # Errors
    ///
    /// The database's own error when a column is missing or does not hold the
    /// type the row has, and [`DbError::UnreadableColumn`] when a column holds
    /// something the port cannot read as what the original stores in it.
    pub fn from_row(row: &AnyRow) -> Result<Self> {
        Ok(Self {
            id: row.i64("id")?,
            machine_key: key_column(row, "machine_key", MachineKey::parse)?,
            node_key: key_column(row, "node_key", NodeKey::parse)?,
            disco_key: key_column(row, "disco_key", DiscoKey::parse)?,
            endpoints: decode_text_list(
                row.opt_text("endpoints")?.as_deref(),
                "nodes.endpoints",
                GoAddrPort::parse,
            )?,
            host_info: row.opt_text("host_info")?,
            ipv4: addr_column(row, "ipv4")?,
            ipv6: addr_column(row, "ipv6")?,
            last_control_address: addr_column(row, "last_control_address")?,
            hostname: row.text("hostname")?,
            given_name: row.text("given_name")?,
            user_id: row.opt_i64("user_id")?,
            register_method: row.text("register_method")?,
            created_by_user_id: row.opt_i64("created_by_user_id")?,
            tags: decode_json_list(row.opt_text("tags")?.as_deref(), "nodes.tags")?,
            auth_key_id: row.opt_i64("auth_key_id")?,
            ephemeral: row.bool("ephemeral")?,
            expiry: row.opt_time("expiry")?,
            key_expiry_disabled: row.bool("key_expiry_disabled")?,
            last_seen: row.opt_time("last_seen")?,
            approved_routes: decode_text_list(
                row.opt_text("approved_routes")?.as_deref(),
                "nodes.approved_routes",
                GoPrefix::parse,
            )?,
            auto_approved_routes: decode_text_list(
                row.opt_text("auto_approved_routes")?.as_deref(),
                "nodes.auto_approved_routes",
                GoPrefix::parse,
            )?,
            created_at: row.opt_time("created_at")?,
            updated_at: row.opt_time("updated_at")?,
            deleted_at: row.opt_time("deleted_at")?,
            is_online: None,
            unhealthy: false,
            approved: false,
            session_start: None,
            announced_routes: Vec::new(),
        })
    }
}

/// The parameters of a node insert, in [`NODE_INSERT_COLUMNS`] order.
///
/// # Errors
///
/// [`DbError::Other`] when a column of [`NODE_INSERT_COLUMNS`] is one the node
/// does not carry, and the database's own error when a list column cannot be
/// encoded.
pub fn node_insert_args(node: &Node) -> Result<Args> {
    args_for(&NODE_INSERT_COLUMNS, |column| node.column_value(column))
}

/// The parameters of a node update, in [`NODE_UPDATE_COLUMNS`] order, then the
/// `id` of the `WHERE`.
///
/// # Errors
///
/// [`DbError::Other`] when a column of [`NODE_UPDATE_COLUMNS`] is one the node
/// does not carry, and the database's own error when a list column cannot be
/// encoded.
pub fn node_update_args(node: &Node) -> Result<Args> {
    Ok(args_for(&NODE_UPDATE_COLUMNS, |column| node.column_value(column))?.int(node.id))
}

/// A row of `users` (`hscontrol/types/users.go:66-99`).
#[derive(Clone, Debug, PartialEq)]
pub struct User {
    /// `id`.
    pub id: i64,
    /// `created_at`.
    pub created_at: Option<GoTime>,
    /// `updated_at`.
    pub updated_at: Option<GoTime>,
    /// `deleted_at`: `NULL` while the user is alive; every read filters it.
    pub deleted_at: Option<GoTime>,
    /// `name`.
    pub name: String,
    /// `display_name`.
    pub display_name: String,
    /// `email`.
    pub email: String,
    /// `provider_identifier`: `NULL` for a local user, which is what
    /// `FromIdentityProvider` answers (`hscontrol/types/users.go:151-153`).
    pub provider_identifier: Option<String>,
    /// `provider`: the label of the identity provider, empty for a local user.
    pub provider: String,
    /// `profile_pic_url`.
    pub profile_pic_url: String,
}

/// The columns a user read selects.
pub const USER_COLUMNS: [&str; 10] = [
    "id",
    "created_at",
    "updated_at",
    "deleted_at",
    "name",
    "display_name",
    "email",
    "provider_identifier",
    "provider",
    "profile_pic_url",
];

/// The columns a user insert writes.
pub const USER_INSERT_COLUMNS: [&str; 9] = [
    "created_at",
    "updated_at",
    "deleted_at",
    "name",
    "display_name",
    "email",
    "provider_identifier",
    "provider",
    "profile_pic_url",
];

/// The columns a user update writes: the original's `Select("*")`, so a field
/// cleared to its zero value is written too (`hscontrol/state/state.go:846`).
pub const USER_UPDATE_COLUMNS: [&str; 9] = [
    "created_at",
    "updated_at",
    "deleted_at",
    "name",
    "display_name",
    "email",
    "provider_identifier",
    "provider",
    "profile_pic_url",
];

impl User {
    /// Whether the user comes from an identity provider.
    #[must_use]
    pub fn from_identity_provider(&self) -> bool {
        self.provider_identifier.is_some()
    }

    /// `Username()`: the email, else the name, else the provider identifier,
    /// else the id (`hscontrol/types/users.go:133-140`).
    #[must_use]
    pub fn username(&self) -> String {
        if !self.email.is_empty() {
            self.email.clone()
        } else if !self.name.is_empty() {
            self.name.clone()
        } else {
            self.provider_identifier
                .clone()
                .unwrap_or_else(|| self.id.to_string())
        }
    }

    /// `Display()`: the display name, else the username
    /// (`hscontrol/types/users.go:144-146`).
    #[must_use]
    pub fn display(&self) -> String {
        if self.display_name.is_empty() {
            self.username()
        } else {
            self.display_name.clone()
        }
    }

    /// The value of one column, for a write.
    ///
    /// # Errors
    ///
    /// [`DbError::Other`] when the column is one the user does not carry.
    pub fn column_value(&self, column: &str) -> Result<Value> {
        Ok(match column {
            "id" => Value::Int(self.id),
            "created_at" => opt_time(self.created_at.as_ref()),
            "updated_at" => opt_time(self.updated_at.as_ref()),
            "deleted_at" => opt_time(self.deleted_at.as_ref()),
            "name" => Value::Text(self.name.clone()),
            "display_name" => Value::Text(self.display_name.clone()),
            "email" => Value::Text(self.email.clone()),
            "provider_identifier" => opt_text(self.provider_identifier.as_deref()),
            "provider" => Value::Text(self.provider.clone()),
            "profile_pic_url" => Value::Text(self.profile_pic_url.clone()),
            other => {
                return Err(DbError::Other(format!(
                    "users has no column {other} in this port"
                )));
            }
        })
    }

    /// Reads a user row.
    ///
    /// # Errors
    ///
    /// The database's own error when a column is missing or does not hold the
    /// type the row has, and [`DbError::UnreadableColumn`] when a datetime
    /// column holds text that is not a datetime.
    pub fn from_row(row: &AnyRow) -> Result<Self> {
        Ok(Self {
            id: row.i64("id")?,
            created_at: row.opt_time("created_at")?,
            updated_at: row.opt_time("updated_at")?,
            deleted_at: row.opt_time("deleted_at")?,
            name: row.text("name")?,
            display_name: row.text("display_name")?,
            email: row.text("email")?,
            provider_identifier: row.opt_text("provider_identifier")?,
            provider: row.text("provider")?,
            profile_pic_url: row.text("profile_pic_url")?,
        })
    }
}

/// The parameters of a user insert, in [`USER_INSERT_COLUMNS`] order.
///
/// # Errors
///
/// [`DbError::Other`] when a column of [`USER_INSERT_COLUMNS`] is one the user
/// does not carry.
pub fn user_insert_args(user: &User) -> Result<Args> {
    args_for(&USER_INSERT_COLUMNS, |column| user.column_value(column))
}

/// The parameters of a user update, in [`USER_UPDATE_COLUMNS`] order, then the
/// `id` of the `WHERE`.
///
/// # Errors
///
/// [`DbError::Other`] when a column of [`USER_UPDATE_COLUMNS`] is one the user
/// does not carry.
pub fn user_update_args(user: &User) -> Result<Args> {
    Ok(args_for(&USER_UPDATE_COLUMNS, |column| user.column_value(column))?.int(user.id))
}

/// A row of `credentials` (`hscontrol/types/credential.go:138-180`).
#[derive(Clone, Debug, PartialEq)]
pub struct Credential {
    /// `id`.
    pub id: i64,
    /// `kind`.
    pub kind: CredentialKind,
    /// `identifier`: the public lookup key, 12 hex characters for a key this
    /// build made.
    pub identifier: String,
    /// `hash`: the storage form of the secret, `$sha256$<hex>` for a key this
    /// build made; `NULL` only on a revoked legacy row.
    pub hash: Option<Vec<u8>>,
    /// `user_id`: the owner of an API key, the user of a pre-auth key.
    pub user_id: Option<i64>,
    /// `description`.
    pub description: String,
    /// `scopes`: a JSON array, or `NULL`.
    pub scopes: Option<Vec<String>>,
    /// `tags`: a JSON array, or `NULL`.
    pub tags: Option<Vec<String>>,
    /// `reusable`: `NULL` for a kind that does not use it.
    pub reusable: Option<bool>,
    /// `ephemeral`.
    pub ephemeral: bool,
    /// `used`: whether a single-use key has been consumed.
    pub used: bool,
    /// `last_seen`.
    pub last_seen: Option<GoTime>,
    /// `client_id`: for an OAuth token, the client that issued it.
    pub client_id: String,
    /// `created_at`.
    pub created_at: Option<GoTime>,
    /// `expiration`.
    pub expiration: Option<GoTime>,
    /// `revoked`: set when the credential was revoked; a repeated revoke keeps
    /// the first time.
    pub revoked: Option<GoTime>,
    /// `created_by_token`: whether an OAuth access token made this credential.
    pub created_by_token: bool,
    /// `created_by_user_id`: the user who made the credential that made this one.
    pub created_by_user_id: Option<i64>,
    /// `first_used`: when a node first joined with a pre-auth key.
    pub first_used: Option<GoTime>,
}

/// The columns a credential read selects.
pub const CREDENTIAL_COLUMNS: [&str; 19] = [
    "id",
    "kind",
    "identifier",
    "hash",
    "user_id",
    "description",
    "scopes",
    "tags",
    "reusable",
    "ephemeral",
    "used",
    "last_seen",
    "client_id",
    "created_at",
    "expiration",
    "revoked",
    "created_by_token",
    "created_by_user_id",
    "first_used",
];

/// The columns a credential insert writes.
pub const CREDENTIAL_INSERT_COLUMNS: [&str; 18] = [
    "kind",
    "identifier",
    "hash",
    "user_id",
    "description",
    "scopes",
    "tags",
    "reusable",
    "ephemeral",
    "used",
    "last_seen",
    "client_id",
    "created_at",
    "expiration",
    "revoked",
    "created_by_token",
    "created_by_user_id",
    "first_used",
];

impl Credential {
    /// Whether tags define what the credential creates: a tagged pre-auth key
    /// makes tagged nodes (`hscontrol/types/credential.go:184-186`).
    #[must_use]
    pub fn is_tagged(&self) -> bool {
        self.tags.as_ref().is_some_and(|tags| !tags.is_empty())
    }

    /// The value of one column, for a write.
    ///
    /// # Errors
    ///
    /// [`DbError::Other`] when the column is one the credential does not carry,
    /// and the database's own error when a list column cannot be encoded.
    pub fn column_value(&self, column: &str) -> Result<Value> {
        Ok(match column {
            "id" => Value::Int(self.id),
            "kind" => Value::Text(self.kind.as_str().to_owned()),
            "identifier" => Value::Text(self.identifier.clone()),
            "hash" => Value::OptBlob(self.hash.clone()),
            "user_id" => Value::OptInt(self.user_id),
            "description" => Value::Text(self.description.clone()),
            "scopes" => Value::OptText(encode_json_list(self.scopes.as_deref())?),
            "tags" => Value::OptText(encode_json_list(self.tags.as_deref())?),
            "reusable" => Value::OptBool(self.reusable),
            "ephemeral" => Value::Bool(self.ephemeral),
            "used" => Value::Bool(self.used),
            "last_seen" => opt_time(self.last_seen.as_ref()),
            "client_id" => Value::Text(self.client_id.clone()),
            "created_at" => opt_time(self.created_at.as_ref()),
            "expiration" => opt_time(self.expiration.as_ref()),
            "revoked" => opt_time(self.revoked.as_ref()),
            "created_by_token" => Value::Bool(self.created_by_token),
            "created_by_user_id" => Value::OptInt(self.created_by_user_id),
            "first_used" => opt_time(self.first_used.as_ref()),
            other => {
                return Err(DbError::Other(format!(
                    "credentials has no column {other} in this port"
                )));
            }
        })
    }

    /// Reads a credential row.
    ///
    /// # Errors
    ///
    /// The database's own error when a column is missing or does not hold the
    /// type the row has, and [`DbError::UnreadableColumn`] when the `kind`
    /// column holds a kind the table does not allow, when a datetime column
    /// holds text that is not a datetime, or when a list column holds text that
    /// is not a JSON array.
    pub fn from_row(row: &AnyRow) -> Result<Self> {
        let kind = row.text("kind")?;
        let kind = CredentialKind::parse(&kind).ok_or_else(|| {
            DbError::unreadable("credentials.kind", &kind, "not a kind the table allows")
        })?;

        Ok(Self {
            id: row.i64("id")?,
            kind,
            identifier: row.text("identifier")?,
            hash: row.opt_blob("hash")?,
            user_id: row.opt_i64("user_id")?,
            description: row.text("description")?,
            scopes: decode_json_list(row.opt_text("scopes")?.as_deref(), "credentials.scopes")?,
            tags: decode_json_list(row.opt_text("tags")?.as_deref(), "credentials.tags")?,
            reusable: row.opt_bool("reusable")?,
            ephemeral: row.bool("ephemeral")?,
            used: row.bool("used")?,
            last_seen: row.opt_time("last_seen")?,
            client_id: row.text("client_id")?,
            created_at: row.opt_time("created_at")?,
            expiration: row.opt_time("expiration")?,
            revoked: row.opt_time("revoked")?,
            created_by_token: row.bool("created_by_token")?,
            created_by_user_id: row.opt_i64("created_by_user_id")?,
            first_used: row.opt_time("first_used")?,
        })
    }
}

/// The parameters of a credential insert, in [`CREDENTIAL_INSERT_COLUMNS`]
/// order.
///
/// # Errors
///
/// [`DbError::Other`] when a column of [`CREDENTIAL_INSERT_COLUMNS`] is one the
/// credential does not carry, and the database's own error when a list column
/// cannot be encoded.
pub fn credential_insert_args(credential: &Credential) -> Result<Args> {
    args_for(&CREDENTIAL_INSERT_COLUMNS, |column| {
        credential.column_value(column)
    })
}

/// A row of `policies` (`hscontrol/types/policy.go:15-20`).
#[derive(Clone, Debug, PartialEq)]
pub struct Policy {
    /// `id`.
    pub id: i64,
    /// `created_at`.
    pub created_at: Option<GoTime>,
    /// `updated_at`.
    pub updated_at: Option<GoTime>,
    /// `deleted_at`: `NULL` while the row is alive.
    pub deleted_at: Option<GoTime>,
    /// `data`: the policy document, `HuJSON` text.
    pub data: String,
}

/// The columns a policy read selects.
pub const POLICY_COLUMNS: [&str; 5] = ["id", "created_at", "updated_at", "deleted_at", "data"];

/// The columns a policy insert writes.
pub const POLICY_INSERT_COLUMNS: [&str; 4] = ["created_at", "updated_at", "deleted_at", "data"];

impl Policy {
    /// The value of one column, for a write.
    ///
    /// # Errors
    ///
    /// [`DbError::Other`] when the column is one the policy does not carry.
    pub fn column_value(&self, column: &str) -> Result<Value> {
        Ok(match column {
            "id" => Value::Int(self.id),
            "created_at" => opt_time(self.created_at.as_ref()),
            "updated_at" => opt_time(self.updated_at.as_ref()),
            "deleted_at" => opt_time(self.deleted_at.as_ref()),
            "data" => Value::Text(self.data.clone()),
            other => {
                return Err(DbError::Other(format!(
                    "policies has no column {other} in this port"
                )));
            }
        })
    }

    /// Reads a policy row.
    ///
    /// # Errors
    ///
    /// The database's own error when a column is missing or does not hold the
    /// type the row has, and [`DbError::UnreadableColumn`] when a datetime
    /// column holds text that is not a datetime.
    pub fn from_row(row: &AnyRow) -> Result<Self> {
        Ok(Self {
            id: row.i64("id")?,
            created_at: row.opt_time("created_at")?,
            updated_at: row.opt_time("updated_at")?,
            deleted_at: row.opt_time("deleted_at")?,
            data: row.text("data")?,
        })
    }
}

/// The parameters of a policy insert, in [`POLICY_INSERT_COLUMNS`] order.
///
/// # Errors
///
/// [`DbError::Other`] when a column of [`POLICY_INSERT_COLUMNS`] is one the
/// policy does not carry.
pub fn policy_insert_args(policy: &Policy) -> Result<Args> {
    args_for(&POLICY_INSERT_COLUMNS, |column| policy.column_value(column))
}

/// A key column: `NULL` is the zero key, which is how the original's
/// `TextSerialiser` leaves a field it finds empty.
fn key_column<T: Default>(row: &AnyRow, column: &str, parse: fn(&str) -> Option<T>) -> Result<T> {
    match row.opt_text(column)? {
        None => Ok(T::default()),
        Some(text) => {
            parse(&text).ok_or_else(|| DbError::unreadable(column, &text, "not a key of this type"))
        }
    }
}

/// An address column: `NULL` is no address, and anything else has to be
/// `netip.Addr` text.
fn addr_column(row: &AnyRow, column: &str) -> Result<Option<GoAddr>> {
    match row.opt_text(column)? {
        None => Ok(None),
        Some(text) => GoAddr::parse(&text)
            .map(Some)
            .ok_or_else(|| DbError::unreadable(column, &text, "not an IP address")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_node() -> Node {
        Node {
            id: 1,
            machine_key: MachineKey::parse(&format!("mkey:{}", "0b".repeat(32))).expect("a key"),
            node_key: NodeKey::parse(&format!("nodekey:{}", "9d".repeat(32))).expect("a key"),
            disco_key: DiscoKey::default(),
            endpoints: Some(vec![
                GoAddrPort::parse("192.0.2.1:41641").expect("an endpoint"),
            ]),
            host_info: Some(r#"{"Hostname":"fake-1"}"#.to_owned()),
            ipv4: GoAddr::parse("100.64.0.1"),
            ipv6: GoAddr::parse("fd7a:115c:a1e0::1"),
            last_control_address: None,
            hostname: "fake-1".to_owned(),
            given_name: "fake-1".to_owned(),
            user_id: Some(1),
            register_method: "cli".to_owned(),
            created_by_user_id: Some(1),
            tags: None,
            auth_key_id: None,
            ephemeral: false,
            expiry: None,
            key_expiry_disabled: false,
            last_seen: None,
            approved_routes: Some(vec![GoPrefix::parse("10.0.0.0/8").expect("a prefix")]),
            auto_approved_routes: None,
            created_at: GoTime::parse("2026-12-04 11:49:03.370705+08:00"),
            updated_at: GoTime::parse("2026-12-04 11:49:03.370821+08:00"),
            deleted_at: None,
            is_online: None,
            unhealthy: false,
            approved: false,
            session_start: None,
            announced_routes: Vec::new(),
        }
    }

    fn sample_credential() -> Credential {
        Credential {
            id: 1,
            kind: CredentialKind::ApiKey,
            identifier: "0123456789ab".to_owned(),
            hash: Some(b"$sha256$00".to_vec()),
            user_id: None,
            description: String::new(),
            scopes: None,
            tags: None,
            reusable: None,
            ephemeral: false,
            used: false,
            last_seen: None,
            client_id: String::new(),
            created_at: None,
            expiration: None,
            revoked: None,
            created_by_token: false,
            created_by_user_id: None,
            first_used: None,
        }
    }

    #[test]
    fn every_column_a_write_names_is_handled() {
        let node = sample_node();
        for column in NODE_COLUMNS
            .iter()
            .chain(NODE_INSERT_COLUMNS.iter())
            .chain(NODE_UPDATE_COLUMNS.iter())
        {
            node.column_value(column)
                .unwrap_or_else(|error| panic!("nodes.{column}: {error}"));
        }

        let user = User {
            id: 1,
            created_at: None,
            updated_at: None,
            deleted_at: None,
            name: "alice".to_owned(),
            display_name: String::new(),
            email: String::new(),
            provider_identifier: None,
            provider: String::new(),
            profile_pic_url: String::new(),
        };
        for column in USER_COLUMNS
            .iter()
            .chain(USER_INSERT_COLUMNS.iter())
            .chain(USER_UPDATE_COLUMNS.iter())
        {
            user.column_value(column)
                .unwrap_or_else(|error| panic!("users.{column}: {error}"));
        }

        let credential = sample_credential();
        for column in CREDENTIAL_COLUMNS
            .iter()
            .chain(CREDENTIAL_INSERT_COLUMNS.iter())
        {
            credential
                .column_value(column)
                .unwrap_or_else(|error| panic!("credentials.{column}: {error}"));
        }

        let policy = Policy {
            id: 1,
            created_at: None,
            updated_at: None,
            deleted_at: None,
            data: "{}".to_owned(),
        };
        for column in POLICY_COLUMNS.iter().chain(POLICY_INSERT_COLUMNS.iter()) {
            policy
                .column_value(column)
                .unwrap_or_else(|error| panic!("policies.{column}: {error}"));
        }
    }

    #[test]
    fn a_column_the_row_type_does_not_carry_is_an_error() {
        let node = sample_node();
        let error = node.column_value("nope").expect_err("refuses");
        assert!(error.to_string().contains("nope"));
    }

    #[test]
    fn the_write_parameters_follow_the_column_lists() {
        let node = sample_node();
        assert_eq!(
            node_insert_args(&node).expect("args").values().len(),
            NODE_INSERT_COLUMNS.len()
        );
        // An update binds the columns and then the id of the WHERE.
        assert_eq!(
            node_update_args(&node).expect("args").values().len(),
            NODE_UPDATE_COLUMNS.len() + 1
        );
    }

    #[test]
    fn statements_are_built_from_the_same_lists() {
        let insert = insert_sql("nodes", &NODE_INSERT_COLUMNS);
        assert!(insert.starts_with("INSERT INTO nodes (machine_key, node_key, disco_key,"));
        assert!(insert.ends_with("RETURNING id"));
        // 24 columns, 5 of which are datetimes and take `?t`.
        assert_eq!(insert.matches("?t").count(), 5);
        assert_eq!(insert.matches('?').count(), 24);

        let update = update_sql("nodes", &NODE_UPDATE_COLUMNS);
        assert!(update.starts_with("UPDATE nodes SET machine_key = ?,"));
        assert!(update.ends_with("WHERE id = ?"));
        assert_eq!(update.matches("?t").count(), 3);

        let select = select_list(&NODE_COLUMNS);
        assert!(select.contains("t(created_at)"));
        assert!(select.contains("t(last_seen)"));
        assert!(select.contains("host_info"));
    }

    #[test]
    fn a_tagged_node_is_owned_by_its_tags() {
        let mut node = sample_node();
        assert!(!node.is_tagged());
        node.tags = Some(vec!["tag:server".to_owned()]);
        assert!(node.is_tagged());
        // An empty list is not tags.
        node.tags = Some(Vec::new());
        assert!(!node.is_tagged());
    }

    #[test]
    fn credential_kinds_match_the_tables_check_constraint() {
        for kind in [
            CredentialKind::ApiKey,
            CredentialKind::PreAuthKey,
            CredentialKind::OAuthClient,
            CredentialKind::OAuthToken,
        ] {
            assert_eq!(CredentialKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(CredentialKind::parse("apikey"), None);
    }

    #[test]
    fn a_users_name_falls_back_the_way_the_original_does() {
        let mut user = User {
            id: 7,
            created_at: None,
            updated_at: None,
            deleted_at: None,
            name: "alice".to_owned(),
            display_name: String::new(),
            email: String::new(),
            provider_identifier: None,
            provider: String::new(),
            profile_pic_url: String::new(),
        };
        assert_eq!(user.username(), "alice");
        assert_eq!(user.display(), "alice");

        user.email = "alice@example.com".to_owned();
        assert_eq!(user.username(), "alice@example.com");

        user.display_name = "Alice".to_owned();
        assert_eq!(user.display(), "Alice");

        user.email.clear();
        user.name.clear();
        assert_eq!(user.username(), "7");
    }
}
