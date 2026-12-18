//! The errors of the database layer, with the original's texts.
//!
//! The original returns sentinel errors whose text the API layer, the CLI and
//! the tests match on (`hscontrol/db/preauth_keys.go:19-28`, `api_key.go:23-29`,
//! `oauth.go:18-28`, `secret.go:51-71`, `db.go:242-263`). A port that reworded
//! one would change what a client is told, so every variant here renders the
//! original's text exactly, and the sentinels that wrap
//! `gorm.ErrRecordNotFound` still answer [`DbError::is_record_not_found`], the
//! way `errors.Is(err, gorm.ErrRecordNotFound)` does in Go.

use std::fmt;

/// `gorm.ErrRecordNotFound`.
pub const RECORD_NOT_FOUND: &str = "record not found";

/// A failure of the database layer.
#[derive(Debug)]
pub enum DbError {
    /// `ErrDatabaseMissing`: the file a tool was pointed at is not there.
    DatabaseMissing {
        /// The path that does not exist.
        path: String,
    },
    /// `ErrNotHeadscale`: the database is not one this server wrote.
    NotHeadscale {
        /// What is wrong with it, as the original words it.
        detail: String,
    },
    /// `ErrSchemaOlder`: the database lacks a migration this build lists.
    SchemaOlder {
        /// The migration it lacks, or the reason it is too old.
        detail: String,
    },
    /// `ErrSchemaUnknown`: the database records a migration this build does not
    /// know.
    SchemaUnknown {
        /// The recorded migration id.
        id: String,
    },
    /// `VersionError`: a headscale of another minor version last opened it.
    Version {
        /// The version stored in `database_versions`.
        stored: String,
        /// The version of the build reading it.
        current: String,
    },
    /// `ErrInUse`: another program has the database open.
    InUse {
        /// What the original adds to the sentinel.
        detail: String,
    },
    /// `ErrNeedsRecovery`: a read-only open found a write only a writer can
    /// recover.
    NeedsRecovery {
        /// The driver's own text.
        detail: String,
    },
    /// `ErrDatabaseInUse`: another headscale server holds the database.
    DatabaseInUse {
        /// The path, when the SQLite lock names one.
        path: Option<String>,
    },
    /// `errDatabaseNotSupported`.
    DatabaseNotSupported,
    /// `errForeignKeyConstraintsViolated`.
    ForeignKeyConstraintsViolated,
    /// `gorm.ErrRecordNotFound`.
    RecordNotFound,
    /// `ErrUserNotFound`.
    UserNotFound,
    /// `ErrPreAuthKeyNotFound`.
    PreAuthKeyNotFound,
    /// `ErrPreAuthKeyFailedToParse`.
    PreAuthKeyFailedToParse {
        /// What is wrong with the key, as `parsePrefixedKey` words it.
        detail: String,
    },
    /// `ErrPreAuthKeyACLTagInvalid`.
    PreAuthKeyAclTagInvalid {
        /// The offending tag and the reason.
        detail: String,
    },
    /// `ErrPreAuthKeyNotTaggedOrOwned`.
    PreAuthKeyNotTaggedOrOwned,
    /// `types.PAKError`: a pre-auth key that is refused, with the text the
    /// client is shown.
    PreAuthKeyRefused {
        /// The refusal: `invalid authkey`, `authkey revoked`,
        /// `authkey expired`, `authkey already used`.
        reason: String,
    },
    /// `ErrAPIKeyNotFound`.
    ApiKeyNotFound,
    /// `ErrAPIKeyFailedToParse`.
    ApiKeyFailedToParse {
        /// What is wrong with the key.
        detail: String,
    },
    /// `ErrAPIKeyExpired`.
    ApiKeyExpired,
    /// `ErrAPIKeyRevoked`.
    ApiKeyRevoked,
    /// `ErrOAuthClientNotFound`.
    OAuthClientNotFound,
    /// `ErrOAuthClientFailedToParse`.
    OAuthClientFailedToParse {
        /// What is wrong with the secret.
        detail: String,
    },
    /// `ErrOAuthClientRevoked`.
    OAuthClientRevoked,
    /// `ErrOAuthClientScopeInvalid`.
    OAuthClientScopeInvalid {
        /// The offending scopes, as `validateScopes` words them.
        detail: String,
    },
    /// `ErrAccessTokenNotFound`.
    AccessTokenNotFound,
    /// `ErrAccessTokenFailedToParse`.
    AccessTokenFailedToParse {
        /// What is wrong with the token.
        detail: String,
    },
    /// `ErrAccessTokenExpired`.
    AccessTokenExpired,
    /// `ErrAccessTokenClientRevoked`.
    AccessTokenClientRevoked,
    /// `errSecretHashMalformed`.
    SecretHashMalformed,
    /// `errSecretMismatch`.
    SecretMismatch,
    /// `ErrLegacyHashBusy`.
    LegacyHashBusy,
    /// `ErrCredentialStore`.
    CredentialStore {
        /// What failed while the credential was read.
        detail: String,
    },
    /// `ErrCredentialEnded`.
    CredentialEnded,
    /// `ErrNodeNotFound` (`hscontrol/db/node.go:42`).
    NodeNotFound,
    /// `types.ErrPolicyNotFound` (`hscontrol/types/policy.go:9`).
    PolicyNotFound,
    /// `ErrUserNotUnique` with the count the original appends
    /// (`hscontrol/db/users.go:139`).
    UserNotUnique {
        /// How many users matched.
        found: usize,
    },
    /// `ErrUserNameTaken` (`hscontrol/db/users.go:27`).
    UserNameTaken,
    /// `ErrUserEmailTaken` (`hscontrol/db/users.go:28`).
    UserEmailTaken,
    /// `UserHasNodesError` (`hscontrol/db/users.go:121-135`).
    UserStillHasNodes {
        /// How many nodes the user still has.
        count: usize,
        /// The nodes, as `"<id> (<hostname>)"` joined by `", "`.
        nodes: String,
    },
    /// `ErrCannotChangeOIDCUser` (`hscontrol/db/users.go:303`).
    CannotChangeOidcUser,
    /// `ErrCouldNotAllocateIP` (`hscontrol/db/ip.go:23`).
    CouldNotAllocateIp,
    /// `errIPAllocatorNil` (`hscontrol/db/ip.go:22`).
    IpAllocatorNil,
    /// `errGeneratedIPBytesInvalid` (`hscontrol/db/ip.go:20`).
    GeneratedIpBytesInvalid,
    /// `errGeneratedIPNotInPrefix` with the addresses the original names
    /// (`hscontrol/db/ip.go:21,371-373`).
    GeneratedIpNotInPrefix {
        /// The address that fell outside the prefix.
        ip: String,
        /// The prefix it has to be in.
        prefix: String,
    },
    /// `util.ErrUsernameTooShort` (`hscontrol/util/dns.go:19`).
    UsernameTooShort,
    /// `util.ErrUsernameMustStartLetter` (`hscontrol/util/dns.go:20`).
    UsernameMustStartLetter,
    /// `util.ErrUsernameTooManyAt` (`hscontrol/util/dns.go:21`).
    UsernameTooManyAt,
    /// `util.ErrUsernameInvalidChar` with the offending character
    /// (`hscontrol/util/dns.go:22,58-60`).
    UsernameInvalidChar {
        /// The character that is not allowed.
        character: char,
    },
    /// A column the port cannot read as what the original stores in it.
    ///
    /// Never a silent default: a row the original would read and the port
    /// cannot is a bug in the port, reported as one.
    UnreadableColumn {
        /// The table and column.
        column: String,
        /// What the column held.
        value: String,
        /// Why it cannot be read.
        reason: String,
    },
    /// The database engine's own failure.
    Sqlx(sqlx::Error),
    /// Anything else, with the original's wording.
    Other(String),
    /// A failure with the original's wording in front of another failure: Go's
    /// `fmt.Errorf("…: %w", err)`.
    ///
    /// The original wraps this way everywhere — `looking up authkey credential:
    /// credential store failed: <the driver's text>` is three levels — and what
    /// it wraps stays reachable, the way `errors.Is` and `errors.Unwrap` reach
    /// it in Go.
    Wrapped {
        /// The wording the original puts in front.
        context: String,
        /// The failure it wraps.
        source: Box<DbError>,
    },
}

impl DbError {
    /// Whether the error is `gorm.ErrRecordNotFound` or a sentinel that wraps
    /// it, which is what `errors.Is(err, gorm.ErrRecordNotFound)` answers in
    /// Go.
    #[must_use]
    pub fn is_record_not_found(&self) -> bool {
        match self {
            Self::RecordNotFound
            | Self::PreAuthKeyNotFound
            | Self::ApiKeyNotFound
            | Self::OAuthClientNotFound
            | Self::AccessTokenNotFound => true,
            // `errors.Is` follows the chain of `%w`, so a wrapped sentinel
            // still answers what it wrapped.
            Self::Wrapped { source, .. } => source.is_record_not_found(),
            _ => false,
        }
    }

    /// The failure the original's wording wraps, if any: Go's `errors.Unwrap`.
    #[must_use]
    pub fn cause(&self) -> Option<&Self> {
        match self {
            Self::Wrapped { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }

    /// A failure with the original's wording in front of it: Go's
    /// `fmt.Errorf("%s: %w", context, err)`.
    #[must_use]
    pub fn wrapped(context: impl Into<String>, source: Self) -> Self {
        Self::Wrapped {
            context: context.into(),
            source: Box::new(source),
        }
    }

    /// A column the port cannot read.
    #[must_use]
    pub fn unreadable(column: &str, value: impl fmt::Display, reason: impl fmt::Display) -> Self {
        Self::UnreadableColumn {
            column: column.to_owned(),
            value: value.to_string(),
            reason: reason.to_string(),
        }
    }

    /// `ErrPreAuthKeyFailedToParse` with its detail.
    #[must_use]
    pub fn pre_auth_key_parse(detail: impl Into<String>) -> Self {
        Self::PreAuthKeyFailedToParse {
            detail: detail.into(),
        }
    }

    /// `ErrAPIKeyFailedToParse` with its detail.
    #[must_use]
    pub fn api_key_parse(detail: impl Into<String>) -> Self {
        Self::ApiKeyFailedToParse {
            detail: detail.into(),
        }
    }
}

impl DbError {
    /// The text of a failure that carries nothing: the original's `errors.New`
    /// sentinels, and the parse sentinels with no detail appended.
    fn sentinel_text(&self) -> Option<&'static str> {
        Some(match self {
            Self::DatabaseNotSupported => "database type not supported",
            Self::ForeignKeyConstraintsViolated => "foreign key constraints violated",
            Self::RecordNotFound => RECORD_NOT_FOUND,
            Self::UserNotFound => "user not found",
            Self::PreAuthKeyNotTaggedOrOwned => "auth-key must be either tagged or owned by user",
            Self::ApiKeyExpired => "API key expired",
            Self::ApiKeyRevoked => "API key revoked",
            Self::OAuthClientRevoked => "oauth client revoked",
            Self::AccessTokenExpired => "oauth access token expired",
            Self::AccessTokenClientRevoked => {
                "oauth access token issuing client revoked or deleted"
            }
            Self::SecretHashMalformed => "malformed secret hash",
            Self::SecretMismatch => "secret does not match hash",
            Self::LegacyHashBusy => "legacy hash verification is busy",
            Self::CredentialEnded => "the credential of the request ended",
            Self::NodeNotFound => "node not found",
            Self::PolicyNotFound => "acl policy not found",
            Self::UserNameTaken => "the name equals a text of another user",
            Self::UserEmailTaken => "the email equals a text of another user",
            Self::CannotChangeOidcUser => "cannot edit OIDC user",
            Self::CouldNotAllocateIp => "failed to allocate IP",
            Self::IpAllocatorNil => "ip allocator was nil",
            Self::GeneratedIpBytesInvalid => "generated ip bytes are invalid ip",
            Self::UsernameTooShort => "username must be at least 2 characters long",
            Self::UsernameMustStartLetter => "username must start with a letter",
            Self::UsernameTooManyAt => "username cannot contain more than one '@'",
            // A parse sentinel with nothing appended is the bare `errors.New`.
            Self::PreAuthKeyFailedToParse { detail } if detail.is_empty() => {
                "failed to parse auth-key"
            }
            Self::ApiKeyFailedToParse { detail } if detail.is_empty() => "failed to parse ApiKey",
            Self::OAuthClientFailedToParse { detail } if detail.is_empty() => {
                "failed to parse oauth client secret"
            }
            Self::AccessTokenFailedToParse { detail } if detail.is_empty() => {
                "failed to parse oauth access token"
            }
            _ => return None,
        })
    }

    /// The text of a failure that carries something: the original's wording
    /// with the value it names.
    fn detail_text(&self) -> Option<String> {
        Some(match self {
            Self::DatabaseMissing { path } => format!("{path}: the database does not exist"),
            Self::NotHeadscale { detail } => {
                format!("this is not a Headscale database: {detail}")
            }
            Self::SchemaOlder { detail } => {
                format!("the database's schema is older than this headscale's: {detail}")
            }
            Self::SchemaUnknown { id } => {
                format!("the database has a migration that this headscale does not know: {id}")
            }
            Self::Version { stored, current } => {
                format!("the database was last opened by headscale {stored}, and this is {current}")
            }
            Self::InUse { detail } => format!("another program has the database open: {detail}"),
            Self::NeedsRecovery { detail } => format!(
                "the database holds a write that was not finished, \
                 which only a writer can recover: {detail}"
            ),
            Self::DatabaseInUse { path: Some(path) } => {
                format!("database is in use by another headscale server: {path}")
            }
            Self::DatabaseInUse { path: None } => {
                "database is in use by another headscale server".to_owned()
            }
            Self::PreAuthKeyNotFound => format!("auth-key not found: {RECORD_NOT_FOUND}"),
            Self::PreAuthKeyFailedToParse { detail } => {
                format!("failed to parse auth-key: {detail}")
            }
            Self::PreAuthKeyAclTagInvalid { detail } => {
                format!("auth-key tag is invalid: {detail}")
            }
            Self::PreAuthKeyRefused { reason } => reason.clone(),
            Self::ApiKeyNotFound => format!("API key not found: {RECORD_NOT_FOUND}"),
            Self::ApiKeyFailedToParse { detail } => format!("failed to parse ApiKey: {detail}"),
            Self::OAuthClientNotFound => format!("oauth client not found: {RECORD_NOT_FOUND}"),
            Self::OAuthClientFailedToParse { detail } => {
                format!("failed to parse oauth client secret: {detail}")
            }
            Self::OAuthClientScopeInvalid { detail } => {
                format!("oauth client scope invalid: {detail}")
            }
            Self::AccessTokenNotFound => {
                format!("oauth access token not found: {RECORD_NOT_FOUND}")
            }
            Self::AccessTokenFailedToParse { detail } => {
                format!("failed to parse oauth access token: {detail}")
            }
            Self::CredentialStore { detail } => format!("credential store failed: {detail}"),
            Self::UserNotUnique { found } => format!("expected exactly one user, found {found}"),
            Self::UserStillHasNodes { count, nodes } => format!(
                "user not empty: node(s) found: {count} node(s) must be deleted first: {nodes}"
            ),
            Self::GeneratedIpNotInPrefix { ip, prefix } => {
                format!("generated ip not in prefix: ip({ip}) not in prefix({prefix})")
            }
            Self::UsernameInvalidChar { character } => {
                format!("username contains invalid character: '{character}'")
            }
            Self::UnreadableColumn {
                column,
                value,
                reason,
            } => format!("reading {column}: {reason} (value: {value})"),
            Self::Sqlx(error) => error.to_string(),
            Self::Other(text) => text.clone(),
            Self::Wrapped { context, source } => format!("{context}: {source}"),
            _ => return None,
        })
    }
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.sentinel_text(), self.detail_text()) {
            (Some(text), _) => f.write_str(text),
            (None, Some(text)) => f.write_str(&text),
            // INFALLIBLE: every variant of `DbError` is answered by one of the
            // two; a variant that is not prints nothing rather than panicking.
            (None, None) => Ok(()),
        }
    }
}

impl std::error::Error for DbError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlx(error) => Some(error),
            Self::Wrapped { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}

impl PartialEq for DbError {
    /// Two errors are equal when they say the same thing.
    ///
    /// The equivalence bar of this port is what a caller is told, and
    /// `sqlx::Error` has no equality of its own, so the comparison is on the
    /// rendered text. Tests use it; nothing in the port branches on it.
    fn eq(&self, other: &Self) -> bool {
        self.to_string() == other.to_string()
    }
}

impl From<sqlx::Error> for DbError {
    fn from(error: sqlx::Error) -> Self {
        match &error {
            sqlx::Error::RowNotFound => Self::RecordNotFound,
            _ => Self::Sqlx(error),
        }
    }
}

/// The result of a database operation.
pub type Result<T> = std::result::Result<T, DbError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentinels_render_the_originals_text() {
        assert_eq!(DbError::RecordNotFound.to_string(), "record not found");
        assert_eq!(
            DbError::PreAuthKeyNotFound.to_string(),
            "auth-key not found: record not found"
        );
        assert_eq!(
            DbError::ApiKeyNotFound.to_string(),
            "API key not found: record not found"
        );
        assert_eq!(
            DbError::OAuthClientNotFound.to_string(),
            "oauth client not found: record not found"
        );
        assert_eq!(
            DbError::AccessTokenNotFound.to_string(),
            "oauth access token not found: record not found"
        );
        assert_eq!(DbError::ApiKeyExpired.to_string(), "API key expired");
        assert_eq!(DbError::ApiKeyRevoked.to_string(), "API key revoked");
        assert_eq!(
            DbError::PreAuthKeyNotTaggedOrOwned.to_string(),
            "auth-key must be either tagged or owned by user"
        );
        assert_eq!(DbError::UserNotFound.to_string(), "user not found");
        assert_eq!(
            DbError::SecretMismatch.to_string(),
            "secret does not match hash"
        );
        assert_eq!(
            DbError::LegacyHashBusy.to_string(),
            "legacy hash verification is busy"
        );
        assert_eq!(
            DbError::CredentialEnded.to_string(),
            "the credential of the request ended"
        );
    }

    #[test]
    fn a_bare_parse_sentinel_has_no_tail() {
        // The original's sentinels are plain `errors.New`: nothing is appended
        // when the caller adds no detail (`api_key.go:24`, `oauth.go:20,25`,
        // `preauth_keys.go:416`).
        assert_eq!(
            DbError::PreAuthKeyFailedToParse {
                detail: String::new()
            }
            .to_string(),
            "failed to parse auth-key"
        );
        assert_eq!(
            DbError::ApiKeyFailedToParse {
                detail: String::new()
            }
            .to_string(),
            "failed to parse ApiKey"
        );
        assert_eq!(
            DbError::OAuthClientFailedToParse {
                detail: String::new()
            }
            .to_string(),
            "failed to parse oauth client secret"
        );
        assert_eq!(
            DbError::AccessTokenFailedToParse {
                detail: String::new()
            }
            .to_string(),
            "failed to parse oauth access token"
        );
    }

    #[test]
    fn a_wrap_keeps_the_wording_and_the_cause() {
        // `fmt.Errorf("looking up %s credential: %w: %w", kind,
        // ErrCredentialStore, err)` (`secret.go:118`).
        let error = DbError::wrapped(
            "looking up authkey credential",
            DbError::CredentialStore {
                detail: "no such table: credentials".to_owned(),
            },
        );
        assert_eq!(
            error.to_string(),
            "looking up authkey credential: credential store failed: no such table: credentials"
        );
        assert!(
            matches!(error.cause(), Some(DbError::CredentialStore { .. })),
            "the cause stays reachable"
        );

        // `errors.Is` follows the chain.
        let wrapped_not_found = DbError::wrapped("reading the node", DbError::RecordNotFound);
        assert!(wrapped_not_found.is_record_not_found());
        assert!(!error.is_record_not_found());
    }

    #[test]
    fn wrappers_add_the_originals_prefix() {
        assert_eq!(
            DbError::pre_auth_key_parse(
                "key too short, expected at least 77 chars after prefix, got 3"
            )
            .to_string(),
            "failed to parse auth-key: key too short, expected at least 77 chars after prefix, got 3"
        );
        assert_eq!(
            DbError::api_key_parse("prefix too short").to_string(),
            "failed to parse ApiKey: prefix too short"
        );
        assert_eq!(
            DbError::PreAuthKeyAclTagInvalid {
                detail: "'server' did not begin with 'tag:'".to_owned()
            }
            .to_string(),
            "auth-key tag is invalid: 'server' did not begin with 'tag:'"
        );
        assert_eq!(
            DbError::NotHeadscale {
                detail: "it has no migrations table".to_owned()
            }
            .to_string(),
            "this is not a Headscale database: it has no migrations table"
        );
        assert_eq!(
            DbError::SchemaOlder {
                detail: "it lacks the migration 202611252300-credential-first-used".to_owned()
            }
            .to_string(),
            "the database's schema is older than this headscale's: \
             it lacks the migration 202611252300-credential-first-used"
        );
        assert_eq!(
            DbError::SchemaUnknown {
                id: "209901011200-from-the-future".to_owned()
            }
            .to_string(),
            "the database has a migration that this headscale does not know: \
             209901011200-from-the-future"
        );
        assert_eq!(
            DbError::Version {
                stored: "v0.29.1".to_owned(),
                current: "v0.30.0".to_owned()
            }
            .to_string(),
            "the database was last opened by headscale v0.29.1, and this is v0.30.0"
        );
    }

    #[test]
    fn the_node_user_policy_and_ip_sentinels_render_the_originals_text() {
        assert_eq!(DbError::NodeNotFound.to_string(), "node not found");
        assert_eq!(DbError::PolicyNotFound.to_string(), "acl policy not found");
        assert_eq!(
            DbError::UserNotUnique { found: 2 }.to_string(),
            "expected exactly one user, found 2"
        );
        assert_eq!(
            DbError::UserNameTaken.to_string(),
            "the name equals a text of another user"
        );
        assert_eq!(
            DbError::UserEmailTaken.to_string(),
            "the email equals a text of another user"
        );
        assert_eq!(
            DbError::UserStillHasNodes {
                count: 2,
                nodes: "3 (laptop), 4 (phone)".to_owned()
            }
            .to_string(),
            "user not empty: node(s) found: 2 node(s) must be deleted first: 3 (laptop), 4 (phone)"
        );
        assert_eq!(
            DbError::CannotChangeOidcUser.to_string(),
            "cannot edit OIDC user"
        );
        assert_eq!(
            DbError::CouldNotAllocateIp.to_string(),
            "failed to allocate IP"
        );
        assert_eq!(DbError::IpAllocatorNil.to_string(), "ip allocator was nil");
        assert_eq!(
            DbError::GeneratedIpBytesInvalid.to_string(),
            "generated ip bytes are invalid ip"
        );
        assert_eq!(
            DbError::GeneratedIpNotInPrefix {
                ip: "100.64.0.1".to_owned(),
                prefix: "10.0.0.0/8".to_owned()
            }
            .to_string(),
            "generated ip not in prefix: ip(100.64.0.1) not in prefix(10.0.0.0/8)"
        );
        assert_eq!(
            DbError::UsernameTooShort.to_string(),
            "username must be at least 2 characters long"
        );
        assert_eq!(
            DbError::UsernameMustStartLetter.to_string(),
            "username must start with a letter"
        );
        assert_eq!(
            DbError::UsernameTooManyAt.to_string(),
            "username cannot contain more than one '@'"
        );
        assert_eq!(
            DbError::UsernameInvalidChar { character: ' ' }.to_string(),
            "username contains invalid character: ' '"
        );
    }

    #[test]
    fn the_not_found_wrappers_answer_like_errors_is() {
        assert!(DbError::RecordNotFound.is_record_not_found());
        assert!(DbError::PreAuthKeyNotFound.is_record_not_found());
        assert!(DbError::ApiKeyNotFound.is_record_not_found());
        assert!(DbError::OAuthClientNotFound.is_record_not_found());
        assert!(DbError::AccessTokenNotFound.is_record_not_found());
        assert!(!DbError::UserNotFound.is_record_not_found());
        assert!(!DbError::ApiKeyExpired.is_record_not_found());
    }
}
