//! The credential statements: the rows of the `credentials` table, and what
//! may be done with them.
//!
//! The table holds every authenticatable secret of the server — API keys,
//! pre-auth keys, OAuth clients and OAuth access tokens — discriminated by
//! its `kind` column. A row has no soft delete: a credential that is revoked
//! keeps its record, revoked, until the removal takes it
//! (`hscontrol/db/credential.go:41-53`).
//!
//! The datetimes are never compared in SQL: SQLite stores them as text, so
//! the original compares them as instants in Go
//! (`hscontrol/db/credential.go:49-53`) and so does this port.

use chrono::Timelike;

use crate::db::{Args, EngineKind, Executor, Value};
use crate::error::{DbError, Result};
use crate::time::GoTime;
use crate::types::{
    CREDENTIAL_COLUMNS, CREDENTIAL_INSERT_COLUMNS, Credential, CredentialKind,
    credential_insert_args, insert_sql, select_list,
};

use crate::db::secrets::{self, KEY_IDENTIFIER_LENGTH, generate_secret};

/// `apiKeyPrefix` (`hscontrol/db/api_key.go:16`).
pub const API_KEY_PREFIX: &str = "hskey-api-";

/// `authKeyPrefix` (`hscontrol/db/preauth_keys.go:62`).
pub const AUTH_KEY_PREFIX: &str = "hskey-auth-";

/// `types.OAuthClientPrefix` (`hscontrol/types/oauth.go:12`).
pub const OAUTH_CLIENT_PREFIX: &str = "hskey-client-";

/// `types.TailscaleOAuthClientPrefix` (`hscontrol/types/oauth.go:20`): the
/// spelling the stock Tailscale client uses, which the same stored client
/// authenticates under.
pub const TAILSCALE_OAUTH_CLIENT_PREFIX: &str = "tskey-client-";

/// `types.AccessTokenPrefix` (`hscontrol/types/oauth.go:26`).
pub const ACCESS_TOKEN_PREFIX: &str = "hskey-oauthtok-";

/// `legacyAPIPrefixLength` (`hscontrol/db/api_key.go:20`): the length of the
/// prefix of a pre-`hskey` "prefix.secret" key.
const LEGACY_API_PREFIX_LENGTH: usize = 7;

/// `idsPerStatement` (`hscontrol/db/credential.go:109`): the rows one
/// statement binds.
const IDS_PER_STATEMENT: i64 = 1000;

/// `apiKeyLastSeenEvery` (`hscontrol/db/api_key.go:275`): how old the stored
/// last use of an API key may grow before a request writes it again.
const API_KEY_LAST_SEEN_EVERY: chrono::TimeDelta = chrono::TimeDelta::minutes(1);

/// `maxAccessTokensPerClient` (`hscontrol/db/oauth.go:33`): the access tokens
/// kept for one OAuth client.
const MAX_ACCESS_TOKENS_PER_CLIENT: i64 = 1000;

/// `scope.Known()` (`hscontrol/scope/scope.go:58-70`): the vocabulary of the
/// OAuth capability scopes.
///
/// A scope outside it satisfies no requirement, so storing one would mint a
/// client with fewer permissions than asked for.
pub const KNOWN_SCOPES: [&str; 18] = [
    "all",
    "all:read",
    "auth_keys",
    "auth_keys:read",
    "oauth_keys",
    "oauth_keys:read",
    "devices:core",
    "devices:core:read",
    "devices:routes",
    "devices:routes:read",
    "devices:posture_attributes",
    "devices:posture_attributes:read",
    "policy_file",
    "policy_file:read",
    "feature_settings",
    "feature_settings:read",
    "users",
    "users:read",
];

/// `createCredential`: the row of the `credentials` table, and the id the
/// database gave it.
///
/// The original writes the row in the create of each kind
/// (`hscontrol/db/preauth_keys.go:179`, `hscontrol/db/api_key.go:101`,
/// `hscontrol/db/oauth.go:152`); the port writes it here, from the column
/// list of [`crate::types::CREDENTIAL_INSERT_COLUMNS`].
///
/// A credential without a creation time gets one, as gorm sets it for a new
/// row.
///
/// The original holds the user that owns the credential and the credential
/// that asked for it (`holdCredential`, `hscontrol/db/credential.go:194`)
/// before it writes; this slice writes the row, and the caller holds what it
/// needs.
///
/// # Errors
///
/// When the insert fails, or when the row carries a column the credential
/// does not hold.
pub async fn create_credential(ex: &mut Executor<'_>, credential: &Credential) -> Result<i64> {
    let mut row = credential.clone();
    if row.created_at.is_none() {
        row.created_at = Some(GoTime::now_local());
    }

    let sql = insert_sql("credentials", &CREDENTIAL_INSERT_COLUMNS);
    let args = credential_insert_args(&row)?;

    let inserted = ex.fetch_optional(&sql, args).await?;
    let Some(inserted) = inserted else {
        return Err(DbError::Other(
            "the credentials insert returned no row".to_owned(),
        ));
    };

    inserted.i64("id")
}

/// `getCredential` (`hscontrol/db/credential.go:253`): the credential of kind
/// with that id, revoked or not.
///
/// # Errors
///
/// `not_found` when there is no such credential, and the store's own error
/// when the read fails.
pub async fn get_credential_by_id(
    ex: &mut Executor<'_>,
    kind: CredentialKind,
    id: i64,
    not_found: DbError,
) -> Result<Credential> {
    let sql = format!(
        "SELECT {} FROM credentials WHERE kind = ? AND id = ?",
        select_list(&CREDENTIAL_COLUMNS)
    );
    let args = Args::new().text(kind.as_str()).int(id);

    let row = ex.fetch_optional(&sql, args).await?;
    let Some(row) = row else {
        return Err(not_found);
    };

    Credential::from_row(&row)
}

/// `ListPreAuthKeys`, `ListOAuthClients` (`hscontrol/db/preauth_keys.go:205`,
/// `hscontrol/db/oauth.go:230`): every credential of kind, in id order.
///
/// # Errors
///
/// When the read fails.
pub async fn list_credentials(
    ex: &mut Executor<'_>,
    kind: CredentialKind,
) -> Result<Vec<Credential>> {
    let sql = format!(
        "SELECT {} FROM credentials WHERE kind = ? ORDER BY id",
        select_list(&CREDENTIAL_COLUMNS)
    );
    let args = Args::new().text(kind.as_str());

    let rows = ex.fetch_all(&sql, args).await?;
    rows.iter().map(Credential::from_row).collect()
}

/// `pageCredentials` (`hscontrol/db/preauth_keys.go:330`): in id order, up to
/// `limit` credentials of kind with an id above `after`.
///
/// The original narrows the page further with a filter this port does not
/// carry; the page itself is the same.
///
/// # Errors
///
/// When the read fails.
pub async fn page_credentials(
    ex: &mut Executor<'_>,
    kind: CredentialKind,
    after: i64,
    limit: i64,
) -> Result<Vec<Credential>> {
    let sql = format!(
        "SELECT {} FROM credentials WHERE kind = ? AND id > ? ORDER BY id LIMIT ?",
        select_list(&CREDENTIAL_COLUMNS)
    );
    let args = Args::new().text(kind.as_str()).int(after).int(limit);

    let rows = ex.fetch_all(&sql, args).await?;
    rows.iter().map(Credential::from_row).collect()
}

/// `revokeCredential` (`hscontrol/db/credential.go:27`): the credential of
/// kind that `column` holds `value` is refused from now on, and its record
/// stays, revoked, until the removal takes it.
///
/// A credential that is revoked already keeps its first time, so a repeated
/// revoke changes nothing. The column is `id` or `identifier`.
///
/// # Errors
///
/// `not_found` when no credential matches, and the store's own error when the
/// write fails.
pub async fn revoke_credential(
    ex: &mut Executor<'_>,
    kind: CredentialKind,
    column: &str,
    value: Value,
    not_found: DbError,
) -> Result<()> {
    if !matches!(column, "id" | "identifier") {
        return Err(DbError::Other(format!(
            "credentials is not revoked by the column {column}"
        )));
    }

    let sql = format!(
        "UPDATE credentials SET revoked = COALESCE(revoked, ?t) WHERE kind = ? AND {column} = ?"
    );
    let now = GoTime::now_utc_micros();
    let args = Args::new().time(&now).text(kind.as_str()).push(value);

    let rows = ex.execute(&sql, args).await?;
    if rows == 0 {
        return Err(not_found);
    }

    Ok(())
}

/// `ClaimPreAuthKey` (`hscontrol/db/preauth_keys.go:654`): the last check of
/// a registration with the key, made in the registration's transaction.
///
/// A revoked or expired key is refused, and with `consume` a single-use key
/// another node took. The write locks the key's row, so one that committed is
/// seen, and one that has not waits for this registration.
///
/// The expiry is compared here, not in SQL: SQLite compares stored times as
/// text, in whatever zone wrote them.
///
/// # Errors
///
/// [`DbError::PreAuthKeyNotFound`] when the key is gone, and the refusal the
/// original answers: `authkey revoked`, `authkey expired` or
/// `authkey already used`.
pub async fn claim_pre_auth_key(
    ex: &mut Executor<'_>,
    id: i64,
    consume: bool,
) -> Result<Credential> {
    // A reusable key's row is written as it is, for the lock and the count.
    let sql = if consume {
        "UPDATE credentials SET used = true, first_used = COALESCE(first_used, ?t) \
         WHERE kind = ? AND id = ? AND revoked IS NULL AND used = false"
    } else {
        "UPDATE credentials SET used = used, first_used = COALESCE(first_used, ?t) \
         WHERE kind = ? AND id = ? AND revoked IS NULL"
    };

    let now = GoTime::now_utc();
    let args = Args::new()
        .time(&now)
        .text(CredentialKind::PreAuthKey.as_str())
        .int(id);

    let rows = ex.execute(sql, args).await?;

    // Read after the write holds the row.
    let sql = format!(
        "SELECT {} FROM credentials WHERE kind = ? AND id = ?",
        select_list(&CREDENTIAL_COLUMNS)
    );
    let args = Args::new()
        .text(CredentialKind::PreAuthKey.as_str())
        .int(id);

    let row = ex.fetch_optional(&sql, args).await?;
    let Some(row) = row else {
        return Err(DbError::PreAuthKeyNotFound);
    };
    let credential = Credential::from_row(&row)?;

    if credential.revoked.is_some() {
        return Err(DbError::PreAuthKeyRefused {
            reason: "authkey revoked".to_owned(),
        });
    }

    let now = GoTime::now_local();
    if let Some(expiration) = credential.expiration.as_ref()
        && expired_at(expiration, &now)
    {
        return Err(DbError::PreAuthKeyRefused {
            reason: "authkey expired".to_owned(),
        });
    }

    if rows == 0 {
        return Err(DbError::PreAuthKeyRefused {
            reason: "authkey already used".to_owned(),
        });
    }

    Ok(credential)
}

/// `types.PreAuthKey.ValidAt` (`hscontrol/types/preauth_key.go:126-149`):
/// why the key cannot be used, if it cannot.
///
/// The checks are the original's, in the original's order: revoked, expired,
/// and — for a key that is not reusable — used. A key that is `None` is
/// refused with `invalid authkey`, which this port cannot answer, as it
/// takes the key itself.
///
/// # Errors
///
/// The refusal, when the key cannot be used.
#[must_use]
pub fn pre_auth_key_refusal(credential: &Credential, now: &GoTime) -> Option<DbError> {
    if credential.revoked.is_some() {
        return Some(DbError::PreAuthKeyRefused {
            reason: "authkey revoked".to_owned(),
        });
    }

    if let Some(expiration) = credential.expiration.as_ref()
        && expired_at(expiration, now)
    {
        return Some(DbError::PreAuthKeyRefused {
            reason: "authkey expired".to_owned(),
        });
    }

    if !credential.reusable.unwrap_or(false) && credential.used {
        return Some(DbError::PreAuthKeyRefused {
            reason: "authkey already used".to_owned(),
        });
    }

    None
}

/// `DestroyPreAuthKey` (`hscontrol/db/preauth_keys.go:568`): the key is gone.
///
/// A referenced ephemeral key is revoked instead, so its nodes keep the key
/// they joined with. Any other key is removed along with its nodes'
/// `auth_key_id` references.
///
/// # Errors
///
/// [`DbError::PreAuthKeyNotFound`] when there is no such key, and the
/// store's own error when a write fails.
pub async fn destroy_pre_auth_key(ex: &mut Executor<'_>, id: i64) -> Result<()> {
    let now = GoTime::now_utc_micros();
    let revoked = ex
        .execute(
            "UPDATE credentials SET revoked = COALESCE(revoked, ?t) \
             WHERE kind = ? AND id = ? AND ephemeral = true \
             AND id IN (SELECT auth_key_id FROM nodes WHERE auth_key_id IS NOT NULL)",
            Args::new()
                .time(&now)
                .text(CredentialKind::PreAuthKey.as_str())
                .int(id),
        )
        .await?;
    if revoked > 0 {
        return Ok(());
    }

    // First, clear the foreign key reference on any nodes using this key.
    ex.execute(
        "UPDATE nodes SET auth_key_id = NULL WHERE auth_key_id = ?",
        Args::new().int(id),
    )
    .await
    .map_err(|error| DbError::Other(format!("clearing auth_key_id on nodes: {error}")))?;

    // Then delete the key.
    let deleted = ex
        .execute(
            "DELETE FROM credentials WHERE kind = ? AND id = ?",
            Args::new()
                .text(CredentialKind::PreAuthKey.as_str())
                .int(id),
        )
        .await?;
    if deleted == 0 {
        return Err(DbError::PreAuthKeyNotFound);
    }

    Ok(())
}

/// `ExpirePreAuthKey` (`hscontrol/db/preauth_keys.go:705`): the key expires
/// now.
///
/// The original writes the local `time.Now()` here, not the UTC one it uses
/// for a revoke, so the port does the same: the text the column holds is the
/// one the original wrote.
///
/// # Errors
///
/// [`DbError::PreAuthKeyNotFound`] when there is no such key, and the
/// store's own error when the write fails.
pub async fn expire_pre_auth_key(ex: &mut Executor<'_>, id: i64) -> Result<()> {
    let now = GoTime::now_local();
    let rows = ex
        .execute(
            "UPDATE credentials SET expiration = ?t WHERE kind = ? AND id = ?",
            Args::new()
                .time(&now)
                .text(CredentialKind::PreAuthKey.as_str())
                .int(id),
        )
        .await?;
    if rows == 0 {
        return Err(DbError::PreAuthKeyNotFound);
    }

    Ok(())
}

/// `AuthenticateAPIKey` (`hscontrol/db/api_key.go:248`): the API key the
/// secret holds, when it is neither revoked nor expired.
///
/// # Errors
///
/// The original's: [`DbError::ApiKeyFailedToParse`] for a secret that is not
/// a key, [`DbError::ApiKeyNotFound`] for an unknown identifier and for a
/// wrong secret, [`DbError::ApiKeyRevoked`] and [`DbError::ApiKeyExpired`]
/// for a key that ended.
pub async fn authenticate_api_key(ex: &mut Executor<'_>, key_str: &str) -> Result<Credential> {
    let credential = validate_api_key_credential(ex, key_str).await?;

    let now = GoTime::now_local();
    if credential.revoked.is_some() {
        return Err(DbError::ApiKeyRevoked);
    }
    if let Some(expiration) = credential.expiration.as_ref()
        && expired_at(expiration, &now)
    {
        return Err(DbError::ApiKeyExpired);
    }

    let mut credential = credential;
    record_api_key_use(ex, &mut credential, &now).await?;

    Ok(credential)
}

/// `ValidateAPIKey` (`hscontrol/db/api_key.go:228`): whether the secret is an
/// API key that is neither expired nor revoked.
///
/// The original hides an expired and a revoked key behind `(false, nil)`: the
/// caller learns that the key is no good, but not why. Every other failure
/// is answered with its error.
///
/// The answer is a pair, as the original's: the bool says whether the key
/// may be used, the error says why it may not.
pub async fn validate_api_key(ex: &mut Executor<'_>, key_str: &str) -> (bool, Option<DbError>) {
    match authenticate_api_key(ex, key_str).await {
        Ok(_) => (true, None),
        Err(DbError::ApiKeyExpired | DbError::ApiKeyRevoked) => (false, None),
        Err(error) => (false, Some(error)),
    }
}

/// `validateAPIKey` (`hscontrol/db/api_key.go:390`): the API key whose
/// secret the string holds, whatever its state.
///
/// # Errors
///
/// [`DbError::ApiKeyFailedToParse`] for a secret that is not a key, and
/// [`DbError::ApiKeyNotFound`] for an unknown identifier and for a wrong
/// secret.
async fn validate_api_key_credential(ex: &mut Executor<'_>, key_str: &str) -> Result<Credential> {
    if key_str.is_empty() {
        return Err(DbError::ApiKeyFailedToParse {
            detail: String::new(),
        });
    }

    // The new format: hskey-api-{prefix}-{secret}.
    let Some(rest) = cut_credential_prefix(key_str, CredentialKind::ApiKey) else {
        // The legacy format: prefix.secret.
        return validate_legacy_api_key(ex, key_str).await;
    };

    let (prefix, secret) = parse_prefixed_key(rest, CredentialKind::ApiKey)?;

    secrets::authenticate_credential(
        ex,
        CredentialKind::ApiKey,
        &prefix,
        &secret,
        DbError::ApiKeyNotFound,
    )
    .await
}

/// `validateLegacyAPIKey` (`hscontrol/db/api_key.go:416`): the API key of a
/// pre-`hskey` "prefix.secret" key.
///
/// # Errors
///
/// [`DbError::ApiKeyFailedToParse`] for a secret that is not one, and
/// [`DbError::ApiKeyNotFound`] for an unknown identifier and for a wrong
/// secret.
async fn validate_legacy_api_key(ex: &mut Executor<'_>, key_str: &str) -> Result<Credential> {
    // The legacy format uses "." as the separator.
    let Some((prefix, secret)) = key_str.split_once('.') else {
        return Err(DbError::ApiKeyFailedToParse {
            detail: String::new(),
        });
    };

    // The legacy prefix is seven characters.
    if prefix.len() != LEGACY_API_PREFIX_LENGTH {
        return Err(DbError::ApiKeyFailedToParse {
            detail: "legacy prefix length mismatch".to_owned(),
        });
    }

    secrets::authenticate_credential(
        ex,
        CredentialKind::ApiKey,
        prefix,
        secret,
        DbError::ApiKeyNotFound,
    )
    .await
}

/// `ParseAPIKeyPrefix` (`hscontrol/db/api_key.go:353`): the database prefix of
/// a display prefix.
///
/// It takes `hskey-api-{12chars}-***`, `hskey-api-{12chars}` and the bare
/// `{12chars}`; a legacy seven-character prefix is taken as it is.
///
/// # Errors
///
/// [`DbError::ApiKeyFailedToParse`] when the prefix is too short or holds
/// characters the original does not accept.
pub fn parse_api_key_prefix(display_prefix: &str) -> Result<String> {
    // Already the twelve-character prefix.
    if display_prefix.len() == KEY_IDENTIFIER_LENGTH
        && is_valid_base64_url_safe(display_prefix.as_bytes())
    {
        return Ok(display_prefix.to_owned());
    }

    if let Some(remainder) = display_prefix.strip_prefix(API_KEY_PREFIX) {
        if remainder.len() < KEY_IDENTIFIER_LENGTH {
            return Err(DbError::api_key_parse("prefix too short"));
        }

        let prefix = &remainder.as_bytes()[..KEY_IDENTIFIER_LENGTH];
        if !is_valid_base64_url_safe(prefix) {
            return Err(DbError::api_key_parse("prefix contains invalid characters"));
        }

        let prefix = std::str::from_utf8(prefix)
            .map_err(|_| DbError::api_key_parse("prefix contains invalid characters"))?;

        return Ok(prefix.to_owned());
    }

    // A legacy prefix, or another format: as it is.
    Ok(display_prefix.to_owned())
}

/// `recordAPIKeyUse` (`hscontrol/db/api_key.go:288`): stores `now` as the
/// last use of the key, when the stored one is older than a minute.
///
/// The original runs this in a transaction: it first holds the row while the
/// key is not revoked, and then reads the last use, the revoke and the
/// expiry, comparing them here as instants. The port needs a transaction
/// too: pass the executor of one, or the hold does not hold.
///
/// A key that ended writes nothing. A write that fails is logged and the
/// request goes on: the key is valid, only the time is late.
///
/// # Errors
///
/// [`DbError::ApiKeyNotFound`], [`DbError::ApiKeyRevoked`] and
/// [`DbError::ApiKeyExpired`] when the key ended. Every other failure is
/// logged and answered as a success, as the original does.
pub async fn record_api_key_use(
    ex: &mut Executor<'_>,
    credential: &mut Credential,
    now: &GoTime,
) -> Result<()> {
    if let Some(last_seen) = credential.last_seen.as_ref()
        && now.instant() - last_seen.instant() < API_KEY_LAST_SEEN_EVERY
    {
        return Ok(());
    }

    let mut seen = truncated_to_micros(now);

    match write_api_key_use(ex, credential.id, now, &mut seen).await {
        Ok(()) => {
            credential.last_seen = Some(seen);
            Ok(())
        }
        Err(error) => {
            if matches!(
                error,
                DbError::ApiKeyNotFound | DbError::ApiKeyRevoked | DbError::ApiKeyExpired
            ) {
                return Err(error);
            }

            tracing::warn!(
                credential = credential.id,
                %error,
                "recording the use of an API key"
            );

            Ok(())
        }
    }
}

/// The body of [`record_api_key_use`]: the hold, the read and the write.
///
/// The time that is written is returned through `seen`: a use that another
/// request recorded meanwhile writes nothing, and the time that is already
/// stored is kept.
async fn write_api_key_use(
    ex: &mut Executor<'_>,
    id: i64,
    now: &GoTime,
    seen: &mut GoTime,
) -> Result<()> {
    // Hold the row while the key is not revoked.
    let held = ex
        .execute(
            "UPDATE credentials SET last_seen = last_seen WHERE id = ? AND revoked IS NULL",
            Args::new().int(id),
        )
        .await?;

    let sql = "SELECT t(last_seen), t(revoked), t(expiration) FROM credentials WHERE id = ?";
    let row = ex.fetch_optional(sql, Args::new().int(id)).await?;

    let Some(row) = row else {
        return Err(DbError::ApiKeyNotFound);
    };

    let revoked = row.opt_time("revoked")?;
    let expiration = row.opt_time("expiration")?;
    let last_seen = row.opt_time("last_seen")?;

    if revoked.is_some() || held == 0 {
        return Err(DbError::ApiKeyRevoked);
    }
    if let Some(expiration) = expiration.as_ref()
        && expired_at(expiration, now)
    {
        return Err(DbError::ApiKeyExpired);
    }

    // The last use read before the hold may be stale, so a use that is late,
    // or one that another request recorded meanwhile, writes nothing.
    if let Some(last_seen) = last_seen
        && seen.instant() - last_seen.instant() < API_KEY_LAST_SEEN_EVERY
    {
        *seen = last_seen;

        return Ok(());
    }

    ex.execute(
        "UPDATE credentials SET last_seen = ?t WHERE id = ?",
        Args::new().time(seen).int(id),
    )
    .await?;

    Ok(())
}

/// `SetAPIKeyUser` (`hscontrol/db/api_key.go:340`): the owning user of an
/// API key.
///
/// # Errors
///
/// [`DbError::ApiKeyNotFound`] when there is no such key, and the store's
/// own error when the write fails.
pub async fn set_api_key_user(ex: &mut Executor<'_>, key_id: i64, user_id: i64) -> Result<()> {
    let rows = ex
        .execute(
            "UPDATE credentials SET user_id = ? WHERE kind = ? AND id = ?",
            Args::new()
                .int(user_id)
                .text(CredentialKind::ApiKey.as_str())
                .int(key_id),
        )
        .await?;
    if rows == 0 {
        return Err(DbError::ApiKeyNotFound);
    }

    Ok(())
}

/// `DestroyAPIKey` (`hscontrol/db/api_key.go:186`): the API key is gone.
///
/// # Errors
///
/// [`DbError::ApiKeyNotFound`] when there is no such key, and the store's
/// own error when the delete fails.
pub async fn destroy_api_key(ex: &mut Executor<'_>, id: i64) -> Result<()> {
    let rows = ex
        .execute(
            "DELETE FROM credentials WHERE kind = ? AND id = ?",
            Args::new().text(CredentialKind::ApiKey.as_str()).int(id),
        )
        .await?;
    if rows == 0 {
        return Err(DbError::ApiKeyNotFound);
    }

    Ok(())
}

/// `ExpireAPIKey` (`hscontrol/db/api_key.go:196`): the API key expires now.
///
/// The original writes the local `time.Now()` here, so the port does the
/// same.
///
/// # Errors
///
/// [`DbError::ApiKeyNotFound`] when there is no such key, and the store's
/// own error when the write fails.
pub async fn expire_api_key(ex: &mut Executor<'_>, id: i64) -> Result<()> {
    let now = GoTime::now_local();
    let rows = ex
        .execute(
            "UPDATE credentials SET expiration = ?t WHERE kind = ? AND id = ?",
            Args::new()
                .time(&now)
                .text(CredentialKind::ApiKey.as_str())
                .int(id),
        )
        .await?;
    if rows == 0 {
        return Err(DbError::ApiKeyNotFound);
    }

    Ok(())
}

/// `RevokeAPIKey` (`hscontrol/db/api_key.go:207`): the API key is refused
/// from the next request on, and its record stays, revoked, until the
/// removal.
///
/// # Errors
///
/// [`DbError::ApiKeyNotFound`] when there is no such key, and the store's
/// own error when the write fails.
pub async fn revoke_api_key(ex: &mut Executor<'_>, id: i64) -> Result<()> {
    revoke_credential(
        ex,
        CredentialKind::ApiKey,
        "id",
        Value::Int(id),
        DbError::ApiKeyNotFound,
    )
    .await
}

/// `ListAPIKeys` (`hscontrol/db/api_key.go:139`): every API key that is not
/// revoked, in id order.
///
/// # Errors
///
/// When the read fails.
pub async fn list_api_keys(ex: &mut Executor<'_>) -> Result<Vec<Credential>> {
    let sql = format!(
        "SELECT {} FROM credentials WHERE kind = ? AND revoked IS NULL ORDER BY id",
        select_list(&CREDENTIAL_COLUMNS)
    );
    let args = Args::new().text(CredentialKind::ApiKey.as_str());

    let rows = ex.fetch_all(&sql, args).await?;
    rows.iter().map(Credential::from_row).collect()
}

/// `CreateOAuthClientFrom` (`hscontrol/db/oauth.go:96`): the OAuth client,
/// and its secret, shown once.
///
/// The tags are spelled as tags and the scopes are known, each folded and
/// sorted.
///
/// The original also holds the user who made the client and the credential
/// that asked for it (`holdCredential`, `hscontrol/db/credential.go:194`);
/// this slice writes the row, and the caller holds what it needs.
///
/// # Errors
///
/// [`DbError::PreAuthKeyAclTagInvalid`] when a tag does not begin with
/// `tag:`, [`DbError::OAuthClientScopeInvalid`] when a scope is not one of
/// [`KNOWN_SCOPES`], and the store's own error when the insert fails.
pub async fn create_oauth_client(
    ex: &mut Executor<'_>,
    scopes: &[String],
    tags: &[String],
    description: &str,
    created_by_user_id: Option<i64>,
) -> Result<(String, Credential)> {
    let tags = validate_acl_tags(tags)?;
    validate_scopes(scopes)?;
    let scopes = folded(scopes);

    let (secret, client_id, hash) = generate_secret(OAUTH_CLIENT_PREFIX)?;

    let mut credential = Credential {
        id: 0,
        kind: CredentialKind::OAuthClient,
        identifier: client_id,
        hash: Some(hash),
        user_id: created_by_user_id,
        description: description.to_owned(),
        scopes: Some(scopes),
        tags: Some(tags),
        reusable: None,
        ephemeral: false,
        used: false,
        last_seen: None,
        client_id: String::new(),
        created_at: Some(GoTime::now_utc()),
        expiration: None,
        revoked: None,
        created_by_token: false,
        created_by_user_id: None,
        first_used: None,
    };

    credential.id = create_credential(ex, &credential).await?;

    Ok((secret, credential))
}

/// `AuthenticateOAuthClient` (`hscontrol/db/oauth.go:185`): the OAuth client
/// the secret holds, when it is not revoked.
///
/// The secret may carry `?key=value` attributes, as Tailscale's does when it
/// is used directly as an auth key; they are cut before the parse. Both
/// `hskey-client-` and `tskey-client-` are accepted: the prefix is a label,
/// cut before the lookup, so the same stored client authenticates under
/// either.
///
/// # Errors
///
/// [`DbError::OAuthClientFailedToParse`] for a secret that is not one,
/// [`DbError::OAuthClientNotFound`] for an unknown client and for a wrong
/// secret, and [`DbError::OAuthClientRevoked`] for a revoked client.
pub async fn authenticate_oauth_client(
    ex: &mut Executor<'_>,
    secret_str: &str,
) -> Result<Credential> {
    if secret_str.is_empty() {
        return Err(DbError::OAuthClientFailedToParse {
            detail: String::new(),
        });
    }

    let secret_str = secret_str.split('?').next().unwrap_or(secret_str);

    let Some(rest) = cut_credential_prefix(secret_str, CredentialKind::OAuthClient) else {
        return Err(DbError::OAuthClientFailedToParse {
            detail: String::new(),
        });
    };

    let (client_id, secret) = parse_prefixed_key(rest, CredentialKind::OAuthClient)?;

    let credential = secrets::authenticate_credential(
        ex,
        CredentialKind::OAuthClient,
        &client_id,
        &secret,
        DbError::OAuthClientNotFound,
    )
    .await?;

    if credential.revoked.is_some() {
        return Err(DbError::OAuthClientRevoked);
    }

    Ok(credential)
}

/// `revokeOAuthClient` (`hscontrol/db/oauth.go:258`): the client is refused,
/// and the access tokens it issued are deleted, so none of them
/// authenticates after the revoke answers.
///
/// # Errors
///
/// [`DbError::OAuthClientNotFound`] when there is no such client, and the
/// store's own error when a write fails.
pub async fn revoke_oauth_client(ex: &mut Executor<'_>, client_id: &str) -> Result<()> {
    revoke_credential(
        ex,
        CredentialKind::OAuthClient,
        "identifier",
        Value::Text(client_id.to_owned()),
        DbError::OAuthClientNotFound,
    )
    .await?;

    ex.execute(
        "DELETE FROM credentials WHERE kind = ? AND client_id = ?",
        Args::new()
            .text(CredentialKind::OAuthToken.as_str())
            .text(client_id),
    )
    .await?;

    Ok(())
}

/// `MintAccessToken` (`hscontrol/db/oauth.go:276`): the access token, and its
/// secret, shown once.
///
/// The mint holds the client's row while it is not revoked: a revoke that is
/// open holds the mint until it commits, and the mint then refuses, so no
/// token is minted after the revoke answered. Only the newest
/// [`MAX_ACCESS_TOKENS_PER_CLIENT`] tokens of the client are kept.
///
/// # Errors
///
/// [`DbError::OAuthClientNotFound`] when there is no such client,
/// [`DbError::OAuthClientRevoked`] when it is revoked, and the store's own
/// error when a write fails.
pub async fn mint_access_token(
    ex: &mut Executor<'_>,
    client_id: &str,
    scopes: &[String],
    tags: &[String],
    expiration: Option<&GoTime>,
) -> Result<(String, Credential)> {
    let (secret, prefix, hash) = generate_secret(ACCESS_TOKEN_PREFIX)?;
    let scopes = folded(scopes);
    let tags = folded(tags);

    // Hold the client's row while it is not revoked.
    let held = ex
        .execute(
            "UPDATE credentials SET revoked = revoked \
             WHERE kind = ? AND identifier = ? AND revoked IS NULL",
            Args::new()
                .text(CredentialKind::OAuthClient.as_str())
                .text(client_id),
        )
        .await?;

    if held == 0 {
        let sql = "SELECT count(*) AS n FROM credentials WHERE kind = ? AND identifier = ?";
        let args = Args::new()
            .text(CredentialKind::OAuthClient.as_str())
            .text(client_id);
        let rows = ex.fetch_all(sql, args).await?;
        let found = rows
            .first()
            .map(|row| row.i64("n"))
            .transpose()?
            .unwrap_or_default();

        if found == 0 {
            return Err(DbError::OAuthClientNotFound);
        }

        return Err(DbError::OAuthClientRevoked);
    }

    let mut credential = Credential {
        id: 0,
        kind: CredentialKind::OAuthToken,
        identifier: prefix,
        hash: Some(hash),
        user_id: None,
        description: String::new(),
        scopes: Some(scopes),
        tags: Some(tags),
        reusable: None,
        ephemeral: false,
        used: false,
        last_seen: None,
        client_id: client_id.to_owned(),
        created_at: Some(GoTime::now_utc()),
        expiration: expiration.cloned(),
        revoked: None,
        created_by_token: false,
        created_by_user_id: None,
        first_used: None,
    };

    credential.id = create_credential(ex, &credential).await?;

    // Under the limit the subquery is NULL and nothing is deleted.
    ex.execute(
        "DELETE FROM credentials WHERE kind = ? AND client_id = ? AND id <= (\
         SELECT id FROM credentials WHERE kind = ? AND client_id = ? \
         ORDER BY id DESC LIMIT 1 OFFSET ?)",
        Args::new()
            .text(CredentialKind::OAuthToken.as_str())
            .text(client_id)
            .text(CredentialKind::OAuthToken.as_str())
            .text(client_id)
            .int(MAX_ACCESS_TOKENS_PER_CLIENT),
    )
    .await?;

    Ok((secret, credential))
}

/// `AuthenticateAccessToken` (`hscontrol/db/oauth.go:356`): the access token
/// the secret holds, when it is not expired and its client still stands.
///
/// # Errors
///
/// [`DbError::AccessTokenFailedToParse`] for a secret that is not a token,
/// [`DbError::AccessTokenNotFound`] for an unknown token and for a wrong
/// secret, [`DbError::AccessTokenExpired`] for an expired token, and
/// [`DbError::AccessTokenClientRevoked`] when the issuing client is revoked
/// or gone.
pub async fn authenticate_access_token(
    ex: &mut Executor<'_>,
    token_str: &str,
) -> Result<Credential> {
    if token_str.is_empty() {
        return Err(DbError::AccessTokenFailedToParse {
            detail: String::new(),
        });
    }

    let Some(rest) = cut_credential_prefix(token_str, CredentialKind::OAuthToken) else {
        return Err(DbError::AccessTokenFailedToParse {
            detail: String::new(),
        });
    };

    let (prefix, secret) = parse_prefixed_key(rest, CredentialKind::OAuthToken)?;

    let token = secrets::authenticate_credential(
        ex,
        CredentialKind::OAuthToken,
        &prefix,
        &secret,
        DbError::AccessTokenNotFound,
    )
    .await?;

    let now = GoTime::now_local();
    if let Some(expiration) = token.expiration.as_ref()
        && expiration.instant() < now.instant()
    {
        return Err(DbError::AccessTokenExpired);
    }

    // Bind the validity to the issuing client: a token whose client has been
    // revoked or deleted is rejected.
    let sql = format!(
        "SELECT {} FROM credentials WHERE kind = ? AND identifier = ?",
        select_list(&CREDENTIAL_COLUMNS)
    );
    let args = Args::new()
        .text(CredentialKind::OAuthClient.as_str())
        .text(&token.client_id);

    let row = ex.fetch_optional(&sql, args).await.map_err(|error| {
        DbError::wrapped(
            "looking up issuing oauth client",
            DbError::CredentialStore {
                detail: error.to_string(),
            },
        )
    })?;

    let Some(row) = row else {
        return Err(DbError::AccessTokenClientRevoked);
    };
    let client = Credential::from_row(&row)?;
    if client.revoked.is_some() {
        return Err(DbError::AccessTokenClientRevoked);
    }

    Ok(token)
}

/// `DeleteExpiredAccessTokens` (`hscontrol/db/oauth.go:404`): every access
/// token that expired before the cutoff is removed, and how many were.
///
/// The original compares the expiry in SQL; the port compares it as an
/// instant, as every other datetime of the port, so a row written in another
/// offset than the cutoff is judged by the instant it holds.
///
/// # Errors
///
/// When the read or the delete fails.
pub async fn delete_expired_access_tokens(ex: &mut Executor<'_>, cutoff: &GoTime) -> Result<i64> {
    let batch = batch_size();
    let mut removed = 0_i64;
    let mut after = 0_i64;

    loop {
        let sql = "SELECT id, t(expiration) FROM credentials \
                   WHERE kind = ? AND expiration IS NOT NULL AND id > ? ORDER BY id LIMIT ?";
        let args = Args::new()
            .text(CredentialKind::OAuthToken.as_str())
            .int(after)
            .int(IDS_PER_STATEMENT);

        let rows = ex.fetch_all(sql, args).await?;
        if rows.is_empty() {
            break;
        }

        let mut ids = Vec::new();
        for row in &rows {
            let id = row.i64("id")?;
            after = id;

            let Some(expiration) = row.opt_time("expiration")? else {
                continue;
            };
            if expiration.instant() < cutoff.instant() {
                ids.push(id);
            }
        }

        for chunk in ids.chunks(batch) {
            let mut sql = String::from("DELETE FROM credentials WHERE id IN (");
            for (index, _) in chunk.iter().enumerate() {
                if index > 0 {
                    sql.push(',');
                }
                sql.push('?');
            }
            sql.push(')');

            let mut args = Args::new();
            for id in chunk {
                args = args.int(*id);
            }

            removed += changed(ex.execute(&sql, args).await?);
        }

        if rows.len() < batch {
            break;
        }
    }

    Ok(removed)
}

/// `DestroyRevokedCredentialsBefore` (`hscontrol/db/credential.go:54`): every
/// credential revoked before the cutoff is removed, of every kind, and how
/// many were.
///
/// An auth key that a node refers to is kept until that node is deleted, so
/// the node's auth key stays valid.
///
/// It never waits for a row, so it is never part of a deadlock: on PostgreSQL
/// it takes its rows `FOR UPDATE SKIP LOCKED`, and a row someone holds is
/// left for the next run. It works in pieces of [`IDS_PER_STATEMENT`]
/// revoked rows, so no statement binds more ids than a database takes.
///
/// The original gives every piece its own transaction. The port cannot open
/// a transaction from an [`Executor`], so the pieces run in the transaction
/// the caller provides.
///
/// # Errors
///
/// When the read or the delete fails.
pub async fn destroy_revoked_credentials_before(
    ex: &mut Executor<'_>,
    cutoff: &GoTime,
) -> Result<i64> {
    let lock = if ex.kind() == EngineKind::Postgres {
        " FOR UPDATE SKIP LOCKED"
    } else {
        ""
    };

    let batch = batch_size();
    let mut removed = 0_i64;
    let mut after = 0_i64;

    loop {
        let sql = format!(
            "SELECT id, t(revoked) FROM credentials \
             WHERE revoked IS NOT NULL AND id > ? \
             AND id NOT IN (SELECT auth_key_id FROM nodes WHERE auth_key_id IS NOT NULL) \
             ORDER BY id LIMIT ?{lock}"
        );
        let args = Args::new().int(after).int(IDS_PER_STATEMENT);

        let rows = ex.fetch_all(&sql, args).await?;
        if rows.is_empty() {
            break;
        }

        let seen = rows.len();
        let mut ids = Vec::new();
        for row in &rows {
            let id = row.i64("id")?;
            after = id;

            let Some(revoked) = row.opt_time("revoked")? else {
                continue;
            };
            if revoked.instant() < cutoff.instant() {
                ids.push(id);
            }
        }

        for chunk in ids.chunks(batch) {
            let mut sql = String::from("DELETE FROM credentials WHERE id IN (");
            for (index, _) in chunk.iter().enumerate() {
                if index > 0 {
                    sql.push(',');
                }
                sql.push('?');
            }
            sql.push(')');

            let mut args = Args::new();
            for id in chunk {
                args = args.int(*id);
            }

            removed += changed(ex.execute(&sql, args).await?);
        }

        // A short piece is the last: what is left is held, or not revoked.
        if seen < batch {
            break;
        }
    }

    Ok(removed)
}

/// `parsePrefixedKey` (`hscontrol/db/preauth_keys.go:467`): the identifier and
/// the secret of a new-format key, the part after the `hskey-*-` prefix.
///
/// The length, the separator position and the base64 URL-safe alphabet of
/// both parts are checked. The fixed length is used instead of the separator
/// to handle the dashes of the base64 URL-safe alphabet.
///
/// # Errors
///
/// The kind's parse error, with the reason the original words it.
pub fn parse_prefixed_key(rest: &str, kind: CredentialKind) -> Result<(String, String)> {
    const PREFIX_LEN: usize = KEY_IDENTIFIER_LENGTH;
    const SECRET_LEN: usize = secrets::KEY_SECRET_LENGTH;

    let expected_min_length = PREFIX_LEN + 1 + SECRET_LEN;
    if rest.len() < expected_min_length {
        return Err(parse_error(
            kind,
            format!(
                "key too short, expected at least {expected_min_length} chars after prefix, got {}",
                rest.len()
            ),
        ));
    }

    let prefix = &rest.as_bytes()[..PREFIX_LEN];

    // Validate the separator at the expected position.
    let separator = rest.as_bytes()[PREFIX_LEN];
    if separator != b'-' {
        return Err(parse_error(
            kind,
            format!(
                "expected separator '-' at position {PREFIX_LEN}, got '{}'",
                separator as char
            ),
        ));
    }

    let secret = &rest.as_bytes()[PREFIX_LEN + 1..];

    // Validate the secret length.
    if secret.len() != SECRET_LEN {
        return Err(parse_error(
            kind,
            format!(
                "secret length mismatch, expected {SECRET_LEN} chars, got {}",
                secret.len()
            ),
        ));
    }

    // Validate that the prefix holds only base64 URL-safe characters.
    if !is_valid_base64_url_safe(prefix) {
        return Err(parse_error(
            kind,
            "prefix contains invalid characters (expected base64 URL-safe: A-Za-z0-9_-)".to_owned(),
        ));
    }

    // Validate that the secret holds only base64 URL-safe characters.
    if !is_valid_base64_url_safe(secret) {
        return Err(parse_error(
            kind,
            "secret contains invalid characters (expected base64 URL-safe: A-Za-z0-9_-)".to_owned(),
        ));
    }

    let prefix = std::str::from_utf8(prefix)
        .map_err(|_| parse_error(kind, "prefix contains invalid characters".to_owned()))?;
    let secret = std::str::from_utf8(secret)
        .map_err(|_| parse_error(kind, "secret contains invalid characters".to_owned()))?;

    Ok((prefix.to_owned(), secret.to_owned()))
}

/// `types.CutCredentialPrefix` (`hscontrol/types/credential.go:40`): the
/// secret without the spelling of the kind it starts with, and whether it
/// starts with one.
#[must_use]
pub fn cut_credential_prefix(text: &str, kind: CredentialKind) -> Option<&str> {
    let prefixes: &[&str] = match kind {
        CredentialKind::ApiKey => &[API_KEY_PREFIX],
        CredentialKind::PreAuthKey => &[AUTH_KEY_PREFIX],
        CredentialKind::OAuthClient => &[OAUTH_CLIENT_PREFIX, TAILSCALE_OAUTH_CLIENT_PREFIX],
        CredentialKind::OAuthToken => &[ACCESS_TOKEN_PREFIX],
    };

    prefixes.iter().find_map(|prefix| text.strip_prefix(prefix))
}

/// `validateACLTags` (`hscontrol/db/preauth_keys.go:33`): the tags, folded
/// and sorted, each of them a tag.
///
/// # Errors
///
/// [`DbError::PreAuthKeyAclTagInvalid`] for a tag that does not begin with
/// `tag:`.
pub fn validate_acl_tags(tags: &[String]) -> Result<Vec<String>> {
    let tags = folded(tags);

    for tag in &tags {
        if !tag.starts_with("tag:") {
            return Err(DbError::PreAuthKeyAclTagInvalid {
                detail: format!("'{tag}' did not begin with 'tag:'"),
            });
        }
    }

    Ok(tags)
}

/// `validateScopes` (`hscontrol/db/oauth.go:39`): every scope is one of
/// [`KNOWN_SCOPES`].
///
/// # Errors
///
/// [`DbError::OAuthClientScopeInvalid`] for every scope outside the
/// vocabulary, so the caller can correct them all in one pass.
pub fn validate_scopes(scopes: &[String]) -> Result<()> {
    let mut invalid = Vec::new();

    for scope in scopes {
        if !KNOWN_SCOPES.contains(&scope.as_str()) {
            invalid.push(format!("{scope:?}"));
        }
    }

    if invalid.is_empty() {
        return Ok(());
    }

    Err(DbError::OAuthClientScopeInvalid {
        detail: invalid.join("; "),
    })
}

/// `types.ExpiredAt` (`hscontrol/types/preauth_key.go:122`): whether a
/// credential that expires at `expiry` has expired at `now`.
fn expired_at(expiry: &GoTime, now: &GoTime) -> bool {
    expiry.instant() < now.instant()
}

/// The rows one statement reads or binds.
fn batch_size() -> usize {
    usize::try_from(IDS_PER_STATEMENT).unwrap_or(usize::MAX)
}

/// The rows a statement changed, as the counter the original keeps.
fn changed(rows: u64) -> i64 {
    i64::try_from(rows).unwrap_or(i64::MAX)
}

/// `isValidBase64URLSafe` (`hscontrol/db/preauth_keys.go:531`): whether the
/// bytes are only base64 URL-safe characters (`A-Za-z0-9-_`).
///
/// Current keys are hex; older ones used the wider base64url alphabet.
fn is_valid_base64_url_safe(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| {
        byte.is_ascii_uppercase()
            || byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || *byte == b'-'
            || *byte == b'_'
    })
}

/// `set.SetOf(values).Slice()` and `slices.Sort`: the values without their
/// duplicates, in order.
fn folded(values: &[String]) -> Vec<String> {
    let mut folded: Vec<String> = values.to_vec();
    folded.sort();
    folded.dedup();

    folded
}

/// The time the original writes for a last use: UTC, to the microsecond.
fn truncated_to_micros(time: &GoTime) -> GoTime {
    let utc = time.utc();
    let micros = utc.timestamp_subsec_micros();
    let truncated = utc.with_nanosecond(micros * 1_000).unwrap_or(utc);

    GoTime::from_utc(truncated)
}

/// The parse error of the kind, with the reason the original words it.
fn parse_error(kind: CredentialKind, detail: String) -> DbError {
    match kind {
        CredentialKind::PreAuthKey => DbError::PreAuthKeyFailedToParse { detail },
        CredentialKind::ApiKey => DbError::ApiKeyFailedToParse { detail },
        CredentialKind::OAuthClient => DbError::OAuthClientFailedToParse { detail },
        CredentialKind::OAuthToken => DbError::AccessTokenFailedToParse { detail },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A secret of the length the original makes.
    fn a_secret() -> String {
        "a".repeat(64)
    }

    #[test]
    fn a_prefixed_key_is_split_into_its_two_parts() {
        let rest = format!("0123456789ab-{}", a_secret());
        let (identifier, secret) =
            parse_prefixed_key(&rest, CredentialKind::ApiKey).expect("the key to parse");

        assert_eq!(identifier, "0123456789ab");
        assert_eq!(secret.len(), 64);
    }

    #[test]
    fn a_key_that_is_too_short_is_refused() {
        let error = parse_prefixed_key("abc", CredentialKind::ApiKey).expect_err("too short");

        assert_eq!(
            error,
            DbError::ApiKeyFailedToParse {
                detail: "key too short, expected at least 77 chars after prefix, got 3".to_owned()
            }
        );
        assert_eq!(
            error.to_string(),
            "failed to parse ApiKey: key too short, expected at least 77 chars after prefix, got 3"
        );
    }

    #[test]
    fn a_key_without_its_separator_is_refused() {
        // Long enough, so the separator is what is checked.
        let rest = format!("0123456789ab{}", "a".repeat(65));
        let error =
            parse_prefixed_key(&rest, CredentialKind::PreAuthKey).expect_err("no separator");

        assert_eq!(
            error,
            DbError::PreAuthKeyFailedToParse {
                detail: "expected separator '-' at position 12, got 'a'".to_owned()
            }
        );
    }

    #[test]
    fn a_key_with_a_short_secret_is_refused() {
        // Long enough, so the secret's length is what is checked.
        let rest = format!("0123456789ab-{}", "a".repeat(70));
        let error = parse_prefixed_key(&rest, CredentialKind::OAuthClient).expect_err("short");

        assert_eq!(
            error,
            DbError::OAuthClientFailedToParse {
                detail: "secret length mismatch, expected 64 chars, got 70".to_owned()
            }
        );
    }

    #[test]
    fn a_key_with_a_character_the_original_refuses_is_refused() {
        let rest = format!("0123456789ab-{}", "!".repeat(64));
        let error = parse_prefixed_key(&rest, CredentialKind::OAuthToken).expect_err("invalid");

        assert_eq!(
            error,
            DbError::AccessTokenFailedToParse {
                detail: "secret contains invalid characters \
                         (expected base64 URL-safe: A-Za-z0-9_-)"
                    .to_owned()
            }
        );

        let rest = format!("0123456789!b-{}", "a".repeat(64));
        let error = parse_prefixed_key(&rest, CredentialKind::ApiKey).expect_err("invalid");

        assert_eq!(
            error,
            DbError::ApiKeyFailedToParse {
                detail: "prefix contains invalid characters \
                         (expected base64 URL-safe: A-Za-z0-9_-)"
                    .to_owned()
            }
        );
    }

    #[test]
    fn the_prefixes_of_every_kind_are_cut() {
        assert_eq!(
            cut_credential_prefix("hskey-api-0123456789ab-secret", CredentialKind::ApiKey),
            Some("0123456789ab-secret")
        );
        assert_eq!(
            cut_credential_prefix("hskey-auth-0123456789ab-secret", CredentialKind::PreAuthKey),
            Some("0123456789ab-secret")
        );
        assert_eq!(
            cut_credential_prefix(
                "hskey-client-0123456789ab-secret",
                CredentialKind::OAuthClient
            ),
            Some("0123456789ab-secret")
        );
        assert_eq!(
            cut_credential_prefix(
                "tskey-client-0123456789ab-secret",
                CredentialKind::OAuthClient
            ),
            Some("0123456789ab-secret")
        );
        assert_eq!(
            cut_credential_prefix(
                "hskey-oauthtok-0123456789ab-secret",
                CredentialKind::OAuthToken
            ),
            Some("0123456789ab-secret")
        );
        // A prefix of another kind is not one of this kind.
        assert_eq!(
            cut_credential_prefix("hskey-api-0123456789ab-secret", CredentialKind::OAuthClient),
            None
        );
    }

    #[test]
    fn a_display_prefix_is_parsed() {
        assert_eq!(
            parse_api_key_prefix("0123456789ab").expect("the prefix"),
            "0123456789ab"
        );
        assert_eq!(
            parse_api_key_prefix("hskey-api-0123456789ab-***").expect("the prefix"),
            "0123456789ab"
        );
        assert_eq!(
            parse_api_key_prefix("hskey-api-0123456789ab").expect("the prefix"),
            "0123456789ab"
        );
        // A legacy prefix is taken as it is.
        assert_eq!(
            parse_api_key_prefix("abcdefg").expect("the prefix"),
            "abcdefg"
        );

        assert_eq!(
            parse_api_key_prefix("hskey-api-abc").expect_err("too short"),
            DbError::ApiKeyFailedToParse {
                detail: "prefix too short".to_owned()
            }
        );
    }

    #[test]
    fn the_tags_are_folded_and_checked() {
        let tags = vec!["tag:b".to_owned(), "tag:a".to_owned(), "tag:a".to_owned()];
        assert_eq!(
            validate_acl_tags(&tags).expect("the tags to be valid"),
            vec!["tag:a".to_owned(), "tag:b".to_owned()]
        );

        let error = validate_acl_tags(&["server".to_owned()]).expect_err("not a tag");
        assert_eq!(
            error,
            DbError::PreAuthKeyAclTagInvalid {
                detail: "'server' did not begin with 'tag:'".to_owned()
            }
        );
    }

    #[test]
    fn the_scopes_are_checked_against_the_vocabulary() {
        assert!(validate_scopes(&["all".to_owned(), "auth_keys".to_owned()]).is_ok());

        let error = validate_scopes(&["nope".to_owned()]).expect_err("not a scope");
        assert_eq!(
            error,
            DbError::OAuthClientScopeInvalid {
                detail: "\"nope\"".to_owned()
            }
        );
    }

    #[test]
    fn a_key_is_refused_in_the_originals_order() {
        let mut credential = Credential {
            id: 1,
            kind: CredentialKind::PreAuthKey,
            identifier: "0123456789ab".to_owned(),
            hash: None,
            user_id: None,
            description: String::new(),
            scopes: None,
            tags: None,
            reusable: Some(false),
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
        };

        let now = GoTime::now_utc();
        assert!(pre_auth_key_refusal(&credential, &now).is_none());

        // Used, but not yet revoked.
        credential.used = true;
        assert_eq!(
            pre_auth_key_refusal(&credential, &now),
            Some(DbError::PreAuthKeyRefused {
                reason: "authkey already used".to_owned()
            })
        );

        // A reusable key that was used is still good.
        credential.reusable = Some(true);
        assert!(pre_auth_key_refusal(&credential, &now).is_none());

        // Expired, which is refused before the use.
        let expired = GoTime::now_utc().utc() - chrono::Duration::minutes(1);
        credential.expiration = Some(GoTime::from_utc(expired));
        assert_eq!(
            pre_auth_key_refusal(&credential, &now),
            Some(DbError::PreAuthKeyRefused {
                reason: "authkey expired".to_owned()
            })
        );

        // Revoked, which is refused before everything else.
        credential.revoked = Some(GoTime::now_utc());
        assert_eq!(
            pre_auth_key_refusal(&credential, &now),
            Some(DbError::PreAuthKeyRefused {
                reason: "authkey revoked".to_owned()
            })
        );
    }
}
