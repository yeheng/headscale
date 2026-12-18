//! The credential statements against the original's own database.
//!
//! The harness ships a database the original wrote
//! (`rust/harness/seed/db.sqlite`). These tests read it as it is — a seed of
//! their own, so the original is never touched — and write to a second one, so
//! the round trip of a claim, a revoke and a create is proved against the
//! schema the original uses. `tests/support/seed.rs` answers the same seed on
//! SQLite and on PostgreSQL.

mod support;

use state_rs::db::credentials;
use state_rs::db::secrets;
use state_rs::types::{Credential, CredentialKind};
use state_rs::{DbError, GoTime};
use support::seed::{Access, seed};

/// The secret of the seed's fixed API key.
const FIXED_API_SECRET: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// The whole key of the seed's fixed API key.
const FIXED_API_KEY: &str =
    "hskey-api-0123456789ab-00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// A datetime, as the text of the seed's SQLite column spells it.
fn a_time(text: &str) -> GoTime {
    GoTime::parse(text).expect("a datetime")
}

#[tokio::test]
async fn the_seed_holds_the_credentials_the_original_wrote() {
    let db = seed("read", Access::ReadOnly).await;
    let mut ex = db.executor();

    // The seed holds two pre-auth keys and one API key.
    let keys = credentials::list_credentials(&mut ex, CredentialKind::PreAuthKey)
        .await
        .expect("the pre-auth keys to be read");
    assert_eq!(keys.len(), 2);

    // The first is alice's: a single-use key that expires in the far future.
    let alice = &keys[0];
    assert_eq!(alice.id, 1);
    assert_eq!(alice.identifier, "28fb1453758a");
    assert_eq!(alice.user_id, Some(1));
    assert_eq!(alice.description, "alice key");
    assert_eq!(alice.reusable, Some(false));
    assert!(!alice.ephemeral);
    assert!(!alice.used);
    // A key of a user carries no tags, and the column holds the empty list,
    // not NULL.
    assert_eq!(alice.tags.as_deref(), Some(&[][..]));
    assert!(alice.scopes.is_none());
    assert!(alice.revoked.is_none());
    assert!(alice.first_used.is_none());
    // The instants the original wrote. The text of its SQLite column carries
    // an offset, and PostgreSQL holds the same instant without one, so the
    // instant is what is compared.
    assert_eq!(
        alice.created_at.as_ref(),
        Some(&a_time("2026-12-04 03:49:03.87082+00:00"))
    );
    assert_eq!(
        alice.expiration.as_ref(),
        Some(&a_time("2999-08-27 00:00:00+00:00"))
    );
    // The hash is the original's own form.
    assert_eq!(
        alice
            .hash
            .as_deref()
            .map(|hash| hash.starts_with(b"$sha256$")),
        Some(true)
    );

    // The second is tagged and reusable, and belongs to no user.
    let tagged = &keys[1];
    assert_eq!(tagged.id, 2);
    assert_eq!(tagged.identifier, "9c92ed99bf8b");
    assert!(tagged.user_id.is_none());
    assert_eq!(tagged.description, "CI runners");
    assert_eq!(tagged.reusable, Some(true));
    assert_eq!(tagged.tags.as_deref(), Some(&["tag:server".to_owned()][..]));
    assert!(tagged.is_tagged());

    // The API key is the fixed one the recorded cases authenticate with.
    let api_keys = credentials::list_api_keys(&mut ex)
        .await
        .expect("the keys to be read");
    assert_eq!(api_keys.len(), 1);
    let api = &api_keys[0];
    assert_eq!(api.id, 3);
    assert_eq!(api.identifier, "0123456789ab");
    assert!(api.user_id.is_none());
    assert!(api.scopes.is_none());
    assert!(api.tags.is_none());
    assert!(api.reusable.is_none());

    // By id, with the kind that names it.
    let by_id = credentials::get_credential_by_id(
        &mut ex,
        CredentialKind::ApiKey,
        api.id,
        DbError::ApiKeyNotFound,
    )
    .await
    .expect("the key to be found");
    assert_eq!(&by_id, api);

    // A key that is not there is the kind's not found.
    let missing = credentials::get_credential_by_id(
        &mut ex,
        CredentialKind::ApiKey,
        404,
        DbError::ApiKeyNotFound,
    )
    .await
    .expect_err("the key to be missing");
    assert_eq!(missing, DbError::ApiKeyNotFound);

    // The page of the pre-auth keys, in id order.
    let page = credentials::page_credentials(&mut ex, CredentialKind::PreAuthKey, 0, 10)
        .await
        .expect("the page to be read");
    assert_eq!(page.len(), 2);
    assert_eq!(page[0].id, 1);
    assert_eq!(page[1].id, 2);

    // A page after the first key holds the second one only.
    let page = credentials::page_credentials(&mut ex, CredentialKind::PreAuthKey, 1, 10)
        .await
        .expect("the page to be read");
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].id, 2);
}

#[tokio::test]
async fn the_fixed_api_key_authenticates() {
    let db = seed("authenticate", Access::ReadOnly).await;
    let mut ex = db.executor();

    let credential = credentials::authenticate_api_key(&mut ex, FIXED_API_KEY)
        .await
        .expect("the key to authenticate");
    assert_eq!(credential.identifier, "0123456789ab");
    assert_eq!(credential.kind, CredentialKind::ApiKey);

    // The secret of the key is the one the seed was made with.
    let hash = credential.hash.expect("the key to carry a hash");
    assert!(
        !secrets::verify_secret(&hash, FIXED_API_SECRET)
            .await
            .expect("the secret to verify")
    );

    // A wrong secret is an unknown key, as in the original: a caller cannot
    // tell an unknown identifier from a wrong secret.
    let wrong = credentials::authenticate_api_key(
        &mut ex,
        "hskey-api-0123456789ab-ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    )
    .await
    .expect_err("the secret to be wrong");
    assert_eq!(wrong, DbError::ApiKeyNotFound);

    // A secret that is not a key at all.
    let garbage = credentials::authenticate_api_key(&mut ex, "not-a-key")
        .await
        .expect_err("the secret to be refused");
    assert_eq!(
        garbage,
        DbError::ApiKeyFailedToParse {
            detail: String::new()
        }
    );

    // The original hides an expired and a revoked key behind "not good",
    // without saying why.
    let (valid, error) = credentials::validate_api_key(&mut ex, FIXED_API_KEY).await;
    assert!(valid);
    assert!(error.is_none());

    let (valid, error) = credentials::validate_api_key(&mut ex, "not-a-key").await;
    assert!(!valid);
    assert!(error.is_some());
}

#[tokio::test]
async fn a_pre_auth_key_is_claimed_and_refused() {
    let db = seed("claim", Access::ReadWrite).await;
    let mut ex = db.executor();

    // The first key is single-use: the claim consumes it.
    let claimed = credentials::claim_pre_auth_key(&mut ex, 1, true)
        .await
        .expect("the key to be claimed");
    assert_eq!(claimed.id, 1);
    assert!(claimed.used);
    assert!(claimed.first_used.is_some());

    // A second claim of the same key is refused: another node took it.
    let refused = credentials::claim_pre_auth_key(&mut ex, 1, true)
        .await
        .expect_err("the key to be taken");
    assert_eq!(
        refused,
        DbError::PreAuthKeyRefused {
            reason: "authkey already used".to_owned()
        }
    );

    // The second key is reusable: the claim does not consume it, and its
    // first use is written.
    let claimed = credentials::claim_pre_auth_key(&mut ex, 2, false)
        .await
        .expect("the key to be claimed");
    assert_eq!(claimed.id, 2);
    assert!(!claimed.used);
    assert!(claimed.first_used.is_some());

    // The reusable key may be claimed again.
    let claimed = credentials::claim_pre_auth_key(&mut ex, 2, false)
        .await
        .expect("the key to be claimed again");
    assert!(!claimed.used);

    // A key that is not there.
    let missing = credentials::claim_pre_auth_key(&mut ex, 404, true)
        .await
        .expect_err("the key to be missing");
    assert_eq!(missing, DbError::PreAuthKeyNotFound);
}

#[tokio::test]
async fn a_credential_is_revoked_kept_and_removed() {
    let db = seed("revoke", Access::ReadWrite).await;
    let mut ex = db.executor();

    // The API key is revoked, and it keeps its record.
    credentials::revoke_api_key(&mut ex, 3)
        .await
        .expect("the key to be revoked");

    let revoked = credentials::get_credential_by_id(
        &mut ex,
        CredentialKind::ApiKey,
        3,
        DbError::ApiKeyNotFound,
    )
    .await
    .expect("the key to be found");
    assert!(revoked.revoked.is_some());
    let first = revoked.revoked.expect("the revoke to be recorded");

    // A repeated revoke changes nothing: the first time is kept.
    credentials::revoke_api_key(&mut ex, 3)
        .await
        .expect("the key to be revoked again");
    let revoked = credentials::get_credential_by_id(
        &mut ex,
        CredentialKind::ApiKey,
        3,
        DbError::ApiKeyNotFound,
    )
    .await
    .expect("the key to be found");
    assert_eq!(revoked.revoked.expect("the revoke to be recorded"), first);

    // The revoke is to the microsecond, as the original writes it.
    assert_eq!(first.instant().timestamp_subsec_nanos() % 1_000, 0);

    // A revoked key is no longer listed, and it no longer authenticates.
    assert_eq!(
        credentials::list_api_keys(&mut ex)
            .await
            .expect("the keys")
            .len(),
        0
    );
    let refused = credentials::authenticate_api_key(&mut ex, FIXED_API_KEY)
        .await
        .expect_err("the key to be refused");
    assert_eq!(refused, DbError::ApiKeyRevoked);

    // The removal takes what was revoked before its cutoff, and keeps what
    // was revoked after it.
    let now = GoTime::now_utc();
    let removed = credentials::destroy_revoked_credentials_before(
        &mut ex,
        &GoTime::from_utc(now.utc() - chrono::Duration::hours(1)),
    )
    .await
    .expect("the removal to run");
    assert_eq!(removed, 0, "revoked after the cutoff");

    let removed = credentials::destroy_revoked_credentials_before(&mut ex, &now)
        .await
        .expect("the removal to run");
    assert_eq!(removed, 1);

    // The key is gone.
    let missing = credentials::get_credential_by_id(
        &mut ex,
        CredentialKind::ApiKey,
        3,
        DbError::ApiKeyNotFound,
    )
    .await
    .expect_err("the key to be gone");
    assert_eq!(missing, DbError::ApiKeyNotFound);
}

#[tokio::test]
async fn a_credential_is_created_and_expired() {
    let db = seed("create", Access::ReadWrite).await;
    let mut ex = db.executor();

    // A pre-auth key of a user, made the way the original makes one.
    let mut credential = Credential {
        id: 0,
        kind: CredentialKind::PreAuthKey,
        identifier: "aaaabbbbcccc".to_owned(),
        hash: Some(secrets::hash_secret("a secret")),
        user_id: Some(1),
        description: "made by the port".to_owned(),
        scopes: None,
        tags: Some(Vec::new()),
        reusable: Some(false),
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

    let id = credentials::create_credential(&mut ex, &credential)
        .await
        .expect("the key to be created");
    assert!(id > 3);
    credential.id = id;

    let stored = credentials::get_credential_by_id(
        &mut ex,
        CredentialKind::PreAuthKey,
        id,
        DbError::PreAuthKeyNotFound,
    )
    .await
    .expect("the key to be found");
    assert_eq!(stored.identifier, "aaaabbbbcccc");
    assert_eq!(stored.user_id, Some(1));
    assert_eq!(stored.reusable, Some(false));

    // It expires now, and the original writes the local time.
    credentials::expire_pre_auth_key(&mut ex, id)
        .await
        .expect("the key to expire");
    let stored = credentials::get_credential_by_id(
        &mut ex,
        CredentialKind::PreAuthKey,
        id,
        DbError::PreAuthKeyNotFound,
    )
    .await
    .expect("the key to be found");
    assert!(stored.expiration.is_some());

    // An expired key is refused.
    let now = GoTime::now_utc();
    assert_eq!(
        credentials::pre_auth_key_refusal(&stored, &now),
        Some(DbError::PreAuthKeyRefused {
            reason: "authkey expired".to_owned()
        })
    );

    // A key that is not there cannot expire.
    let missing = credentials::expire_pre_auth_key(&mut ex, 404)
        .await
        .expect_err("the key to be missing");
    assert_eq!(missing, DbError::PreAuthKeyNotFound);

    // And it is destroyed, with the reference of any node to it cleared.
    credentials::destroy_pre_auth_key(&mut ex, id)
        .await
        .expect("the key to be destroyed");
    let missing = credentials::get_credential_by_id(
        &mut ex,
        CredentialKind::PreAuthKey,
        id,
        DbError::PreAuthKeyNotFound,
    )
    .await
    .expect_err("the key to be gone");
    assert_eq!(missing, DbError::PreAuthKeyNotFound);
}

#[tokio::test]
async fn an_oauth_client_mints_tokens_and_is_revoked() {
    let db = seed("oauth", Access::ReadWrite).await;
    let mut ex = db.executor();

    // A client with a scope of the vocabulary and a tag.
    let (secret, client) = credentials::create_oauth_client(
        &mut ex,
        &["auth_keys".to_owned()],
        &["tag:ci".to_owned()],
        "made by the port",
        Some(1),
    )
    .await
    .expect("the client to be made");

    assert_eq!(client.kind, CredentialKind::OAuthClient);
    assert!(secret.starts_with("hskey-client-"));
    assert_eq!(
        client.scopes.as_deref(),
        Some(&["auth_keys".to_owned()][..])
    );
    assert_eq!(client.tags.as_deref(), Some(&["tag:ci".to_owned()][..]));

    // The secret authenticates the client, under both spellings.
    let authenticated = credentials::authenticate_oauth_client(&mut ex, &secret)
        .await
        .expect("the client to authenticate");
    assert_eq!(authenticated.identifier, client.identifier);

    let tailscale = secret.replacen("hskey-client-", "tskey-client-", 1);
    let authenticated = credentials::authenticate_oauth_client(&mut ex, &tailscale)
        .await
        .expect("the client to authenticate");
    assert_eq!(authenticated.identifier, client.identifier);

    // A secret that is not one.
    let refused = credentials::authenticate_oauth_client(&mut ex, "nope")
        .await
        .expect_err("the secret to be refused");
    assert_eq!(
        refused,
        DbError::OAuthClientFailedToParse {
            detail: String::new()
        }
    );

    // The client mints a token, which authenticates in its turn.
    let (token, minted) = credentials::mint_access_token(
        &mut ex,
        &client.identifier,
        &["auth_keys".to_owned()],
        &[],
        None,
    )
    .await
    .expect("the token to be minted");
    assert_eq!(minted.kind, CredentialKind::OAuthToken);
    assert!(token.starts_with("hskey-oauthtok-"));

    let authenticated = credentials::authenticate_access_token(&mut ex, &token)
        .await
        .expect("the token to authenticate");
    assert_eq!(authenticated.identifier, minted.identifier);

    // The revoke of the client takes its tokens with it.
    credentials::revoke_oauth_client(&mut ex, &client.identifier)
        .await
        .expect("the client to be revoked");

    let refused = credentials::authenticate_oauth_client(&mut ex, &secret)
        .await
        .expect_err("the client to be refused");
    assert_eq!(refused, DbError::OAuthClientRevoked);

    let refused = credentials::authenticate_access_token(&mut ex, &token)
        .await
        .expect_err("the token to be refused");
    assert_eq!(refused, DbError::AccessTokenNotFound);

    // A client that is not there.
    let missing = credentials::revoke_oauth_client(&mut ex, "000000000000")
        .await
        .expect_err("the client to be missing");
    assert_eq!(missing, DbError::OAuthClientNotFound);
}

#[tokio::test]
async fn an_expired_access_token_is_removed() {
    let db = seed("expired-token", Access::ReadWrite).await;
    let mut ex = db.executor();

    let (_, client) = credentials::create_oauth_client(&mut ex, &["all".to_owned()], &[], "", None)
        .await
        .expect("the client to be made");

    // A token that expired a day ago.
    let expired = GoTime::now_utc().utc() - chrono::Duration::days(1);
    credentials::mint_access_token(
        &mut ex,
        &client.identifier,
        &["all".to_owned()],
        &[],
        Some(&GoTime::from_utc(expired)),
    )
    .await
    .expect("the token to be minted");

    // A token that is still good.
    let future = GoTime::now_utc().utc() + chrono::Duration::days(1);
    credentials::mint_access_token(
        &mut ex,
        &client.identifier,
        &["all".to_owned()],
        &[],
        Some(&GoTime::from_utc(future)),
    )
    .await
    .expect("the token to be minted");

    let removed = credentials::delete_expired_access_tokens(&mut ex, &GoTime::now_utc())
        .await
        .expect("the removal to run");
    assert_eq!(removed, 1);

    let left = credentials::list_credentials(&mut ex, CredentialKind::OAuthToken)
        .await
        .expect("the tokens to be read");
    assert_eq!(left.len(), 1);
}
