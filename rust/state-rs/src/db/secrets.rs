//! The secrets of the credentials: how they are made, how they are stored and
//! how they are checked.
//!
//! Every credential is a `<prefix><identifier(12)>-<secret(64)>` string
//! (`hscontrol/db/secret.go:23-30`). The identifier is the public, indexed
//! lookup key; only the secret is hashed, and the hash is `$sha256$<hex>`.
//! The hashes older releases wrote — bcrypt and Argon2id — still verify, and
//! a success upgrades them to SHA-256.
//!
//! The random bytes come from the operating system's entropy source, as Go's
//! `crypto/rand` does through `tailscale.com/util/rands.HexString`: `n`
//! lowercase hex characters, drawn from `ceil(n/2)` bytes.
//!
//! The datetimes of a credential are never compared in SQL: SQLite stores
//! them as text, so the original compares them as instants in Go
//! (`hscontrol/db/credential.go:49-53`) and so does this port.

use std::sync::LazyLock;

use rand::TryRngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use tokio::time::{Duration, timeout};

use crate::db::{Args, Executor};
use crate::error::{DbError, Result};
use crate::types::{CREDENTIAL_COLUMNS, Credential, CredentialKind, select_list};

/// `keyIdentifierLength` (`hscontrol/db/secret.go:28`): the length of the
/// public, indexed lookup key.
pub const KEY_IDENTIFIER_LENGTH: usize = 12;

/// `keySecretLength` (`hscontrol/db/secret.go:29`): the length of the secret.
pub const KEY_SECRET_LENGTH: usize = 64;

/// `hashPrefixSHA256` (`hscontrol/db/secret.go:40`): the marker of the current
/// hash format.
pub const HASH_PREFIX_SHA256: &str = "$sha256$";

/// The size of a SHA-256 digest.
const SHA256_SIZE: usize = 32;

/// `argon2KeyLen` (`hscontrol/db/secret.go:47`).
const ARGON2_KEY_LEN: usize = 32;

/// `argon2MaxMemory` (`hscontrol/db/secret.go:48`), in KiB.
const ARGON2_MAX_MEMORY: u32 = 64 * 1024;

/// `argon2.Version` (`golang.org/x/crypto/argon2`): 19.
const ARGON2_VERSION: i64 = 19;

/// `legacyHashWait` (`hscontrol/db/secret.go:63`): how long a legacy
/// verification waits for a slot before it answers that it is busy.
const LEGACY_HASH_WAIT: Duration = Duration::from_secs(5);

/// `legacyHashLimiter` (`hscontrol/db/secret.go:62`): the bound on the
/// concurrent bcrypt and Argon2id verifications.
///
/// Both are deliberately expensive and reachable from unauthenticated
/// endpoints; they only run until every stored hash has been upgraded to
/// SHA-256.
static LEGACY_HASH_LIMITER: LazyLock<Semaphore> =
    LazyLock::new(|| Semaphore::new(legacy_hash_slots()));

/// `max(2, runtime.GOMAXPROCS(0))` (`hscontrol/db/secret.go:62`).
///
/// Go's `GOMAXPROCS` and Rust's `available_parallelism` both count the
/// processors the process may run on, so they agree on a machine without a
/// cgroup limit.
fn legacy_hash_slots() -> usize {
    let processors = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    processors.max(2)
}

/// `generateSecret` (`hscontrol/db/secret.go:76`): the full credential string
/// (shown once), the public identifier used for the lookup, and the hash of
/// the secret to store.
///
/// # Errors
///
/// When the operating system's entropy source fails. The original panics
/// there, as Go's `crypto/rand` does; the port answers an error instead.
pub fn generate_secret(prefix: &str) -> Result<(String, String, Vec<u8>)> {
    let identifier = random_hex(KEY_IDENTIFIER_LENGTH)?;
    let secret = random_hex(KEY_SECRET_LENGTH)?;

    Ok((
        format!("{prefix}{identifier}-{secret}"),
        identifier,
        hash_secret(&secret),
    ))
}

/// `hashSecret` (`hscontrol/db/secret.go:84`): the storage form of a secret,
/// `$sha256$` and the lowercase hex of its SHA-256 digest.
#[must_use]
pub fn hash_secret(secret: &str) -> Vec<u8> {
    let sum = Sha256::digest(secret.as_bytes());

    let mut out = Vec::with_capacity(HASH_PREFIX_SHA256.len() + 2 * SHA256_SIZE);
    out.extend_from_slice(HASH_PREFIX_SHA256.as_bytes());
    out.extend_from_slice(hex::encode(sum).as_bytes());
    out
}

/// `verifySecret` (`hscontrol/db/secret.go:165`): whether the secret matches
/// the stored hash, and whether the hash has to be upgraded.
///
/// The SHA-256 hash is the current one and needs no upgrade. A legacy bcrypt
/// or Argon2id hash verifies and answers `true`, so the caller can rewrite it
/// as SHA-256.
///
/// # Errors
///
/// [`DbError::SecretMismatch`] when the secret does not match,
/// [`DbError::SecretHashMalformed`] when the stored hash is not one the
/// original writes, and [`DbError::LegacyHashBusy`] when the legacy
/// verification waited too long for a slot: the credential was neither
/// refused nor accepted.
pub async fn verify_secret(encoded: &[u8], secret: &str) -> Result<bool> {
    if let Some(hex_sum) = encoded.strip_prefix(HASH_PREFIX_SHA256.as_bytes()) {
        let want = hex::decode(hex_sum).map_err(|_| DbError::SecretHashMalformed)?;
        if want.len() != SHA256_SIZE {
            return Err(DbError::SecretHashMalformed);
        }

        let got = Sha256::digest(secret.as_bytes());
        if !bool::from(got.as_slice().ct_eq(want.as_slice())) {
            return Err(DbError::SecretMismatch);
        }

        return Ok(false);
    }

    // The legacy hashes are bounded, and a verification that waits too long
    // for a slot answers that it is busy rather than refusing the credential.
    let permit = match timeout(LEGACY_HASH_WAIT, LEGACY_HASH_LIMITER.acquire()).await {
        Ok(Ok(permit)) => permit,
        // The limiter is never closed, so this cannot happen; the wait
        // running out is the answer the original gives.
        Ok(Err(_closed)) => return Err(DbError::LegacyHashBusy),
        Err(_elapsed) => return Err(DbError::LegacyHashBusy),
    };
    let _permit = permit;

    if encoded.starts_with(b"$argon2id$") {
        return verify_argon2id(encoded, secret).map(|()| true);
    }

    let hash = std::str::from_utf8(encoded).map_err(|_| DbError::SecretHashMalformed)?;

    match bcrypt::verify(secret.as_bytes(), hash) {
        Ok(true) => Ok(true),
        Ok(false) => Err(DbError::SecretMismatch),
        Err(_error) => Err(DbError::SecretHashMalformed),
    }
}

/// `authenticateCredential` (`hscontrol/db/secret.go:95`): the credential of
/// kind with the public identifier, when the secret matches it.
///
/// An unknown identifier and a wrong secret both answer `not_found`: the
/// original wraps the not-found and the mismatch, so a caller cannot tell
/// which half of the key was wrong. The port answers the not-found unchanged
/// — the same answer the client sees — and the mismatch stays visible
/// through [`verify_secret`], which a caller that needs to tell the two
/// apart can ask directly.
///
/// # Errors
///
/// `not_found` for an unknown identifier and for a wrong secret,
/// [`DbError::CredentialStore`] when the store fails, and the error
/// [`verify_secret`] answers for a hash that is not one the original writes.
pub async fn authenticate_credential(
    ex: &mut Executor<'_>,
    kind: CredentialKind,
    identifier: &str,
    secret: &str,
    not_found: DbError,
) -> Result<Credential> {
    let sql = format!(
        "SELECT {} FROM credentials WHERE kind = ? AND identifier = ? LIMIT 1",
        select_list(&CREDENTIAL_COLUMNS)
    );
    let args = Args::new().text(kind.as_str()).text(identifier);

    let row = ex
        .fetch_optional(&sql, args)
        .await
        // `fmt.Errorf("looking up %s credential: %w: %w", kind,
        // ErrCredentialStore, err)` (`secret.go:118`): the wording first, then
        // the sentinel, then the driver's own text.
        .map_err(|error| {
            DbError::wrapped(
                format!("looking up {} credential", kind.as_str()),
                DbError::CredentialStore {
                    detail: error.to_string(),
                },
            )
        })?;

    let Some(row) = row else {
        return Err(not_found);
    };
    let credential = Credential::from_row(&row)?;

    let needs_rehash =
        match verify_secret(credential.hash.as_deref().unwrap_or_default(), secret).await {
            Ok(needs_rehash) => needs_rehash,
            Err(DbError::SecretMismatch) => return Err(not_found),
            Err(error) => {
                // `fmt.Errorf("verifying %s credential %d: %w", kind, id, err)`
                // (`secret.go:139`): the failure keeps its own variant.
                return Err(DbError::wrapped(
                    format!("verifying {} credential {}", kind.as_str(), credential.id),
                    error,
                ));
            }
        };

    if !needs_rehash {
        return Ok(credential);
    }

    // Best effort: on failure the legacy hash stays and the next
    // authentication retries.
    if let Err(error) = ex
        .execute(
            "UPDATE credentials SET hash = ? WHERE id = ?",
            Args::new().blob(hash_secret(secret)).int(credential.id),
        )
        .await
    {
        tracing::warn!(
            credential = credential.id,
            %error,
            "upgrading legacy credential hash"
        );
    }

    // The validity may have changed while the legacy verification waited for
    // a slot.
    let sql = format!(
        "SELECT {} FROM credentials WHERE id = ?",
        select_list(&CREDENTIAL_COLUMNS)
    );
    let row = ex
        .fetch_optional(&sql, Args::new().int(credential.id))
        .await
        .map_err(|error| {
            DbError::wrapped(
                format!("reloading {} credential {}", kind.as_str(), credential.id),
                DbError::CredentialStore {
                    detail: error.to_string(),
                },
            )
        })?;

    let Some(row) = row else {
        return Err(not_found);
    };

    Credential::from_row(&row)
}

/// `verifyArgon2id` (`hscontrol/db/secret.go:208`): checks the secret against
/// a PHC-encoded Argon2id hash, refusing the parameters argon2 would panic
/// on or that would allocate unbounded memory.
fn verify_argon2id(encoded: &[u8], secret: &str) -> Result<()> {
    let text = std::str::from_utf8(encoded).map_err(|_| DbError::SecretHashMalformed)?;
    let parts: Vec<&str> = text.split('$').collect();
    if parts.len() != 6 || parts[1] != "argon2id" {
        return Err(DbError::SecretHashMalformed);
    }

    let version = parts[2]
        .strip_prefix("v=")
        .and_then(scan_int)
        .ok_or(DbError::SecretHashMalformed)?;
    if version != ARGON2_VERSION {
        return Err(DbError::SecretHashMalformed);
    }

    let (memory, time, threads) = scan_argon2_params(parts[3])?;
    if time < 1 || threads < 1 || memory > ARGON2_MAX_MEMORY {
        return Err(DbError::SecretHashMalformed);
    }

    let salt = decode_raw_std(parts[4]).ok_or(DbError::SecretHashMalformed)?;
    if salt.is_empty() {
        return Err(DbError::SecretHashMalformed);
    }

    let want = decode_raw_std(parts[5]).ok_or(DbError::SecretHashMalformed)?;
    if want.len() != ARGON2_KEY_LEN {
        return Err(DbError::SecretHashMalformed);
    }

    // The memory argon2 asks for has to hold its lanes, which the original
    // leaves to argon2 to panic on; the port refuses the hash instead.
    let params = argon2::Params::new(memory, time, threads, Some(ARGON2_KEY_LEN))
        .map_err(|_| DbError::SecretHashMalformed)?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

    let mut got = [0_u8; ARGON2_KEY_LEN];
    argon
        .hash_password_into(secret.as_bytes(), &salt, &mut got)
        .map_err(|_| DbError::SecretHashMalformed)?;

    if !bool::from(got.ct_eq(want.as_slice())) {
        return Err(DbError::SecretMismatch);
    }

    Ok(())
}

/// `fmt.Sscanf(parts[2], "v=%d", &version)` (`hscontrol/db/secret.go:216`):
/// the number at the start of the text, with the sign Go accepts. The rest of
/// the text is ignored, as Go ignores it.
fn scan_int(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    let mut end = 0;
    if end < bytes.len() && (bytes[end] == b'+' || bytes[end] == b'-') {
        end += 1;
    }
    let digits = end;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if end == digits {
        return None;
    }

    text[..end].parse::<i64>().ok()
}

/// `fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", ...)` (`hscontrol/db/secret.go:226`).
///
/// Go reads the three numbers and ignores whatever follows them, and it
/// refuses a negative number into the unsigned counters it scans into.
fn scan_argon2_params(text: &str) -> Result<(u32, u32, u32)> {
    let mut parts = text.split(',');

    let memory = parts
        .next()
        .and_then(|part| part.strip_prefix("m="))
        .and_then(scan_int)
        .ok_or(DbError::SecretHashMalformed)?;
    let time = parts
        .next()
        .and_then(|part| part.strip_prefix("t="))
        .and_then(scan_int)
        .ok_or(DbError::SecretHashMalformed)?;
    let threads = parts
        .next()
        .and_then(|part| part.strip_prefix("p="))
        .and_then(scan_int)
        .ok_or(DbError::SecretHashMalformed)?;

    Ok((
        u32::try_from(memory).map_err(|_| DbError::SecretHashMalformed)?,
        u32::try_from(time).map_err(|_| DbError::SecretHashMalformed)?,
        u32::try_from(threads).map_err(|_| DbError::SecretHashMalformed)?,
    ))
}

/// `base64.RawStdEncoding.DecodeString` (`hscontrol/db/secret.go:231`): the
/// standard alphabet, without padding.
///
/// Go ignores the bits a short group leaves over, and so does this.
fn decode_raw_std(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }

    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        match chunk.len() {
            4 => {
                let (a, b, c, d) = (
                    decode_base64_char(chunk[0])?,
                    decode_base64_char(chunk[1])?,
                    decode_base64_char(chunk[2])?,
                    decode_base64_char(chunk[3])?,
                );
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
            3 => {
                let (a, b, c) = (
                    decode_base64_char(chunk[0])?,
                    decode_base64_char(chunk[1])?,
                    decode_base64_char(chunk[2])?,
                );
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            2 => {
                let (a, b) = (decode_base64_char(chunk[0])?, decode_base64_char(chunk[1])?);
                out.push((a << 2) | (b >> 4));
            }
            _ => return None,
        }
    }

    Some(out)
}

/// One character of the standard base64 alphabet.
fn decode_base64_char(byte: u8) -> Option<u8> {
    Some(match byte {
        b'A'..=b'Z' => byte - b'A',
        b'a'..=b'z' => byte - b'a' + 26,
        b'0'..=b'9' => byte - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    })
}

/// `rands.HexString(n)` (`tailscale.com/util/rands`): `n` lowercase hex
/// characters, drawn from the operating system's entropy source.
///
/// # Errors
///
/// When the operating system's entropy source fails.
fn random_hex(length: usize) -> Result<String> {
    let mut bytes = vec![0_u8; length.div_ceil(2)];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|error| DbError::Other(format!("drawing random bytes for a secret: {error}")))?;

    let text = hex::encode(bytes);
    Ok(text[..length].to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hash_is_the_originals_format() {
        let hash = hash_secret("abc");
        assert_eq!(
            String::from_utf8(hash).expect("hex is text"),
            "$sha256$ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // The stored form is what the table's constraint expects: it starts
        // with a dollar sign.
        assert!(hash_secret("abc").starts_with(b"$"));
        assert_eq!(hash_secret("abc").len(), HASH_PREFIX_SHA256.len() + 64);
    }

    #[test]
    fn a_secret_is_made_of_the_originals_parts() {
        let (full, identifier, hash) =
            generate_secret("hskey-api-").expect("the entropy source to answer");

        assert_eq!(identifier.len(), KEY_IDENTIFIER_LENGTH);
        assert!(
            identifier
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );

        let secret = full
            .strip_prefix("hskey-api-")
            .expect("the prefix")
            .split_once('-')
            .expect("the separator")
            .1;
        assert_eq!(secret.len(), KEY_SECRET_LENGTH);
        assert!(
            secret
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );

        // The hash is of the secret, not of the whole string.
        assert_eq!(hash, hash_secret(secret));
    }

    #[test]
    fn two_secrets_are_not_the_same() {
        let (_, first, _) = generate_secret("hskey-auth-").expect("the entropy source to answer");
        let (_, second, _) = generate_secret("hskey-auth-").expect("the entropy source to answer");

        assert_ne!(first, second);
    }

    #[tokio::test]
    async fn a_sha256_hash_verifies() {
        let hash = hash_secret("correct horse");

        assert!(
            !verify_secret(&hash, "correct horse")
                .await
                .expect("verifies")
        );
    }

    #[tokio::test]
    async fn a_wrong_secret_is_a_mismatch() {
        let hash = hash_secret("correct horse");

        assert_eq!(
            verify_secret(&hash, "wrong horse").await,
            Err(DbError::SecretMismatch)
        );
    }

    #[tokio::test]
    async fn a_malformed_hash_is_refused() {
        // Not hex.
        assert_eq!(
            verify_secret(b"$sha256$zzzz", "correct horse").await,
            Err(DbError::SecretHashMalformed)
        );
        // Hex, but not a digest.
        assert_eq!(
            verify_secret(b"$sha256$00", "correct horse").await,
            Err(DbError::SecretHashMalformed)
        );
        // An odd number of hex characters.
        assert_eq!(
            verify_secret(b"$sha256$abc", "correct horse").await,
            Err(DbError::SecretHashMalformed)
        );
    }

    #[tokio::test]
    async fn a_bcrypt_hash_verifies_and_needs_a_rehash() {
        let hash = bcrypt::hash("correct horse", 4).expect("the hash to be made");

        assert!(
            verify_secret(hash.as_bytes(), "correct horse")
                .await
                .expect("verifies")
        );
        assert_eq!(
            verify_secret(hash.as_bytes(), "wrong horse").await,
            Err(DbError::SecretMismatch)
        );
    }

    #[tokio::test]
    async fn an_argon2id_hash_verifies_and_needs_a_rehash() {
        let salt = b"0123456789abcdef";
        let params = argon2::Params::new(64 * 1024, 1, 1, Some(ARGON2_KEY_LEN))
            .expect("the parameters to be accepted");
        let argon =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let mut digest = [0_u8; ARGON2_KEY_LEN];
        argon
            .hash_password_into(b"correct horse", salt, &mut digest)
            .expect("the hash to be made");

        let hash = format!(
            "$argon2id$v=19$m=65536,t=1,p=1${}${}",
            base64_raw_std(salt),
            base64_raw_std(&digest)
        );

        assert!(
            verify_secret(hash.as_bytes(), "correct horse")
                .await
                .expect("verifies")
        );
        assert_eq!(
            verify_secret(hash.as_bytes(), "wrong horse").await,
            Err(DbError::SecretMismatch)
        );
    }

    #[tokio::test]
    async fn an_argon2id_hash_with_bad_parameters_is_refused() {
        // Too much memory.
        let hash = "$argon2id$v=19$m=131072,t=1,p=1$c2FsdHNhbHRzYWx0c2E$\
                    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            verify_secret(hash.as_bytes(), "correct horse").await,
            Err(DbError::SecretHashMalformed)
        );

        // The wrong version.
        let hash = "$argon2id$v=16$m=65536,t=1,p=1$c2FsdHNhbHRzYWx0c2E$\
                    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            verify_secret(hash.as_bytes(), "correct horse").await,
            Err(DbError::SecretHashMalformed)
        );

        // Not an Argon2id hash.
        let hash = "$argon2i$v=19$m=65536,t=1,p=1$c2FsdHNhbHRzYWx0c2E$\
                    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            verify_secret(hash.as_bytes(), "correct horse").await,
            Err(DbError::SecretHashMalformed)
        );
    }

    /// The standard base64 alphabet, without padding, as Go writes it.
    fn base64_raw_std(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let acc = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            let take = chunk.len() + 1;
            for index in 0..take {
                out.push(ALPHABET[((acc >> (18 - 6 * index)) & 0x3f) as usize] as char);
            }
        }

        out
    }
}
