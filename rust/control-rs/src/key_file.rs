//! The file the control (Noise) key lives in: `noise_private.key`.
//!
//! Go keeps the server's machine key there as `key.MachinePrivate` text,
//! `privkey:` followed by 64 hex digits (`tailscale.com/types/key`,
//! `machinePrivateHexPrefix`), clamped when it is created
//! (`clamp25519Private`), with the mode `0600` (`hscontrol/app.go:61`), and
//! reads it back with `config.ReadPrivateKey` (`hscontrol/config/files.go:190`).
//!
//! The same file works for both servers (ADR-004): a Rust server started on
//! an existing state answers `/key` with the same public key, and the Go
//! server started again reads what this one created.

use std::fs;
use std::io;
use std::path::Path;

use ts_keys::X25519KeyPair;

use crate::error::{Error, Result};

/// `types/key/machine.go:24`: the prefix of the text form.
pub const PRIVATE_KEY_PREFIX: &str = "privkey:";
/// `hscontrol/app.go:61`: the mode of the file.
const PRIVATE_KEY_FILE_MODE: u32 = 0o600;

/// Reads the control key from its file, or creates the file with a new key.
///
/// Go's `readOrCreatePrivateKey` (`hscontrol/app.go`).
pub fn load_or_create(path: &Path) -> Result<X25519KeyPair> {
    if let Some(parent) = path.parent() {
        // Go's `util.EnsureDir`: the directory is created when it is missing.
        fs::create_dir_all(parent).map_err(|error| {
            Error::Io(io::Error::new(
                error.kind(),
                format!("creating {}: {error}", parent.display()),
            ))
        })?;
    }

    match fs::read_to_string(path) {
        Ok(text) => parse(&text),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let key = generate();
            let text = to_text(&key);
            fs::write(path, text.as_bytes())
                .and_then(|()| set_mode(path, PRIVATE_KEY_FILE_MODE))
                .map_err(|error| {
                    Error::Io(io::Error::new(
                        error.kind(),
                        format!("saving {}: {error}", path.display()),
                    ))
                })?;
            Ok(key)
        }
        Err(error) => Err(Error::Io(io::Error::new(
            error.kind(),
            format!("reading {}: {error}", path.display()),
        ))),
    }
}

/// Parses the text form of a control key.
///
/// Go's `MachinePrivate.UnmarshalText`: `privkey:` and 64 hex digits, and
/// nothing else; the surrounding whitespace is trimmed by the caller
/// (`config.ReadPrivateKey`).
pub fn parse(text: &str) -> Result<X25519KeyPair> {
    let text = text.trim();
    let Some(hex) = text.strip_prefix(PRIVATE_KEY_PREFIX) else {
        return Err(Error::KeyFile(format!(
            "parsing private key: expected {PRIVATE_KEY_PREFIX:?} prefix, got {:?}",
            &text[..text.len().min(PRIVATE_KEY_PREFIX.len())]
        )));
    };
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::KeyFile(format!(
            "parsing private key: expected 64 hex digits after {PRIVATE_KEY_PREFIX:?}, got {hex:?}"
        )));
    }
    let mut raw = [0u8; 32];
    for (index, pair) in hex.as_bytes().chunks(2).enumerate() {
        let pair = std::str::from_utf8(pair).map_err(|error| Error::KeyFile(error.to_string()))?;
        raw[index] =
            u8::from_str_radix(pair, 16).map_err(|error| Error::KeyFile(error.to_string()))?;
    }
    Ok(from_bytes(raw))
}

/// A new control key, as Go's `key.NewMachine()` makes one.
///
/// 32 bytes from the system CSPRNG, clamped the way `clamp25519Private` clamps
/// them (`b[0] &= 248`, `b[31] = (b[31] & 127) | 64`), so [`to_text`] prints
/// the same `privkey:` form the Go binary prints for `generate private-key`.
#[must_use]
pub fn generate() -> X25519KeyPair {
    let mut raw = X25519KeyPair::random().private.to_bytes();
    raw[0] &= 0b1111_1000;
    raw[31] = (raw[31] & 127) | 64;
    from_bytes(raw)
}

/// The text form of a control key, as Go's `MarshalText` writes it.
#[must_use]
pub fn to_text(key: &X25519KeyPair) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(PRIVATE_KEY_PREFIX.len() + 64);
    out.push_str(PRIVATE_KEY_PREFIX);
    for byte in key.private.to_bytes() {
        // The lowercase hex Go's `encoding/hex` writes.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// A key pair from the 32 stored bytes.
///
/// The stored bytes are clamped when Go creates them, and x25519-dalek clamps
/// again while deriving the public key, so both servers derive the same
/// public key from the same file.
fn from_bytes(raw: [u8; 32]) -> X25519KeyPair {
    use x25519_dalek::{PublicKey, StaticSecret};
    let private = StaticSecret::from(raw);
    let public = PublicKey::from(&private);
    X25519KeyPair { public, private }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key the recording harness seeds, and the public key both servers
    /// derive from it: `mkey:06aac2056bbf542128ab51a8daa16ce1a209637068ebb450335dcc3ed7321f63`,
    /// as Go's `key.MachinePrivate` computes it.
    #[test]
    fn the_seed_key_parses_and_round_trips() {
        let text = "privkey:80542d8e5680feb7231e99b801c98f1d41ad4cc8f8bbfd7915f6bec4e10b8c55";
        let key = parse(text).expect("the seed key");
        assert_eq!(to_text(&key), text);
        assert_eq!(
            key.public.to_bytes(),
            [
                0x06, 0xaa, 0xc2, 0x05, 0x6b, 0xbf, 0x54, 0x21, 0x28, 0xab, 0x51, 0xa8, 0xda, 0xa1,
                0x6c, 0xe1, 0xa2, 0x09, 0x63, 0x70, 0x68, 0xeb, 0xb4, 0x50, 0x33, 0x5d, 0xcc, 0x3e,
                0xd7, 0x32, 0x1f, 0x63,
            ]
        );
    }

    #[test]
    fn the_surrounding_whitespace_is_trimmed() {
        let key =
            parse("  privkey:80542d8e5680feb7231e99b801c98f1d41ad4cc8f8bbfd7915f6bec4e10b8c55\n")
                .expect("the trailing newline is fine");
        assert_eq!(
            key.public,
            parse("privkey:80542d8e5680feb7231e99b801c98f1d41ad4cc8f8bbfd7915f6bec4e10b8c55")
                .expect("the key")
                .public
        );
    }

    #[test]
    fn anything_else_is_refused() {
        assert!(parse("").is_err());
        assert!(
            parse("mkey:80542d8e5680feb7231e99b801c98f1d41ad4cc8f8bbfd7915f6bec4e10b8c55").is_err()
        );
        assert!(parse("80542d8e5680feb7231e99b801c98f1d41ad4cc8f8bbfd7915f6bec4e10b8c55").is_err());
        assert!(
            parse("privkey:80542d8e5680feb7231e99b801c98f1d41ad4cc8f8bbfd7915f6bec4e10b8c5")
                .is_err()
        );
        assert!(
            parse("privkey:80542d8e5680feb7231e99b801c98f1d41ad4cc8f8bbfd7915f6bec4e10b8c5g")
                .is_err()
        );
        assert!(
            parse("privkey:80542d8e5680feb7231e99b801c98f1d41ad4cc8f8bbfd7915f6bec4e10b8c555")
                .is_err()
        );
    }

    #[test]
    fn a_generated_key_is_clamped_and_round_trips() {
        let key = generate();
        let text = to_text(&key);
        let hex = text.strip_prefix(PRIVATE_KEY_PREFIX).expect("the prefix");
        assert_eq!(hex.len(), 64);
        assert!(
            hex.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        let raw = key.private.to_bytes();
        assert_eq!(raw[0] & 0b0000_0111, 0);
        assert_eq!(raw[31] & 0b1000_0000, 0);
        assert_eq!(raw[31] & 0b0100_0000, 0b0100_0000);
        assert_eq!(to_text(&parse(&text).expect("the key parses")), text);
        assert_ne!(to_text(&generate()), text);
    }

    #[test]
    fn a_missing_file_is_created_and_read_back() {
        let dir = std::env::temp_dir().join(format!("control-rs-key-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("noise_private.key");
        let created = load_or_create(&path).expect("the key is created");
        let text = fs::read_to_string(&path).expect("the file");
        assert_eq!(
            parse(&text).expect("the file parses").public,
            created.public
        );
        let again = load_or_create(&path).expect("the key is read");
        assert_eq!(again.public, created.public);
        let _ = fs::remove_dir_all(&dir);
    }
}
