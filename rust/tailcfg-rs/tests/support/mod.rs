//! What the two corpus tests share: where the corpus is, how to walk it and
//! how to take the volatile values out of a captured JSON value.

// Each test binary compiles this module on its own, so a helper only one of
// them uses is dead code in the other.
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

/// The directory the Go server wrote the corpus to.
#[must_use]
pub fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("golden")
        .join("corpus")
}

/// Every file under `dir`, sorted, so the tests always walk the same order.
#[must_use]
pub fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let entries = match fs::read_dir(&current) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

/// The files of the corpus that hold a map response.
#[must_use]
pub fn map_response_files() -> Vec<PathBuf> {
    walk(&corpus_dir())
        .into_iter()
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
                && path
                    .parent()
                    .and_then(Path::parent)
                    .is_some_and(|parent| parent.ends_with("mapresponses"))
        })
        .collect()
}

/// The files of the corpus that hold a register response, if there are any.
///
/// The corpus names them `register-response.json` and `register-response-2.json`
/// and so on: one per client that registered.
#[must_use]
pub fn register_response_files() -> Vec<PathBuf> {
    walk(&corpus_dir())
        .into_iter()
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with("register-response") && name.ends_with(".json")
                })
        })
        .collect()
}

/// The files of the corpus that hold a register request, if there are any.
#[must_use]
pub fn register_request_files() -> Vec<PathBuf> {
    walk(&corpus_dir())
        .into_iter()
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("register-request") && name.ends_with(".json"))
        })
        .collect()
}

/// Reads a file as text.
#[must_use]
pub fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// Whether the string is a typed key, a prefix and 64 hex digits.
#[must_use]
pub fn looks_like_key(text: &str) -> bool {
    let Some((prefix, hex)) = text.split_once(':') else {
        return false;
    };
    matches!(
        prefix,
        "mkey" | "nodekey" | "discokey" | "chalpub" | "nlpub" | "hwattestpub"
    ) && hex.len() == 64
        && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Whether the string is an RFC 3339 timestamp, the way Go writes a
/// `time.Time`.
#[must_use]
pub fn looks_like_time(text: &str) -> bool {
    let Some((date, time)) = text.split_once('T') else {
        return false;
    };
    date.len() == 10
        && date
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'-')
        && time.contains(':')
}

/// Whether the string is an address with a port, the way Go writes an
/// endpoint.
#[must_use]
pub fn looks_like_endpoint(text: &str) -> bool {
    if text.contains('/') || !text.contains(':') {
        return false;
    }
    let Some((_, port)) = text.rsplit_once(':') else {
        return false;
    };
    !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit())
}

/// The placeholders the volatile values are replaced with.
pub const KEY_PLACEHOLDER: &str = "<KEY>";
/// The placeholder for a timestamp.
pub const TIME_PLACEHOLDER: &str = "<TIME>";
/// The placeholder for an endpoint.
pub const ENDPOINT_PLACEHOLDER: &str = "<ENDPOINT>";
/// The placeholder for a node or user identifier.
pub const ID_PLACEHOLDER: &str = "<ID>";
/// The placeholder for the user a node belongs to.
pub const USER_PLACEHOLDER: &str = "<USER>";
/// The placeholder for a stable node identifier.
pub const STABLE_ID_PLACEHOLDER: &str = "<STABLEID>";

/// The same JSON text, with the values that differ between two runs of the
/// corpus replaced by placeholders.
///
/// The text is rewritten in place, so the order of the keys and the shape of
/// the document stay exactly as they were: the two texts can only differ in
/// the values the normalizer did not touch.
///
/// The volatile values are the keys, the timestamps, the endpoints and the
/// identifiers. Everything else is compared as it is.
#[must_use]
pub fn normalize_text(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    // The key of the member whose value comes next.
    let mut pending: Option<String> = None;

    while index < bytes.len() {
        let byte = bytes[index];
        match byte {
            b'"' => {
                let (raw, value, next) = read_string(text, index);
                if is_key_position(text, next) {
                    pending = Some(value);
                    out.push_str(raw);
                } else {
                    let key = pending.take();
                    match replacement(key.as_deref(), &value) {
                        Some(placeholder) => out.push_str(placeholder),
                        None => out.push_str(raw),
                    }
                }
                index = next;
            }
            b'{' | b'[' => {
                pending = None;
                out.push(byte as char);
                index += 1;
            }
            b'}' | b']' | b',' | b':' => {
                out.push(byte as char);
                index += 1;
            }
            _ if byte.is_ascii_whitespace() => {
                out.push(byte as char);
                index += 1;
            }
            _ => {
                let start = index;
                while index < bytes.len()
                    && !matches!(
                        bytes[index],
                        b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r'
                    )
                {
                    index += 1;
                }
                let token = &text[start..index];
                let key = pending.take();
                let is_number = token
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'-');
                if is_number {
                    match key.as_deref() {
                        Some("ID") | Some("NodeID") => out.push_str(ID_PLACEHOLDER),
                        Some("User") => out.push_str(USER_PLACEHOLDER),
                        _ => out.push_str(token),
                    }
                } else {
                    out.push_str(token);
                }
            }
        }
    }

    out
}

/// The placeholder a value is replaced with, if it is a volatile one.
fn replacement(key: Option<&str>, value: &str) -> Option<&'static str> {
    if key == Some("StableID") {
        return Some(STABLE_ID_PLACEHOLDER);
    }
    if looks_like_key(value) {
        return Some(KEY_PLACEHOLDER);
    }
    if looks_like_time(value) {
        return Some(TIME_PLACEHOLDER);
    }
    if looks_like_endpoint(value) {
        return Some(ENDPOINT_PLACEHOLDER);
    }
    None
}

/// Reads the JSON string at `start`, returning the raw text, its content and
/// the index just after it.
fn read_string(text: &str, start: usize) -> (&str, String, usize) {
    let bytes = text.as_bytes();
    let mut index = start + 1;
    let mut content = String::new();
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => {
                if index + 1 < bytes.len() {
                    content.push(bytes[index + 1] as char);
                }
                index += 2;
            }
            b'"' => {
                index += 1;
                break;
            }
            other => {
                content.push(other as char);
                index += 1;
            }
        }
    }
    (&text[start..index], content, index)
}

/// Whether the string that ends at `next` is a key, that is, whether a colon
/// follows it.
fn is_key_position(text: &str, next: usize) -> bool {
    let bytes = text.as_bytes();
    let mut index = next;
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    bytes.get(index) == Some(&b':')
}
