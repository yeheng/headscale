//! The `HuJSON` reader, on the original's own corpus and against its own library.
//!
//! `hscontrol/policy/v2/testdata/` is 1,116 files captured from the hosted
//! control plane (`rust/research/policy-oracle.md`). Every one is `HuJSON` with a
//! comment header, so the corpus is also the widest set of real documents this
//! reader has to accept — and the place where it is wrong if it accepts
//! something the original refuses, or cuts a value out of the wrong bytes.
//!
//! The comparison is a differential: `rust/harness/goread/cmd/huscan` parses each
//! file with `github.com/tailscale/hujson` — the library the original parses
//! them with — and prints the SHA-256 of the standard document. This crate
//! standardizes the same bytes and prints the same hash. A standard document
//! keeps every byte offset, so equal hashes mean the same document, not merely
//! that both accepted it.
//!
//! The captures are machine-written and hold comments but no trailing commas, so
//! the test also feeds `tests/fixtures/hujson/` through the same comparison: the
//! cases a reader must decide that the corpus never asks — trailing commas at
//! both levels, every escape, a refusal for each place a refusal belongs. Without
//! them a wrong reader could pass on the corpus alone: the mutation that keeps a
//! trailing comma in the standard document is invisible to 231 captures and
//! caught by one fixture.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

/// The variable that names a `huscan` binary to use instead of building one.
const HUSCAN_BIN: &str = "HEADSCALE_TEST_HUSCAN";

/// The fixed cases, which the captures do not hold.
fn fixtures() -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hujson");

    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|error| panic!("listing {}: {error}", dir.display()))
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "hujson")
        })
        .collect();
    files.sort();

    assert!(!files.is_empty(), "{} holds no case", dir.display());

    files
}

/// The captures of the ACL family: 231 files, the largest family the policy
/// engine has to read.
fn corpus() -> Option<Vec<PathBuf>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("hscontrol/policy/v2/testdata/acl_results");

    if !dir.is_dir() {
        eprintln!(
            "skipped: {} is not here, so the captured policies cannot be read",
            dir.display()
        );

        return None;
    }

    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("the captures to be listed")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "hujson")
        })
        .collect();
    files.sort();

    assert!(!files.is_empty(), "{} holds no capture", dir.display());

    Some(files)
}

/// The `huscan` of the harness: the one an environment names, or one built from
/// `rust/harness/goread` once per test binary, as `tests/support/seed.rs` builds
/// `goread`.
fn huscan_binary() -> &'static Path {
    static HUSCAN: OnceLock<PathBuf> = OnceLock::new();

    HUSCAN.get_or_init(|| {
        if let Some(named) = std::env::var_os(HUSCAN_BIN) {
            let named = PathBuf::from(named);
            assert!(
                named.is_file(),
                "{HUSCAN_BIN} names {}, which is not a file",
                named.display()
            );

            return named;
        }

        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../harness/goread");
        let binary = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("huscan");

        let output = Command::new("go")
            .arg("build")
            .arg("-o")
            .arg(&binary)
            .arg("./cmd/huscan")
            .current_dir(&source)
            .env("GOFLAGS", "-mod=mod")
            .env("GOPROXY", "off")
            .output()
            .unwrap_or_else(|error| {
                panic!(
                    "running go build in {}: {error}; set {HUSCAN_BIN} to a huscan binary",
                    source.display()
                )
            });

        assert!(
            output.status.success(),
            "go build of {}: {}",
            source.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );

        binary
    })
}

/// What the original's library makes of each file, in order.
fn the_original(files: &[PathBuf]) -> Vec<String> {
    let output = Command::new(huscan_binary())
        .args(files)
        .output()
        .expect("huscan to run");

    assert!(
        output.status.success(),
        "huscan: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );

    let answers: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_owned)
        .collect();

    assert_eq!(
        answers.len(),
        files.len(),
        "one answer per file: {}",
        String::from_utf8_lossy(&output.stdout)
    );

    answers
}

/// The standard document's hash, as the original prints it.
fn hash(standard: &[u8]) -> String {
    use std::fmt::Write;

    let digest = Sha256::digest(standard);
    let mut hex = String::with_capacity(64);

    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }

    hex
}

#[test]
fn the_policies_standardize_to_the_bytes_the_original_makes() {
    let mut files = fixtures();
    files.extend(corpus().unwrap_or_default());

    let answers = the_original(&files);
    let mut agreed = 0;
    let mut refused = 0;

    for (path, answer) in files.iter().zip(&answers) {
        let text = std::fs::read(path)
            .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
        let ours = state_rs::policy::hujson::standardize(&text);

        match (ours, answer.split_once(' ')) {
            (Ok(standard), Some(("ok", theirs))) => {
                assert_eq!(
                    hash(&standard),
                    theirs,
                    "{} standardizes differently from the original",
                    path.display()
                );
                agreed += 1;
            }
            (Ok(_), Some(("err", error))) => panic!(
                "{} is `HuJSON` here, the original refuses it: {error}",
                path.display()
            ),
            (Err(error), Some(("ok", _))) => panic!(
                "{} is refused here, the original reads it: {error}",
                path.display()
            ),
            (Err(_), Some(("err", _))) => {
                refused += 1;
                agreed += 1;
            }
            (_, other) => panic!("huscan answered {other:?}"),
        }
    }

    eprintln!(
        "{agreed} of {} cases agree with the original, {refused} of them refusals",
        files.len()
    );
    assert_eq!(agreed, files.len(), "every case agrees with the original");
}

#[test]
fn a_policy_text_is_checked_the_way_the_original_checks_it() {
    // The cases the rule has to decide, including the ones a capture never holds:
    // an empty text, a list, a text that does not parse, a NUL byte inside and
    // outside a comment. `{"a": }` is the interesting one: it does not parse, and
    // the original allows it here, because the parse is what reports it.
    let cases: &[&[u8]] = &[
        b"{}",
        b"{\"acls\": []}",
        b"// a comment\n{}",
        b"",
        b"  \n\t",
        b"[]",
        b"null",
        b"\"text\"",
        b"{\"a\": }",
        b"[1] trailing",
        b"{\"a\": 1}\x00",
        b"{\"a\": 1}\n\x00",
        b"// \x00 in a comment\n{}",
        b"\x00{}",
    ];

    let dir = std::env::temp_dir().join(format!("state-rs-policy-text-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("a directory for the cases");

    let mut paths = Vec::new();
    for (index, case) in cases.iter().enumerate() {
        let path = dir.join(format!("case-{index}"));
        std::fs::write(&path, case)
            .unwrap_or_else(|error| panic!("writing {}: {error}", path.display()));
        paths.push(path);
    }

    let output = Command::new(huscan_binary())
        .arg("-check")
        .args(&paths)
        .output()
        .expect("huscan to run");

    assert!(
        output.status.success(),
        "huscan -check: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );

    let answers: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(answers.len(), cases.len(), "one answer per case");

    let mut agreed = 0;
    for (case, answer) in cases.iter().zip(&answers) {
        let ours = state_rs::policy::hujson::check_policy_text(case);

        match (ours, answer.as_str()) {
            (Ok(()), "ok") => agreed += 1,
            (Err(error), answer) => {
                let theirs = answer.strip_prefix("err ").unwrap_or_else(|| {
                    panic!("the original allowed {case:?}, this crate refuses it: {error}")
                });

                assert_eq!(error.to_string(), theirs, "for {case:?}");
                agreed += 1;
            }
            (Ok(()), answer) => panic!("{case:?} is allowed here, the original says {answer}"),
        }
    }

    std::fs::remove_dir_all(&dir).expect("the cases to be removed");

    eprintln!(
        "{agreed} of {} policy texts are checked the same way",
        cases.len()
    );
    assert_eq!(agreed, cases.len());
}
