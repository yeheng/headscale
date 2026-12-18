//! Policy validation: the accept/refuse decision of `Policy.validate()` here
//! and in the original, on the captured policies and on fixtures.
//!
//! `rust/harness/goread/cmd/huscan -validate` answers the original's own
//! `v2.ParsePolicy` — decode and validate together, the call a server makes
//! when it reads a policy — for each capture's `input.full_policy`. This test
//! runs `state_rs::policy::types::decode` and then
//! `state_rs::policy::validate::validate` on the same text and compares the
//! decision. Error sentences and the collected error list are not compared,
//! as in the decode, compile and owners tests: only whether the policy is
//! accepted or refused.
//!
//! The oracle covers all six policy corpora: the 231 ACL captures (209
//! accepted, 22 refused), the 339 grant captures (290 accepted, 49 refused),
//! the 98 nodeAttrs captures (71 accepted, 27 refused), the 155 SSH
//! captures including `forwarding/` (91 accepted, 64 refused), the 72
//! `policytest_results` captures (48 accepted, 24 refused) and the 53
//! `sshtest_results` captures (41 accepted, 12 refused). The oracle is
//! the original's decision, not a capture's `error` flag: the hosted control
//! plane refused two ACL policies (`acl-routes-exit-family-ipv4` and `-ipv6`,
//! a `0.0.0.0/0:*` or `::/0:*` ACL destination) that headscale itself accepts,
//! and both sides accept them here.
//!
//! The fixtures in `tests/fixtures/policy-validate/` cover the validation rules
//! no capture reaches: undefined hosts and destination groups, every
//! disallowed autogroup side, protocol/port compatibility, undeclared group
//! and tag approvers, tag-owner groups and wildcard users, the
//! destination-port limit, and one accepted policy carrying every valid shape.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use serde_json::Value as Json;
use state_rs::policy::types;
use state_rs::policy::validate;

/// The variable that names a `huscan` binary to use instead of building one.
const HUSCAN_BIN: &str = "HEADSCALE_TEST_HUSCAN";

/// Every `*.hujson` of a directory, sorted, walking subdirectories (the SSH
/// corpus keeps its `forwarding/` captures in one).
fn captures(dir: &Path) -> Option<Vec<PathBuf>> {
    let dir = dir.to_path_buf();

    if !dir.is_dir() {
        eprintln!(
            "skipped: {} is not here, so the policies cannot be validated",
            dir.display()
        );

        return None;
    }

    let mut files = Vec::new();
    walk(&dir, &mut files);
    files.sort();

    assert!(!files.is_empty(), "{} holds no capture", dir.display());

    Some(files)
}

/// Collect the `*.hujson` files of a directory tree.
fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("the captures to be listed") {
        let path = entry.expect("a directory entry").path();

        if path.is_dir() {
            walk(&path, out);
        } else if path
            .extension()
            .is_some_and(|extension| extension == "hujson")
        {
            out.push(path);
        }
    }
}

/// The `huscan` of the harness: the one an environment names, or one built from
/// `rust/harness/goread` once per test binary.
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

/// The original's answers, one per file, in the order the files were named.
fn the_original(files: &[PathBuf]) -> Vec<String> {
    let output = Command::new(huscan_binary())
        .arg("-validate")
        .args(files)
        .output()
        .expect("huscan to run");

    assert!(
        output.status.success(),
        "huscan -validate: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );

    let stdout = String::from_utf8(output.stdout).expect("huscan to print UTF-8");

    let mut answers: Vec<String> = Vec::new();

    for line in stdout.lines() {
        if line.starts_with("--- ") {
            answers.push(String::new());

            continue;
        }

        if let Some(answer) = answers.last_mut() {
            answer.push_str(line);
            answer.push('\n');
        }
    }

    assert_eq!(
        answers.len(),
        files.len(),
        "one answer per file: {}",
        stdout.chars().take(200).collect::<String>()
    );

    answers
}

/// The policy of a capture: `input.full_policy`, a string in some captures and a
/// JSON value in others.
fn policy_text(capture: &[u8]) -> Result<Vec<u8>, String> {
    let standard = state_rs::policy::hujson::standardize(capture)
        .map_err(|error| format!("capture: {error}"))?;
    let json: Json =
        serde_json::from_slice(&standard).map_err(|error| format!("capture: {error}"))?;

    match &json["input"]["full_policy"] {
        Json::String(text) => Ok(text.clone().into_bytes()),
        Json::Null => Err(String::from("capture holds no input.full_policy")),
        value => serde_json::to_vec(value).map_err(|error| format!("capture: {error}")),
    }
}

/// Decode then validate, as the server reads a policy; the error carries
/// whether the decode or the validation refused it.
fn ours(text: &[u8]) -> Result<(), String> {
    let policy = types::decode(text).map_err(|error| format!("decode: {error}"))?;

    validate::validate(&policy).map_err(|errors| {
        let text = errors
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");

        format!("validate: {text}")
    })
}

/// Compares the decision on every capture of `dir`. Returns the accepted and
/// refused counts.
fn compare_directory(dir: &Path) -> Option<(usize, usize)> {
    let files = captures(dir)?;
    let answers = the_original(&files);
    let mut accepted = 0;
    let mut refused = 0;

    for (path, answer) in files.iter().zip(&answers) {
        let capture = std::fs::read(path)
            .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
        let text =
            policy_text(&capture).unwrap_or_else(|error| panic!("{}: {error}", path.display()));

        let theirs = answer.trim_end();
        assert!(
            theirs == "ok" || theirs.starts_with("err "),
            "{}: unexpected huscan answer: {theirs:?}",
            path.display()
        );

        match (ours(&text), theirs == "ok") {
            (Ok(()), true) => accepted += 1,
            (Err(_), false) => refused += 1,
            (Ok(()), false) => panic!(
                "{}: the original refused a policy this port accepts: {theirs}",
                path.display()
            ),
            (Err(error), true) => panic!(
                "{}: the original accepts a policy this port refuses: {error}",
                path.display()
            ),
        }
    }

    Some((accepted, refused))
}

#[test]
fn the_captured_policies_are_validated_as_the_original_validates_them() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("hscontrol/policy/v2/testdata/acl_results");

    let Some((accepted, refused)) = compare_directory(&dir) else {
        return;
    };

    eprintln!(
        "{accepted} policies accepted and {refused} refused, the same decision as the original's \
         ParsePolicy"
    );

    assert!(
        accepted >= 200,
        "only {accepted} policies were accepted; the corpus should hold a couple hundred"
    );
    assert!(
        refused >= 20,
        "only {refused} policies were refused; the corpus holds the validation refusals"
    );
}

/// The rules no capture reaches, and one accepted policy with every valid
/// shape: see [`valid-acl-shapes`] and its sibling fixtures.
///
/// [`valid-acl-shapes`]: ../tests/fixtures/policy-validate/valid-acl-shapes.hujson
#[test]
fn the_fixtures_validate_as_the_original_validates_them() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/policy-validate");

    let Some((accepted, refused)) = compare_directory(&dir) else {
        return;
    };

    eprintln!(
        "{accepted} fixtures accepted and {refused} refused, the same decision as the original's ParsePolicy"
    );

    assert!(accepted >= 1, "no valid fixture was accepted");
    assert!(
        refused >= 18,
        "only {refused} invalid fixtures were refused"
    );
}

/// The grant, node-attribute and SSH corpora, plus the SSH forwarding cases:
/// the policies the decoder and `validate()` now read beyond the ACL family.
#[test]
fn the_captured_grant_nodeattrs_and_ssh_policies_are_validated_as_the_original_validates_them() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("hscontrol/policy/v2/testdata");

    for family in ["grant_results", "nodeattrs_results", "ssh_results"] {
        let dir = root.join(family);

        let Some((accepted, refused)) = compare_directory(&dir) else {
            continue;
        };

        eprintln!(
            "{family}: {accepted} policies accepted and {refused} refused, the same decision              as the original's ParsePolicy"
        );

        assert!(
            accepted > 0,
            "{family} had no accepted policy; the corpus should hold some"
        );
    }
}

/// The `tests` and `sshTests` corpora: the shape rules of `validateTests` and
/// `validateSSHTests` over the policies that carry the two blocks.
#[test]
fn the_captured_policy_and_ssh_test_policies_are_validated_as_the_original_validates_them() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("hscontrol/policy/v2/testdata");

    for (family, min_accepted, min_refused) in
        [("policytest_results", 48, 24), ("sshtest_results", 41, 12)]
    {
        let dir = root.join(family);

        let Some((accepted, refused)) = compare_directory(&dir) else {
            continue;
        };

        eprintln!(
            "{family}: {accepted} policies accepted and {refused} refused, the same decision as \
             the original's ParsePolicy"
        );

        assert!(
            accepted >= min_accepted,
            "{family}: only {accepted} accepted (expected at least {min_accepted})"
        );
        assert!(
            refused >= min_refused,
            "{family}: only {refused} refused (expected at least {min_refused})"
        );
    }
}
