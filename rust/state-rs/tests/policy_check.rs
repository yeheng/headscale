//! `CheckPolicy`/`ValidatePolicy`/`standIns`: the accept/refuse decision
//! `headscale check policy` gives, here and in the original, over every
//! captured policy and the fixtures in `tests/fixtures/policy-check/`.
//!
//! `rust/harness/goread/cmd/huscan -checkpolicy` runs the original's own
//! `v2.CheckPolicy` on each capture's `input.full_policy` — `ParsePolicy`, then
//! the `PolicyManager.SetPolicy` write boundary, `tests` and `sshTests`
//! included, against the stand-in users and nodes built from the policy — and
//! prints `ok` or `err <error>`. This test runs
//! `state_rs::policy::test::check_policy` on the same text and compares the
//! decision. When the only refusal is a failed test, the rendered failure text
//! is compared byte for byte too; a decode or validation error is compared
//! only as accepted versus refused, because the original's decode/validation
//! sentences are not reproduced (see `tests/policy_validate.rs`).
//!
//! `standIns` is unexported in the original, so its exact users and addresses
//! are held by the unit tests of `state_rs::policy::test`, which port the
//! original's `TestStandIns` table; the captures and fixtures hold the
//! behaviour `CheckPolicy` derives from them.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use serde_json::Value as Json;
use state_rs::policy::test;

/// The variable that names a `huscan` binary to use instead of building one.
const HUSCAN_BIN: &str = "HEADSCALE_TEST_HUSCAN";

/// Every `*.hujson` of a directory, sorted, walking subdirectories (`ssh_results`
/// keeps its `forwarding/` captures in one).
fn captures(dir: &Path) -> Option<Vec<PathBuf>> {
    let dir = dir.to_path_buf();

    if !dir.is_dir() {
        eprintln!(
            "skipped: {} is not here, so the policies cannot be checked",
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
        .arg("-checkpolicy")
        .args(files)
        .output()
        .expect("huscan to run");

    assert!(
        output.status.success(),
        "huscan -checkpolicy: {}",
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

    match json.get("input").and_then(|input| input.get("full_policy")) {
        Some(Json::String(text)) => Ok(text.clone().into_bytes()),
        None | Some(Json::Null) => Err(String::from("capture holds no input.full_policy")),
        Some(value) => serde_json::to_vec(value).map_err(|error| format!("capture: {error}")),
    }
}

/// The counts of one compare run.
#[derive(Default)]
struct Counts {
    ok: usize,
    test_failed: usize,
    other_refused: usize,
}

/// Compares the answers on every file of `files`; returns how the original
/// answered.
fn compare_files(files: &[PathBuf]) -> Counts {
    let answers = the_original(files);
    let mut counts = Counts::default();

    for (path, answer) in files.iter().zip(&answers) {
        let capture = std::fs::read(path)
            .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
        let text =
            policy_text(&capture).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let ours = test::check_policy(&text);

        if answer == "ok\n" {
            assert!(
                ours.is_ok(),
                "{}: the original accepts, this port refuses: {}",
                path.display(),
                ours.unwrap_err()
            );
            counts.ok += 1;

            continue;
        }

        let theirs = answer
            .strip_prefix("err ")
            .unwrap_or_else(|| panic!("{}: unexpected huscan answer: {answer:?}", path.display()));
        let theirs = theirs.strip_suffix('\n').unwrap_or(theirs);
        let error = match ours {
            Ok(()) => panic!(
                "{}: this port accepts, the original refuses: {theirs}",
                path.display()
            ),
            Err(error) => error,
        };

        if theirs.starts_with("test(s) failed:") {
            assert_eq!(
                error,
                theirs,
                "{}: the failure text differs from the original's",
                path.display()
            );
            counts.test_failed += 1;
        } else {
            assert!(
                !error.is_empty(),
                "{}: this port refuses with an empty error",
                path.display()
            );
            counts.other_refused += 1;
        }
    }

    counts
}

/// The six policy corpora: every captured policy, checked by the original's
/// `CheckPolicy` and this port's.
#[test]
fn the_captured_policies_check_as_the_original_checks_them() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("hscontrol/policy/v2/testdata");
    let mut total = Counts::default();
    let mut files_checked = 0;

    for family in [
        "acl_results",
        "grant_results",
        "nodeattrs_results",
        "ssh_results",
        "policytest_results",
        "sshtest_results",
    ] {
        let dir = root.join(family);

        let Some(files) = captures(&dir) else {
            continue;
        };

        let counts = compare_files(&files);
        files_checked += files.len();
        total.ok += counts.ok;
        total.test_failed += counts.test_failed;
        total.other_refused += counts.other_refused;

        eprintln!(
            "{family}: {} files, {} ok, {} failed tests, {} other refusals, the same decision as \
             the original's CheckPolicy",
            files.len(),
            counts.ok,
            counts.test_failed,
            counts.other_refused
        );
    }

    eprintln!(
        "{files_checked} captures checked: {} ok, {} test failures with exact text, {} other \
         refusals",
        total.ok, total.test_failed, total.other_refused
    );

    assert!(
        files_checked >= 900,
        "only {files_checked} captures were checked; the six corpora hold 948"
    );
    assert!(total.ok > 0, "no captured policy passed CheckPolicy");
    assert!(
        total.test_failed > 0,
        "no captured policy failed its tests under CheckPolicy"
    );
    assert!(
        total.other_refused > 0,
        "no captured policy was refused before its tests"
    );
}

/// The fixtures for behaviours the captures do not isolate: a passing ACL test
/// and a passing `user:*@domain` destination under the stand-ins, and failing
/// `tests`/`sshTests` blocks whose failure text is compared exactly.
#[test]
fn the_check_policy_fixtures_match_the_original() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/policy-check");
    let files = captures(&dir).expect("the policy-check fixtures");

    let counts = compare_files(&files);

    eprintln!(
        "{} fixtures: {} ok, {} failed tests with exact text, {} other refusals",
        files.len(),
        counts.ok,
        counts.test_failed,
        counts.other_refused
    );

    assert!(counts.ok >= 2, "expected the passing fixtures");
    assert!(
        counts.test_failed >= 2,
        "expected the failing-test fixtures"
    );
}
