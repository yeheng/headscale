//! The wired units answer in Rust, not by exec'ing the original.

use std::path::PathBuf;
use std::process::Command;

const BINARY: &str = env!("CARGO_BIN_EXE_headscale");
const KILL_SWITCH: &str = "RUST_ANYTHING_UNIT_GENERATE_PRIVATE_KEY";
const FALLBACK_LOG: &str = "RUST_ANYTHING_FALLBACK_LOG";

/// A fresh work directory under the system temp dir.
fn work_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("headscale-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the work directory");
    dir
}

/// Asserts stdout is one `privkey:<64 lowercase hex>` line and stderr is empty.
fn assert_private_key_output(output: &std::process::Output) {
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout.clone()).expect("stdout is utf-8");
    let line = stdout.strip_suffix('\n').expect("one line");
    let hex = line.strip_prefix("privkey:").expect("the privkey prefix");
    assert_eq!(hex.len(), 64, "stdout: {stdout:?}");
    assert!(
        hex.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "stdout: {stdout:?}"
    );
}

#[test]
fn generate_private_key_is_answered_in_rust() {
    let dir = work_dir("unit-generate-private-key");
    let log = dir.join("fallback.log");

    let output = Command::new(BINARY)
        .args(["generate", "private-key"])
        .env(FALLBACK_LOG, &log)
        .env_remove(KILL_SWITCH)
        .output()
        .expect("the binary runs");

    assert_private_key_output(&output);

    // A fallback line would mean the original answered; the log is empty only
    // when the Rust unit printed the key itself.
    let logged = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        logged.is_empty(),
        "the command fell back to the original: {logged:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_policy_is_answered_in_rust() {
    let dir = work_dir("unit-check-policy");
    let log = dir.join("fallback.log");
    let policy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../app-cases/cli/tests.hujson");

    let output = Command::new(BINARY)
        .args(["check", "policy"])
        .arg(&policy)
        .env(FALLBACK_LOG, &log)
        .env_remove("RUST_ANYTHING_UNIT_CHECK_POLICY")
        .output()
        .expect("the binary runs");

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "Policy is valid (2 tests passed).\n"
    );
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let logged = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        logged.is_empty(),
        "the command fell back to the original: {logged:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_policy_refusal_is_answered_in_rust() {
    let dir = work_dir("unit-check-policy-refusal");
    let log = dir.join("fallback.log");
    let cases = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../app-cases/cli");
    let policy = cases.join("bad.hujson");

    let output = Command::new(BINARY)
        .args(["check", "policy"])
        .arg(&policy)
        .env(FALLBACK_LOG, &log)
        .env_remove("RUST_ANYTHING_UNIT_CHECK_POLICY")
        .output()
        .expect("the binary runs");

    // The report is the original's, byte for byte: the fixture beside it.
    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(output.stdout.is_empty(), "stdout is not empty on a refusal");
    assert_eq!(
        output.stderr,
        std::fs::read(cases.join("check-policy-bad.hujson.stderr")).expect("the fixture")
    );

    let logged = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        logged.is_empty(),
        "the command fell back to the original: {logged:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_kill_switch_sends_the_command_back_to_the_original() {
    let original =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../harness/bin/headscale-original");
    if !original.exists() {
        eprintln!("skipping: no original at {}", original.display());
        return;
    }

    let dir = work_dir("unit-generate-private-key-kill-switch");
    let log = dir.join("fallback.log");

    let output = Command::new(BINARY)
        .args(["generate", "private-key"])
        .env(FALLBACK_LOG, &log)
        .env(KILL_SWITCH, "original")
        .env("HEADSCALE_ORIGINAL", &original)
        .output()
        .expect("the binary runs");

    assert_private_key_output(&output);
    let logged = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        logged.contains("generate private-key"),
        "the kill switch did not fall back: {logged:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
