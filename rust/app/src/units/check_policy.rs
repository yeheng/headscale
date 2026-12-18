//! `headscale check policy`: the offline verdict on a policy file.
//!
//! Calls `state_rs::policy::test::check_policy_text_failure` — the
//! CheckPolicyText refusals, the test blocks run against the policy's own
//! stand-ins, and the test count — and renders a refusal as the original
//! renders its `PolicyRefusal` (`report.rs`'s `explain` and
//! `policy_invalid`), so a refused policy is answered here too. The original
//! answers what this unit does not reproduce exactly: a malformed command line,
//! flags, `-` (stdin), extra arguments, or an unreadable file.

use std::ffi::OsString;
use std::io::Write;

use state_rs::policy::report::{self, Failure};
use state_rs::policy::test::check_policy_text_failure;

/// Runs `check policy <file>`.
pub fn run(args: &[OsString]) -> i32 {
    let Some(path) = bare_file_argument(args) else {
        crate::original::run_original(args);
    };

    let Ok(policy) = std::fs::read(path) else {
        crate::original::run_original(args);
    };

    match check_policy_text_failure(&policy) {
        Ok(count) => valid(count),
        Err(failure) => refused(&policy, &failure),
    }
}

/// The one line of stdout for a valid policy.
fn valid(count: usize) -> i32 {
    let message = match count {
        0 => String::from("Policy is valid (no tests)."),
        1 => String::from("Policy is valid (1 test passed)."),
        tests => format!("Policy is valid ({tests} tests passed)."),
    };

    let mut stdout = std::io::stdout().lock();
    if writeln!(stdout, "{message}")
        .and_then(|()| stdout.flush())
        .is_err()
    {
        return 1;
    }

    0
}

/// `policyRefused`: the report of the refusal to stderr, exit 1.
fn refused(policy: &[u8], failure: &Failure) -> i32 {
    let explanation = report::explain(policy, Some(failure));
    let mut stderr = std::io::stderr().lock();

    if writeln!(
        stderr,
        "Error: {}",
        report::policy_invalid(&explanation, false)
    )
    .and_then(|()| stderr.flush())
    .is_err()
    {
        return 1;
    }

    1
}

/// The path of the bare `check policy <file>` form, if these are those words.
/// `-` and any flag are the original's.
fn bare_file_argument(args: &[OsString]) -> Option<&OsString> {
    if args.len() != 3 || args[0] != *"check" || args[1] != *"policy" {
        return None;
    }

    let path = &args[2];
    let text = path.to_str()?;
    if text.starts_with('-') {
        return None;
    }

    Some(path)
}
