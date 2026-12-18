//! `headscale generate private-key`: a new control key on stdout.
//!
//! Go's `key.NewMachine().MarshalText()`, through `control_rs::key_file`.
//! The command takes no arguments and no flags; anything else goes back to the
//! original, which prints the refusal.

use std::ffi::OsString;
use std::io::Write;

/// Runs `generate private-key`. Only the bare command words are answered here:
/// an extra argument or flag is the original's to refuse.
pub fn run(args: &[OsString]) -> i32 {
    if args.len() != 2 || args[0] != *"generate" || args[1] != *"private-key" {
        crate::original::run_original(args);
    }

    let key = control_rs::key_file::generate();
    let text = control_rs::key_file::to_text(&key);

    let mut stdout = std::io::stdout().lock();
    if writeln!(stdout, "{text}")
        .and_then(|()| stdout.flush())
        .is_err()
    {
        return 1;
    }

    0
}
