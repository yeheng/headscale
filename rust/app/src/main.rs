//! The Rust entry point of `headscale`.
//!
//! It owns the command line: a command whose unit is wired is answered in
//! Rust, everything else runs the original with the same arguments, standard
//! streams and environment (ADR-013, ADR-015).

mod original;
mod units;

use std::ffi::OsString;
use std::process::ExitCode;

fn main() -> ExitCode {
    original::report_fallbacks();

    let args: Vec<OsString> = std::env::args_os().skip(1).collect();

    match units::route(&args) {
        Some(unit) if !units::killed(unit) => {
            let code = (unit.run)(&args);
            ExitCode::from(u8::try_from(code).unwrap_or(1))
        }
        _ => original::run_original(&args),
    }
}
