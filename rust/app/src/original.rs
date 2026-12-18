//! Running the original: the fallback every command takes until its unit is
//! ported, and the kill switch `RUST_ANYTHING_UNIT_<NAME>=original` sends a
//! wired unit back here.
//!
//! ADR-015: the front door does not proxy a second server. `serve` and every
//! server command keep running the original process, so there is exactly one
//! server holding the database, the Noise key and the NodeStore at every step.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

const ROOT: &str = match option_env!("RUST_ANYTHING_REPO") {
    Some(root) => root,
    None => concat!(env!("CARGO_MANIFEST_DIR"), "/../.."),
};

/// Where the original binary is; the recording harness builds it there.
const ORIGINAL_ENV: &str = "HEADSCALE_ORIGINAL";
const DEFAULT_ORIGINAL: &str = "rust/harness/bin/headscale-original";

/// `rust-anything app replay` reads one line per fallback from this file.
const FALLBACK_LOG: &str = "RUST_ANYTHING_FALLBACK_LOG";

pub fn original_path() -> PathBuf {
    if let Some(path) = std::env::var_os(ORIGINAL_ENV) {
        return PathBuf::from(path);
    }

    Path::new(ROOT).join(DEFAULT_ORIGINAL)
}

/// Tells `app replay` this build counts its fallbacks, even when it makes none.
pub fn report_fallbacks() {
    let _ = log_file();
}

fn log_file() -> Option<std::fs::File> {
    let path = std::env::var_os(FALLBACK_LOG)?;

    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .ok()
}

fn log_fallback(args: &[OsString]) {
    if let Some(mut file) = log_file() {
        let words: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let _ = writeln!(file, "{}", words.join(" "));
    }
}

/// Replace this process with the original, with the same arguments, standard
/// streams and environment: what the user sees and the exit code they get are
/// the original's, and a signal sent to `headscale` reaches the original.
pub fn run_original(args: &[OsString]) -> ! {
    let path = original_path();
    log_fallback(args);

    let mut command = Command::new(&path);
    command.args(args);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;

        // INFALLIBLE: exec only returns when it failed, and the error is reported.
        let error = command.exec();
        eprintln!(
            "headscale: cannot run the original at {}: {error}",
            path.display()
        );
        std::process::exit(127);
    }

    #[cfg(not(unix))]
    {
        match command.status() {
            Ok(status) => std::process::exit(status.code().unwrap_or(1)),
            Err(error) => {
                eprintln!(
                    "headscale: cannot run the original at {}: {error}",
                    path.display()
                );
                std::process::exit(127);
            }
        }
    }
}
