//! Dead-simple logging: wall clock + uptime prefix, stdout and an optional file.

use std::fmt::Arguments;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

static START: OnceLock<Instant> = OnceLock::new();
static OUT: OnceLock<Mutex<Option<std::fs::File>>> = OnceLock::new();

pub fn init(path: Option<&str>) {
    let _ = START.set(Instant::now());
    let f = path.map(|p| {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .unwrap_or_else(|e| panic!("cannot open log file {p}: {e}"))
    });
    let _ = OUT.set(Mutex::new(f));
}

pub fn emit(args: Arguments<'_>) {
    let up = START.get().map(|s| s.elapsed()).unwrap_or_default();
    let ts = chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%.3f%:z");
    let line = format!("{ts} +{:>9.3}s {args}", up.as_secs_f64());
    println!("{line}");
    if let Some(m) = OUT.get() {
        if let Ok(mut g) = m.lock() {
            if let Some(f) = g.as_mut() {
                let _ = writeln!(f, "{line}");
                let _ = f.flush();
            }
        }
    }
}

#[macro_export]
macro_rules! log {
    ($($t:tt)*) => { $crate::log::emit(format_args!($($t)*)) };
}
