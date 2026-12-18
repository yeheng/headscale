//! The units the front door answers itself.
//!
//! A unit is a command path (`version`, `check config`, `nodes list`) whose
//! Rust implementation lives in a ported crate and whose glue is written in
//! `src/units/<name>.rs`. Until then `route` returns `None` and the original
//! answers, which is what `app replay` reports as the fallback rate.

use std::ffi::OsString;

mod check_policy;
mod generate_private_key;

/// Flags that take a value and may appear before the command path.
const VALUE_FLAGS: &[&str] = &["-c", "--config", "-o", "--output"];

/// A ported command.
pub struct Unit {
    /// The command path, as typed: `["check", "config"]`.
    pub path: &'static [&'static str],
    /// The module that answers it, and the `RUST_ANYTHING_UNIT_<NAME>` switch.
    pub name: &'static str,
    pub run: fn(&[OsString]) -> i32,
}

/// Every wired unit.
pub const UNITS: &[Unit] = &[
    Unit {
        path: &["check", "policy"],
        name: "check_policy",
        run: check_policy::run,
    },
    Unit {
        path: &["generate", "private-key"],
        name: "generate_private_key",
        run: generate_private_key::run,
    },
];

/// The unit that answers these arguments, if one is wired.
pub fn route(args: &[OsString]) -> Option<&'static Unit> {
    let words = command_words(args);

    UNITS
        .iter()
        .filter(|unit| words.len() >= unit.path.len())
        .filter(|unit| unit.path.iter().zip(&words).all(|(want, got)| want == got))
        // The longest path wins: `check config` before `check`.
        .max_by_key(|unit| unit.path.len())
}

/// `RUST_ANYTHING_UNIT_<NAME>=original` sends a wired unit back to the original.
pub fn killed(unit: &Unit) -> bool {
    let name: String = unit
        .name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();

    std::env::var(format!("RUST_ANYTHING_UNIT_{name}")).is_ok_and(|v| v == "original")
}

/// The leading words of the command, skipping the flags that may come first.
///
/// A flag this does not know before the command means the command cannot be
/// identified safely, so nothing is routed and the original answers.
fn command_words(args: &[OsString]) -> Vec<String> {
    let mut words = Vec::new();
    let mut index = 0;

    while index < args.len() {
        let arg = args[index].to_string_lossy();

        if arg == "--" {
            break;
        }

        if let Some(flag) = arg.strip_prefix('-') {
            if flag.is_empty() {
                break;
            }

            let takes_value = VALUE_FLAGS.contains(&arg.as_ref());
            let joined = arg.split_once('=').is_some();
            if !takes_value && !joined && !arg.starts_with("--") && arg.len() > 2 {
                // A short flag cluster such as `-oc`: too unusual to guess.
                return Vec::new();
            }
            if !takes_value && !joined && !VALUE_FLAGS.iter().any(|f| arg.starts_with(f)) {
                return Vec::new();
            }

            index += if takes_value && !joined { 2 } else { 1 };
            continue;
        }

        words.push(arg.into_owned());
        index += 1;
    }

    words
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(args: &[&str]) -> Vec<String> {
        command_words(&args.iter().map(OsString::from).collect::<Vec<_>>())
    }

    #[test]
    fn a_wired_command_routes_to_its_unit() {
        let args: Vec<OsString> = ["generate", "private-key"]
            .iter()
            .map(OsString::from)
            .collect();
        let unit = route(&args).expect("generate private-key is wired");
        assert_eq!(unit.name, "generate_private_key");
        assert_eq!(unit.path, ["generate", "private-key"]);
        assert!(route(&[OsString::from("generate")]).is_none());

        let args: Vec<OsString> = ["check", "policy", "some.hujson"]
            .iter()
            .map(OsString::from)
            .collect();
        let unit = route(&args).expect("check policy is wired");
        assert_eq!(unit.name, "check_policy");
        assert!(route(&[OsString::from("check")]).is_none());
    }

    #[test]
    fn plain_command() {
        assert_eq!(words(&["version"]), ["version"]);
        assert_eq!(words(&["check", "config"]), ["check", "config"]);
        assert_eq!(words(&[]), Vec::<String>::new());
    }

    #[test]
    fn flags_before_the_command() {
        assert_eq!(words(&["-c", "config.yaml", "serve"]), ["serve"]);
        assert_eq!(words(&["--config=config.yaml", "serve"]), ["serve"]);
        assert_eq!(words(&["-o", "json", "nodes", "list"]), ["nodes", "list"]);
    }

    #[test]
    fn an_unknown_flag_stops_identification() {
        assert_eq!(words(&["--nope", "version"]), Vec::<String>::new());
    }

    #[test]
    fn double_dash_ends_the_command() {
        assert_eq!(words(&["--", "version"]), Vec::<String>::new());
    }
}
