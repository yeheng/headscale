//! The CLI cases: `rust/app-cases/cli/` against the binary in this crate.
//!
//! The cases are trycmd-style files that `rust/harness/record-cli.py` wrote from the original's
//! own output: `<case>.toml` holds the arguments and the exit code, `<case>.stdout` and
//! `<case>.stderr` hold what the original printed.
//!
//! The CLI renders times relative to now ("3h ago", "in 355282d") and prints the secrets it has
//! just made, so both sides go through the same normalizer before they are compared: a relative
//! time, an absolute time and a fresh key become `[..]`. The rules are the ones in
//! `rust/harness/record-cli.py` (`NORMALIZERS`).
//!
//! The cases that talk to a server need one. The test starts it with
//! `HEADSCALE_TEST_SERVER` (a command that serves the seed), and skips those cases when there is
//! none, so a checkout without the Go binary still runs the local ones.

use std::path::{Path, PathBuf};
use std::process::{Child, Command};

/// The rules, the same as `rust/harness/record-cli.py`.
fn normalize(text: &str) -> String {
    let mut out = text.to_string();

    let rules: [(&str, &str); 10] = [
        (
            r"\b\d+(?:\.\d+)?(?:ns|µs|us|ms|s|m|h|d|w|y) ago\b",
            "[..] ago",
        ),
        (
            r"\bin \d+(?:\.\d+)?(?:ns|µs|us|ms|s|m|h|d|w|y)\b",
            "in [..]",
        ),
        (r"\b\d{4}-\d{2}-\d{2} \d{2}:\d{2}(?::\d{2})? UTC\b", "[..]"),
        (
            r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})\b",
            "[..]",
        ),
        (r"\bprivkey:[0-9a-f]{64}\b", "privkey:[..]"),
        (r"\bhskey-[a-z]+-[0-9a-f]{12}-[0-9a-f]{64}\b", "[..]"),
        (r"\bnodekey:[0-9a-f]{64}\b", "nodekey:[..]"),
        (r"\bdiscokey:[0-9a-f]{64}\b", "discokey:[..]"),
        // a path in a temporary directory: it differs on every run
        (r#"(?:/private)?/var/folders/[^\s"]*"#, "[..]"),
        (r#"/tmp/[^\s"]*"#, "[..]"),
    ];

    for (pattern, replacement) in rules {
        let re = regex::Regex::new(pattern).expect("the pattern compiles");
        out = re.replace_all(&out, replacement).into_owned();
    }

    out
}

/// A case: the arguments, the exit code and the expected output.
struct Case {
    name: String,
    args: Vec<String>,
    code: i32,
    stdout: String,
    stderr: String,
    needs_server: bool,
}

/// The cases that talk to a server; they are the ones whose command talks to it.
fn needs_server(args: &[String]) -> bool {
    const SERVER_COMMANDS: [&[&str]; 9] = [
        &["nodes"],
        &["users"],
        &["auth", "keys"],
        &["api", "keys"],
        &["api", "oauth-clients"],
        &["policy"],
        &["debug", "health"],
        &["api", "whoami"],
        &["api"],
    ];

    SERVER_COMMANDS.iter().any(|prefix| {
        args.len() >= prefix.len()
            && args[..prefix.len()]
                .iter()
                .zip(prefix.iter())
                .all(|(got, want)| got == want)
    })
}

/// Reads one case file set.
fn read_case(dir: &Path, name: &str) -> Case {
    let toml = std::fs::read_to_string(dir.join(format!("{name}.toml")))
        .unwrap_or_else(|e| panic!("reading {name}.toml: {e}"));

    let mut args = Vec::new();
    let mut code = 0;
    let mut in_args = false;

    for line in toml.lines() {
        let line = line.trim();
        if line == "[args]" {
            in_args = true;
            continue;
        }
        if line.starts_with('[') {
            in_args = false;
            continue;
        }
        if line.is_empty() {
            continue;
        }
        if in_args {
            let word = line.trim_matches('"');
            args.push(word.to_string());
        } else if let Some(value) = line.strip_prefix("code = ") {
            code = value.trim().parse().expect("the exit code is a number");
        }
    }

    let stdout = std::fs::read_to_string(dir.join(format!("{name}.stdout"))).unwrap_or_default();
    let stderr = std::fs::read_to_string(dir.join(format!("{name}.stderr"))).unwrap_or_default();

    Case {
        name: name.to_string(),
        needs_server: needs_server(&args),
        args,
        code,
        stdout,
        stderr,
    }
}

/// The directory the cases live in.
fn cases_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../app-cases/cli")
}

/// The server the cases that need one talk to: `HEADSCALE_TEST_SERVER` is a command line.
fn server_command() -> Option<Vec<String>> {
    let value = std::env::var("HEADSCALE_TEST_SERVER").ok()?;
    let mut words = value
        .split_whitespace()
        .map(str::to_string)
        .collect::<Vec<_>>();
    if words.is_empty() {
        return None;
    }
    words.remove(0);
    Some(words)
}

/// The server the CLI cases talk to: its process and the socket it answers on.
struct Server {
    child: Child,
    socket: PathBuf,
}

/// Starts the server, if there is one, and waits for its socket.
fn start_server() -> Option<Server> {
    let words = server_command()?;
    let program = resolve(&words[0]);
    let mut command = Command::new(&program);
    // The other words may be paths too (the original's binary), and the
    // server runs in another directory.
    let args: Vec<PathBuf> = words[1..]
        .iter()
        .map(|word| {
            if word.contains('/') && !Path::new(word).is_absolute() {
                resolve(word)
            } else {
                PathBuf::from(word)
            }
        })
        .collect();
    command.args(&args);

    // The server and the commands share one directory: the socket and the
    // database live there.
    let work = std::env::temp_dir().join(format!("headscale-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).expect("the work directory");
    command.current_dir(&work);
    command.stdout(std::process::Stdio::null());
    command.stderr(std::process::Stdio::null());

    let mut child = command.spawn().ok()?;
    let socket = work.join("headscale.sock");

    for _ in 0..120 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }

    if !socket.exists() {
        let _ = child.kill();
        return None;
    }

    Some(Server { child, socket })
}

/// A relative program path is taken from the crate's directory, so the server
/// command can be written relative to the repository. The result is always
/// absolute: the server runs in another directory.
fn resolve(program: &str) -> PathBuf {
    let path = Path::new(program);
    if path.is_absolute() {
        return path.to_path_buf();
    }

    // The crate's directory is `<repo>/rust/app`, so `../harness/...` reaches
    // `<repo>/rust/harness/...`.
    let candidate = Path::new(env!("CARGO_MANIFEST_DIR")).join(program);
    if candidate.exists() {
        return candidate;
    }

    path.to_path_buf()
}

#[test]
fn the_cli_cases_hold() {
    let dir = cases_dir();
    if !dir.exists() {
        eprintln!("no CLI cases at {}", dir.display());
        return;
    }

    let mut server = start_server();
    let mut checked = 0;
    let mut skipped = Vec::new();
    let mut failures = Vec::new();

    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .expect("the cases directory")
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            if path.extension()? == "toml" {
                Some(path.file_stem()?.to_string_lossy().into_owned())
            } else {
                None
            }
        })
        .collect();
    names.sort();

    for name in &names {
        let case = read_case(&dir, name);

        if case.needs_server && server.is_none() {
            skipped.push(case.name.clone());
            continue;
        }

        let mut command = Command::new(env!("CARGO_BIN_EXE_headscale"));
        // The cases directory is the working directory, so a case may name a
        // fixture beside it as `ok.hujson`.
        command.current_dir(&dir);
        command.args(&case.args);
        if let Some(server) = server.as_ref() {
            // The commands find the server the way an operator does: through
            // the socket it listens on.
            command.env("HEADSCALE_UNIX_SOCKET", &server.socket);
        }
        let output = command
            .output()
            .unwrap_or_else(|e| panic!("running the binary for {}: {e}", case.name));

        let got_code = output.status.code().unwrap_or(-1);
        let got_stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let got_stderr = String::from_utf8_lossy(&output.stderr).into_owned();

        if got_code != case.code {
            failures.push(format!(
                "{}: exit {got_code}, expected {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
                case.name, case.code, got_stdout, got_stderr
            ));
            continue;
        }

        if normalize(&got_stdout) != normalize(&case.stdout) {
            failures.push(format!(
                "{}: stdout differs\n--- expected ---\n{}\n--- got ---\n{}",
                case.name,
                normalize(&case.stdout),
                normalize(&got_stdout)
            ));
            continue;
        }

        if normalize(&got_stderr) != normalize(&case.stderr) {
            failures.push(format!(
                "{}: stderr differs\n--- expected ---\n{}\n--- got ---\n{}",
                case.name,
                normalize(&case.stderr),
                normalize(&got_stderr)
            ));
            continue;
        }

        checked += 1;
    }

    if let Some(mut server) = server.take() {
        let _ = server.child.kill();
        let _ = server.child.wait();
        let _ = std::fs::remove_dir_all(server.socket.parent().unwrap_or(&server.socket));
    }

    if !skipped.is_empty() {
        eprintln!(
            "skipped {} cases that need a server (set HEADSCALE_TEST_SERVER): {}",
            skipped.len(),
            skipped.join(", ")
        );
    }

    assert!(
        failures.is_empty(),
        "{} of {} CLI cases failed:\n{}",
        failures.len(),
        checked + failures.len(),
        failures.join("\n\n")
    );
    assert!(checked > 0, "no CLI case ran");
}
