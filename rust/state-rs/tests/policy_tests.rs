//! The policy's `tests` and `sshTests` blocks: the accept/refuse and failure
//! text of `PolicyManager::new`, `RunTests`, `RunSSHTests` and `SetPolicy` here
//! and in the original, over the captured policies.
//!
//! `rust/harness/goread/cmd/huscan -tests` builds the original's
//! `PolicyManager` from each capture's `input.full_policy` and `topology`,
//! then asks `RunTests`, `RunSSHTests` and `SetPolicy`, printing each answer
//! with its error text (init failures are compared as `init err` only, because
//! the original's validation sentences are not reproduced). This test runs the
//! same calls through `state_rs::policy::manager` over the 72 captures of
//! `policytest_results/` and the 53 of `sshtest_results/`, and compares the
//! dumps byte for byte.
//!
//! A capture's own `error` flag is not the oracle: it says what the hosted
//! control plane did, while the dump says what the original's `PolicyManager`
//! does with the same policy and topology.
//!
//! The unit tests below the oracle cover behaviours no capture reaches or
//! renders as text: `SetPolicy` leaving the live state untouched on failure,
//! both test blocks aggregated with Go's `multierr` wording, the 100-line and
//! 256-byte failure caps, and direct calls to the pure evaluation functions.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::Value as Json;
use state_rs::policy::compile::{Node, User};
use state_rs::policy::manager::PolicyManager;
use state_rs::policy::types;
use state_rs::policy::{sshtest, test};

/// The variable that names a `huscan` binary to use instead of building one.
const HUSCAN_BIN: &str = "HEADSCALE_TEST_HUSCAN";

/// Every `*.hujson` of a directory tree, sorted.
fn captures(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    walk(dir, &mut files);
    files.sort();
    files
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

/// The original's dumps, one per file, in the order the files were named.
fn the_original(files: &[PathBuf]) -> Vec<String> {
    let output = Command::new(huscan_binary())
        .arg("-tests")
        .args(files)
        .output()
        .expect("huscan to run");

    assert!(
        output.status.success(),
        "huscan -tests: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );

    let stdout = String::from_utf8(output.stdout).expect("huscan to print UTF-8");
    let mut dumps: Vec<String> = Vec::new();

    for line in stdout.lines() {
        if line.starts_with("--- ") {
            dumps.push(String::new());

            continue;
        }

        if let Some(dump) = dumps.last_mut() {
            dump.push_str(line);
            dump.push('\n');
        }
    }

    assert_eq!(
        dumps.len(),
        files.len(),
        "one dump per capture: {} dumps, {} files",
        dumps.len(),
        files.len()
    );

    dumps
}

/// Reports the first line that differs, with the lines around it.
fn compare(path: &Path, theirs: &str, ours: &str) {
    if theirs == ours {
        return;
    }

    let their_lines: Vec<&str> = theirs.lines().collect();
    let our_lines: Vec<&str> = ours.lines().collect();
    let mut first = 0;

    while first < their_lines.len()
        && first < our_lines.len()
        && their_lines[first] == our_lines[first]
    {
        first += 1;
    }

    let from = first.saturating_sub(2);
    let mut report = String::new();

    for line in from..their_lines.len().max(our_lines.len()) {
        let theirs = their_lines.get(line).unwrap_or(&"<no line>");
        let ours = our_lines.get(line).unwrap_or(&"<no line>");

        if theirs != ours {
            let _ = writeln!(
                report,
                "line {}:\n  original: {theirs}\n  ported:   {ours}",
                line + 1
            );
        }
    }

    panic!(
        "{}: the policy test dump differs from the original's, from line {}\n{report}",
        path.display(),
        first + 1
    );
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

/// One node of a capture's topology, the fields the test pass reads.
#[derive(Clone, Default, Deserialize)]
struct TopologyNode {
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    ipv4: String,
    #[serde(default)]
    ipv6: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    user: String,
    #[serde(default)]
    routable_ips: Vec<String>,
    #[serde(default)]
    approved_routes: Vec<String>,
}

#[derive(Clone, Default, Deserialize)]
struct CaptureTopology {
    #[serde(default)]
    nodes: BTreeMap<String, TopologyNode>,
}

/// The fixed users the original's `buildGrantsNodesFromCapture` callers use.
fn test_users() -> Vec<User> {
    vec![
        User {
            id: 1,
            name: String::from("odin"),
            email: String::from("odin@example.com"),
            provider_identifier: None,
        },
        User {
            id: 2,
            name: String::from("thor"),
            email: String::from("thor@example.org"),
            provider_identifier: None,
        },
        User {
            id: 3,
            name: String::from("freya"),
            email: String::from("freya@example.com"),
            provider_identifier: None,
        },
    ]
}

/// The capture's topology as nodes, in sorted map-key order so both sides
/// agree: IDs are assigned by that order. `Hostname` is `GivenName`, and only
/// an untagged node whose named user exists is bound to that user, as
/// `buildGrantsNodesFromCapture` builds them.
fn test_nodes(topology: &CaptureTopology, users: &[User]) -> Result<Vec<Node>, String> {
    let mut nodes = Vec::with_capacity(topology.nodes.len());

    for (index, (name, def)) in topology.nodes.iter().enumerate() {
        let ipv4: IpAddr = def
            .ipv4
            .parse()
            .map_err(|_| format!("{name}: ipv4 {:?}: invalid IP address", def.ipv4))?;
        let ipv6: IpAddr = def
            .ipv6
            .parse()
            .map_err(|_| format!("{name}: ipv6 {:?}: invalid IP address", def.ipv6))?;

        let parse_routes = |routes: &[String], kind: &str| -> Result<Vec<types::Prefix>, String> {
            routes
                .iter()
                .map(|route| {
                    types::parse_prefix(route)
                        .map_err(|error| format!("{name}: {kind} route {route:?}: {error}"))
                })
                .collect()
        };

        let announced_routes = parse_routes(&def.routable_ips, "routable")?;
        let approved_routes = parse_routes(&def.approved_routes, "approved")?;

        let user_id = if def.tags.is_empty() && !def.user.is_empty() {
            users
                .iter()
                .find(|user| user.name == def.user)
                .map(|user| user.id)
        } else {
            None
        };

        let id = i64::try_from(index + 1).map_err(|_| String::from("too many nodes"))?;

        nodes.push(Node {
            id,
            given_name: def.hostname.clone(),
            ipv4: Some(ipv4),
            ipv6: Some(ipv6),
            tags: def.tags.clone(),
            user_id,
            approved_routes,
            announced_routes,
            approved: false,
        });
    }

    Ok(nodes)
}

fn bool_bit(value: bool) -> &'static str {
    if value { "1" } else { "0" }
}

/// The dump of one capture: `init ok|err`, then the three manager answers.
fn run_capture(capture: &[u8]) -> String {
    let text = match policy_text(capture) {
        Ok(text) => text,
        Err(error) => return format!("err {error}\n"),
    };

    let standard = match state_rs::policy::hujson::standardize(capture) {
        Ok(standard) => standard,
        Err(error) => return format!("err capture: {error}\n"),
    };
    let json: Json = match serde_json::from_slice(&standard) {
        Ok(json) => json,
        Err(error) => return format!("err capture: {error}\n"),
    };
    let topology: CaptureTopology = match json.get("topology") {
        Some(value) if !value.is_null() => match serde_json::from_value(value.clone()) {
            Ok(topology) => topology,
            Err(error) => return format!("err capture: {error}\n"),
        },
        _ => CaptureTopology::default(),
    };

    let users = test_users();
    let nodes = match test_nodes(&topology, &users) {
        Ok(nodes) => nodes,
        Err(error) => return format!("err {error}\n"),
    };

    let Ok(manager) = PolicyManager::new(&text, users, nodes) else {
        return String::from("init err\n");
    };

    let mut out = String::from("init ok\n");

    match manager.run_tests() {
        Ok(()) => out.push_str("run_tests ok\n"),
        Err(error) => {
            let _ = writeln!(out, "run_tests err\n{error}");
        }
    }

    match manager.run_ssh_tests() {
        Ok(()) => out.push_str("run_ssh_tests ok\n"),
        Err(error) => {
            let _ = writeln!(out, "run_ssh_tests err\n{error}");
        }
    }

    match manager.set_policy(&text) {
        Ok(changed) => {
            let _ = writeln!(out, "set_policy ok {}", bool_bit(changed));
        }
        Err(error) => {
            let _ = writeln!(out, "set_policy err\n{error}");
        }
    }

    out
}

/// The 72 `policytest_results` and 53 `sshtest_results` captures replayed
/// through the original's manager and this port's, byte for byte.
#[test]
fn the_captured_policy_tests_match_the_original() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("hscontrol/policy/v2/testdata");
    let policy_dir = root.join("policytest_results");
    let ssh_dir = root.join("sshtest_results");

    if !policy_dir.is_dir() || !ssh_dir.is_dir() {
        eprintln!(
            "skipped: {} or {} is not here, so the policy tests cannot be compared",
            policy_dir.display(),
            ssh_dir.display()
        );

        return;
    }

    let policy_files = captures(&policy_dir);
    let ssh_files = captures(&ssh_dir);

    assert_eq!(
        policy_files.len(),
        72,
        "the policytest corpus should hold 72 captures"
    );
    assert_eq!(
        ssh_files.len(),
        53,
        "the sshtest corpus should hold 53 captures"
    );

    let mut files = policy_files;
    files.extend(ssh_files);

    let answers = the_original(&files);
    let mut init_ok = 0;
    let mut init_err = 0;
    let mut run_tests_ok = 0;
    let mut run_tests_err = 0;
    let mut run_ssh_tests_ok = 0;
    let mut run_ssh_tests_err = 0;
    let mut set_policy_ok = 0;
    let mut set_policy_err = 0;

    for (path, theirs) in files.iter().zip(&answers) {
        let capture = std::fs::read(path)
            .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
        let ours = run_capture(&capture);

        compare(path, theirs, &ours);

        if ours.starts_with("init ok\n") {
            init_ok += 1;

            if ours.contains("run_tests ok\n") {
                run_tests_ok += 1;
            }
            if ours.contains("run_tests err\n") {
                run_tests_err += 1;
            }
            if ours.contains("run_ssh_tests ok\n") {
                run_ssh_tests_ok += 1;
            }
            if ours.contains("run_ssh_tests err\n") {
                run_ssh_tests_err += 1;
            }
            if ours.contains("set_policy ok ") {
                set_policy_ok += 1;
            }
            if ours.contains("set_policy err\n") {
                set_policy_err += 1;
            }
        } else {
            init_err += 1;
        }
    }

    eprintln!(
        "policy tests: {init_ok} init ok, {init_err} init err; {run_tests_ok} run_tests ok, \
         {run_tests_err} run_tests err; {run_ssh_tests_ok} run_ssh_tests ok, \
         {run_ssh_tests_err} run_ssh_tests err; {set_policy_ok} set_policy ok, \
         {set_policy_err} set_policy err"
    );

    assert_eq!(init_ok + init_err, 125);
    assert!(init_ok > 0, "no capture initialized");
    assert!(init_err > 0, "no capture was refused at init");
    assert!(run_tests_ok > 0, "no capture passed its ACL tests");
    assert!(run_tests_err > 0, "no capture failed its ACL tests");
    assert!(run_ssh_tests_ok > 0, "no capture passed its SSH tests");
    assert!(run_ssh_tests_err > 0, "no capture failed its SSH tests");
    assert!(set_policy_ok > 0, "no capture had a successful SetPolicy");
    assert!(set_policy_err > 0, "no capture had a refused SetPolicy");
}

/// The users and nodes the unit tests below share: one tagged server and one
/// untagged node owned by `odin` whose addresses a user-shaped source resolves.
fn test_fixture() -> (Vec<User>, Vec<Node>) {
    let users = test_users();
    let nodes = vec![
        Node {
            id: 1,
            given_name: String::from("server"),
            ipv4: Some("100.64.0.1".parse().expect("ipv4")),
            ipv6: Some("fd7a:115c:a1e0::1".parse().expect("ipv6")),
            tags: vec![String::from("tag:server")],
            user_id: None,
            approved_routes: Vec::new(),
            announced_routes: Vec::new(),
            approved: false,
        },
        Node {
            id: 2,
            given_name: String::from("laptop"),
            ipv4: Some("100.64.0.2".parse().expect("ipv4")),
            ipv6: Some("fd7a:115c:a1e0::2".parse().expect("ipv6")),
            tags: Vec::new(),
            user_id: Some(1),
            approved_routes: Vec::new(),
            announced_routes: Vec::new(),
            approved: false,
        },
    ];

    (users, nodes)
}

#[test]
fn pure_evaluation_and_rendering_helpers() {
    let (users, nodes) = test_fixture();
    let text = br#"{"acls":[{"action":"accept","src":["odin@example.com"],"dst":["tag:server:22"]}],"tagOwners":{"tag:server":["odin@example.com"]},"tests":[{"src":"odin@example.com","accept":["tag:server:22"]}],"ssh":[{"action":"accept","src":["odin@example.com"],"dst":["tag:server"],"users":["root"]}],"sshTests":[{"src":"odin@example.com","dst":["tag:server"],"accept":["root"]}]}"#;
    let policy = types::decode(text).expect("the test policy decodes");
    let filter = state_rs::policy::compile::compile_filter_rules(&policy, &users, &nodes);
    let results = test::run_policy_tests(&policy, &filter, &users, &nodes);
    assert!(results.all_passed);
    assert_eq!(results.errors(), "");

    let ssh = sshtest::run_ssh_policy_tests(&policy, &users, &nodes);
    assert!(ssh.all_passed);
    assert_eq!(ssh.errors(), "");
}

#[test]
fn failure_rendering_is_capped_and_exact() {
    let (users, nodes) = test_fixture();

    let mut tests = String::from(
        "{\"acls\":[],\"tagOwners\":{\"tag:server\":[\"odin@example.com\"]},\"tests\":[",
    );
    for index in 0..101 {
        if index > 0 {
            tests.push(',');
        }
        let _ = write!(
            tests,
            "{{\"src\":\"odin@example.com\",\"accept\":[\"tag:server:22\"]}}"
        );
    }
    tests.push_str("]}");

    let policy = types::decode(tests.as_bytes()).expect("the many-tests policy decodes");
    let filter = state_rs::policy::compile::compile_filter_rules(&policy, &users, &nodes);
    let results = test::run_policy_tests(&policy, &filter, &users, &nodes);
    assert!(!results.all_passed);

    let rendered = results.errors();
    let lines: Vec<&str> = rendered.lines().collect();
    assert_eq!(lines.len(), 101);
    assert_eq!(
        lines[0],
        "odin@example.com -> tag:server:22: expected ALLOWED, got DENIED"
    );
    assert_eq!(lines[100], "... and 1 more");

    // A label past 256 bytes is clipped before `...`.
    let long = format!("{}b", "a".repeat(300));
    let policy = types::decode(
        format!(
            "{{\"acls\":[],\"hosts\":{{\"{long}\":\"100.64.0.1\"}},\"tests\":[{{\"src\":\"odin@example.com\",\"accept\":[\"{long}:22\"]}}]}}"
        )
        .as_bytes(),
    )
    .expect("the long-label policy decodes");
    let filter = state_rs::policy::compile::compile_filter_rules(&policy, &users, &nodes);
    let rendered = test::run_policy_tests(&policy, &filter, &users, &nodes).errors();
    let clipped = format!("{}...", "a".repeat(256));
    assert!(rendered.contains(&clipped), "{rendered}");
}

#[test]
fn set_policy_refuses_failing_tests_without_changing_live_state() {
    let (users, nodes) = test_fixture();

    let good = br#"{"acls":[{"action":"accept","src":["odin@example.com"],"dst":["tag:server:22"]}],"tagOwners":{"tag:server":["odin@example.com"]},"tests":[{"src":"odin@example.com","accept":["tag:server:22"]}]}"#;
    let manager = PolicyManager::new(good, users, nodes).expect("the good policy loads");
    let before = manager.filter().0;

    let bad = br#"{"acls":[],"tagOwners":{"tag:server":["odin@example.com"]},"tests":[{"src":"odin@example.com","accept":["tag:server:22"]}],"sshTests":[{"src":"odin@example.com","dst":["tag:server"],"accept":["root"]}]}"#;
    let error = manager
        .set_policy(bad)
        .expect_err("the failing tests refuse the write");
    assert!(
        error.starts_with("multiple errors:\n\ttest(s) failed:\n"),
        "{error}"
    );
    assert!(
        error.contains("odin@example.com -> tag:server:22: expected ALLOWED, got DENIED"),
        "{error}"
    );
    assert!(
        error.contains("odin@example.com/root -> tag:server: expected ALLOWED, got DENIED"),
        "{error}"
    );
    assert_eq!(manager.filter().0, before);
    assert!(manager.run_tests().is_ok());
    assert!(manager.run_ssh_tests().is_ok());
}

#[test]
fn boot_does_not_fail_on_failing_tests() {
    let (users, nodes) = test_fixture();

    let bad = br#"{"acls":[],"tagOwners":{"tag:server":["odin@example.com"]},"tests":[{"src":"odin@example.com","accept":["tag:server:22"]}]}"#;
    let manager = PolicyManager::new(bad, users, nodes).expect("boot warns, does not fail");
    let error = manager.run_tests().expect_err("the stored test fails");
    assert_eq!(
        error,
        "test(s) failed:\nodin@example.com -> tag:server:22: expected ALLOWED, got DENIED"
    );
}
