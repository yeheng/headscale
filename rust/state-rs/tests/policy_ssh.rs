//! The SSH policy: compiled here and by the original, on the captured
//! `ssh_results/` policies.
//!
//! `rust/harness/goread/cmd/huscan -ssh` runs the original's
//! `NewPolicyManager` and asks `SSHPolicy("https://unused", node.View())` for
//! every node of the capture's topology. This test decodes, validates and
//! compiles the same policy with `state_rs::policy::{types,validate,ssh}` and
//! dumps the same text; the dumps are compared byte for byte on the policies
//! the original accepts and the refusal decision on the rest. The 147 root
//! captures plus the 8 in `forwarding/` give 91 byte-equal compiles (1,339
//! nodes) and 64 refusals both sides agree on.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use serde_json::Value as Json;
use state_rs::policy::compile::{Node, User};
use state_rs::policy::types::{self, Prefix};
use state_rs::policy::{ssh, validate};

/// The variable that names a `huscan` binary to use instead of building one.
const HUSCAN_BIN: &str = "HEADSCALE_TEST_HUSCAN";

/// Every `*.hujson` of a directory, sorted, plus its `forwarding/` subdirectory.
fn captures(dir: &Path) -> Option<Vec<PathBuf>> {
    let dir = dir.to_path_buf();

    if !dir.is_dir() {
        eprintln!(
            "skipped: {} is not here, so the SSH policies cannot be compiled",
            dir.display()
        );

        return None;
    }

    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("the captures to be listed")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| {
            path.is_file()
                && path
                    .extension()
                    .is_some_and(|extension| extension == "hujson")
        })
        .collect();
    files.sort();

    let forwarding = dir.join("forwarding");

    if forwarding.is_dir() {
        let mut more: Vec<PathBuf> = std::fs::read_dir(&forwarding)
            .expect("the forwarding captures to be listed")
            .map(|entry| entry.expect("a directory entry").path())
            .filter(|path| {
                path.is_file()
                    && path
                        .extension()
                        .is_some_and(|extension| extension == "hujson")
            })
            .collect();
        more.sort();
        files.extend(more);
    }

    assert!(!files.is_empty(), "{} holds no capture", dir.display());

    Some(files)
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
        .arg("-ssh")
        .args(files)
        .output()
        .expect("huscan to run");

    assert!(
        output.status.success(),
        "huscan -ssh: {}",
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
        "one dump per file: {}",
        stdout.chars().take(200).collect::<String>()
    );

    dumps
}

/// The policy of a capture: `input.full_policy`, a string in some captures and a
/// JSON value in others.
fn policy_text(capture: &[u8]) -> Result<Vec<u8>, String> {
    let standard = state_rs::policy::hujson::standardize(capture)
        .map_err(|error| format!("capture: {error}"))?;
    let json: Json =
        serde_json::from_slice(&standard).map_err(|error| format!("capture: {error}"))?;

    match &json["input"]["full_policy"] {
        Json::String(text) => Ok(text.clone().into_bytes()),
        Json::Null => Err(String::from("capture holds no input.full_policy")),
        value => serde_json::to_vec(value).map_err(|error| format!("capture: {error}")),
    }
}

/// A node of a capture's topology, the fields the compile reads.
#[derive(Debug, serde::Deserialize)]
struct TopologyNode {
    ipv4: String,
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

/// The users of every ACL capture (`setupACLCompatUsers`).
fn users() -> Vec<User> {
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

fn prefixes(routes: &[String]) -> Vec<Prefix> {
    routes
        .iter()
        .map(|route| {
            types::parse_prefix(route).unwrap_or_else(|error| panic!("route {route}: {error}"))
        })
        .collect()
}

/// The capture's topology as nodes, in name order — the order `huscan` builds
/// them in, with the same node IDs (the sorted index plus one).
fn nodes(topology: &BTreeMap<String, TopologyNode>) -> Vec<Node> {
    let users = users();
    let mut nodes = Vec::with_capacity(topology.len());

    for (index, (name, definition)) in topology.iter().enumerate() {
        let ipv4 = definition
            .ipv4
            .parse()
            .unwrap_or_else(|error| panic!("{name}: ipv4: {error}"));
        let ipv6 = definition
            .ipv6
            .parse()
            .unwrap_or_else(|error| panic!("{name}: ipv6: {error}"));

        let user_id = definition.tags.is_empty().then(|| {
            users
                .iter()
                .find(|user| user.name == definition.user)
                .unwrap_or(&users[0])
                .id
        });

        nodes.push(Node {
            id: i64::try_from(index + 1).expect("a capture has a handful of nodes"),
            given_name: name.clone(),
            ipv4: Some(ipv4),
            ipv6: Some(ipv6),
            tags: definition.tags.clone(),
            user_id,
            approved_routes: prefixes(&definition.approved_routes),
            announced_routes: prefixes(&definition.routable_ips),
            approved: false,
        });
    }

    nodes
}

/// The dump, as `huscan -ssh` prints it.
fn dump(test_id: &str, policy: &structs::Compiled, nodes: &[Node]) -> String {
    use std::fmt::Write;

    let mut out = String::new();
    let _ = writeln!(out, "test {test_id}");

    for node in nodes {
        let ssh_policy = ssh::ssh_policy_for_node(policy, node);
        let rules = ssh_policy.rules.as_deref().unwrap_or(&[]);
        let _ = writeln!(out, "node {} {}", node.given_name, rules.len());

        for (index, rule) in rules.iter().enumerate() {
            let _ = writeln!(out, "rule {index}");

            let principals = rule.principals.as_deref().unwrap_or(&[]);
            let _ = writeln!(out, "principals {}", principals.len());
            for principal in principals {
                let _ = writeln!(out, "principal {}", principal.node_ip);
            }

            let ssh_users = rule.ssh_users.as_ref();
            let ssh_users_len = ssh_users.map_or(0, BTreeMap::len);
            let _ = writeln!(out, "sshUsers {ssh_users_len}");
            if let Some(ssh_users) = ssh_users {
                for (key, value) in ssh_users {
                    let _ = writeln!(out, "sshUser {key}|{value}");
                }
            }

            let action = rule.action.as_ref();
            let reject = action.is_some_and(|action| action.reject);
            let accept = action.is_some_and(|action| action.accept);
            let session = action
                .and_then(|action| action.session_duration)
                .unwrap_or(0);
            let agent = action.is_some_and(|action| action.allow_agent_forwarding);
            let hold = action.map_or("", |action| action.hold_and_delegate.as_str());
            let local = action.is_some_and(|action| action.allow_local_port_forwarding);
            let remote = action.is_some_and(|action| action.allow_remote_port_forwarding);
            let message = action.map_or("", |action| action.message.as_str());
            let recorders = action
                .and_then(|action| action.recorders.as_ref())
                .map_or(0, Vec::len);
            let on_recording = action.is_some_and(|action| action.on_recording_failure.is_some());

            let _ = writeln!(
                out,
                "action reject={reject} accept={accept} sessionDuration={session} \
                 allowAgentForwarding={agent} holdAndDelegate={hold} \
                 allowLocalPortForwarding={local} allowRemotePortForwarding={remote} \
                 message={message} recorders={recorders} onRecordingFailure={on_recording}"
            );

            let accept_env = rule.accept_env.as_deref().unwrap_or(&[]);
            let _ = writeln!(out, "acceptEnv {}", accept_env.len());
            for env in accept_env {
                let _ = writeln!(out, "env {env}");
            }
        }
    }

    out
}

mod structs {
    pub type Compiled = [state_rs::policy::ssh::CompiledSshRule];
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
            use std::fmt::Write;

            let _ = write!(
                report,
                "line {}:\n  original: {theirs}\n  ported:   {ours}\n",
                line + 1
            );
        }
    }

    panic!(
        "{}: the SSH policy differs from the original's, from line {}\n{report}",
        path.display(),
        first + 1
    );
}

#[test]
fn the_captured_ssh_policies_compile_to_what_the_original_compiles() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("hscontrol/policy/v2/testdata/ssh_results");

    let Some(files) = captures(&dir) else {
        return;
    };

    let answers = the_original(&files);
    let mut compared = 0;
    let mut nodes_compared = 0;
    let mut refused = 0;

    for (path, answer) in files.iter().zip(&answers) {
        let capture = std::fs::read(path)
            .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
        let standard = state_rs::policy::hujson::standardize(&capture)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let json: Json = serde_json::from_slice(&standard)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let text =
            policy_text(&capture).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let topology: BTreeMap<String, TopologyNode> =
            serde_json::from_value(json["topology"]["nodes"].clone())
                .unwrap_or_else(|error| panic!("{}: topology: {error}", path.display()));
        let users = users();
        let nodes = nodes(&topology);
        let test_id = json["test_id"].as_str().unwrap_or_default();

        let ours = types::decode(&text)
            .map_err(|error| format!("decode: {error}"))
            .and_then(|policy| {
                validate::validate(&policy).map_err(|errors| {
                    format!(
                        "validate: {}",
                        errors
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join("; ")
                    )
                })?;
                ssh::compile_ssh_rules("https://unused", &policy, &users, &nodes)
                    .map_err(|error| format!("compile: {error}"))
            });

        let theirs_refused = answer.starts_with("err ");

        match (ours, theirs_refused) {
            (Ok(compiled), false) => {
                let ours = dump(test_id, &compiled, &nodes);
                compare(path, answer, &ours);
                compared += 1;
                nodes_compared += nodes.len();
            }
            (Err(_), true) => {
                refused += 1;
            }
            (Ok(_), true) => panic!(
                "{}: the original refused a policy this port accepts: {}",
                path.display(),
                answer.trim_end()
            ),
            (Err(error), false) => panic!(
                "{}: the original compiles a policy this port refuses: {error}",
                path.display()
            ),
        }
    }

    eprintln!(
        "{compared} SSH policies compiled and compared byte for byte, \
         {nodes_compared} nodes, {refused} refused by both"
    );
    assert_eq!(compared + refused, files.len());
}

#[test]
fn ssh_compilation_skips_empty_sources_before_checking_the_action() {
    let users = users();
    let node = Node {
        id: 1,
        given_name: String::from("node"),
        ipv4: Some("100.64.0.1".parse().expect("an ipv4 address")),
        ipv6: Some("fd7a:115c:a1e0::1".parse().expect("an ipv6 address")),
        tags: Vec::new(),
        user_id: Some(2),
        approved_routes: Vec::new(),
        announced_routes: Vec::new(),
        approved: false,
    };
    let nodes = vec![node];

    // The source resolves to no node, so the rule is left out before the
    // missing action would be reported.
    let policy = types::decode(br#"{"ssh": [{"src": ["odin@example.com"]}]}"#).expect("a policy");
    let compiled = ssh::compile_ssh_rules("https://unused", &policy, &users, &nodes)
        .expect("empty sources skip the rule");
    assert!(compiled.is_empty());

    // With a source address the rule survives, and its missing action is the
    // compile error.
    let policy = types::decode(br#"{"ssh": [{"src": ["*"], "dst": ["*"]}]}"#).expect("a policy");
    let error = ssh::compile_ssh_rules("https://unused", &policy, &users, &nodes)
        .expect_err("an unknown action");
    assert!(error.contains("unknown action"), "{error}");
}
