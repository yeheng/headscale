//! Node attributes: compiled here and by the original, on the captured
//! `nodeattrs_results/` policies.
//!
//! `rust/harness/goread/cmd/huscan -nodeattrs` runs the original's
//! `NewPolicyManager` and asks `NodeCapMap(id)` for every node of the capture's
//! topology. This test decodes, validates and compiles the same policy with
//! `state_rs::policy::{types,validate,node_attrs}` and dumps the same text; the
//! dumps are compared byte for byte on the policies the original accepts and
//! the refusal decision on the rest.
//!
//! Every stamped capability carries Go's nil `[]tailcfg.RawMessage`, which
//! marshals as `null`; the dump prints that value, so an accidental `[]` is a
//! difference. The 98 captures give 71 byte-equal compiles (468 nodes) and 27
//! refusals both sides agree on.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use serde_json::Value as Json;
use state_rs::policy::compile::{Node, User};
use state_rs::policy::types::{self, Prefix};
use state_rs::policy::{node_attrs, validate};

/// The variable that names a `huscan` binary to use instead of building one.
const HUSCAN_BIN: &str = "HEADSCALE_TEST_HUSCAN";

/// Every `*.hujson` of a directory, sorted.
fn captures(dir: &Path) -> Option<Vec<PathBuf>> {
    let dir = dir.to_path_buf();

    if !dir.is_dir() {
        eprintln!(
            "skipped: {} is not here, so the node attributes cannot be compiled",
            dir.display()
        );

        return None;
    }

    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("the captures to be listed")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "hujson")
        })
        .collect();
    files.sort();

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
        .arg("-nodeattrs")
        .args(files)
        .output()
        .expect("huscan to run");

    assert!(
        output.status.success(),
        "huscan -nodeattrs: {}",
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

/// Go's `[]tailcfg.RawMessage` as JSON: nil is `null`, a slice an array.
fn raw_message_list_text(value: Option<&Vec<tailcfg_rs::RawMessage>>) -> String {
    let Some(values) = value else {
        return String::from("null");
    };

    let parts: Vec<String> = values
        .iter()
        .map(|raw| {
            if raw.is_null() {
                String::from("null")
            } else {
                raw.as_str().to_owned()
            }
        })
        .collect();

    format!("[{}]", parts.join(","))
}

/// The dump, as `huscan -nodeattrs` prints it.
fn dump(test_id: &str, caps: &BTreeMap<i64, node_attrs::NodeCapMap>, nodes: &[Node]) -> String {
    use std::fmt::Write;

    let mut out = String::new();
    let _ = writeln!(out, "test {test_id}");

    for node in nodes {
        let cap_map = caps.get(&node.id);
        let count = cap_map.map_or(0, BTreeMap::len);
        let _ = writeln!(out, "node {} {count}", node.given_name);

        if let Some(cap_map) = cap_map {
            for (attr, value) in cap_map {
                let _ = writeln!(out, "cap {attr} {}", raw_message_list_text(value.as_ref()));
            }
        }
    }

    out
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
        "{}: the node capabilities differ from the original's, from line {}\n{report}",
        path.display(),
        first + 1
    );
}

#[test]
fn the_captured_node_attributes_compile_to_what_the_original_compiles() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("hscontrol/policy/v2/testdata/nodeattrs_results");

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
                node_attrs::compile_node_attrs(&policy, &users, &nodes)
                    .map_err(|error| format!("compile: {error}"))
            });

        let theirs_refused = answer.starts_with("err ");

        match (ours, theirs_refused) {
            (Ok(caps), false) => {
                let ours = dump(test_id, &caps, &nodes);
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
        "{compared} node-attribute policies compiled and compared byte for byte, \
         {nodes_compared} nodes, {refused} refused by both"
    );
    assert_eq!(compared + refused, files.len());
}

#[test]
fn node_attrs_stamp_nulls_and_resolve_targets_lazily() {
    let users = users();
    let node = Node {
        id: 1,
        given_name: String::from("node"),
        ipv4: Some("100.64.0.1".parse().expect("an ipv4 address")),
        ipv6: Some("fd7a:115c:a1e0::1".parse().expect("an ipv6 address")),
        tags: Vec::new(),
        user_id: Some(1),
        approved_routes: Vec::new(),
        announced_routes: Vec::new(),
        approved: false,
    };
    let nodes = vec![node];

    let policy = types::decode(
        br#"{
            "randomizeClientPort": true,
            "nodeAttrs": [{"target": ["odin@example.com"], "attr": ["x"]}]
        }"#,
    )
    .expect("a policy");
    let caps = node_attrs::compile_node_attrs(&policy, &users, &nodes).expect("compiled");
    let caps = caps.get(&1).expect("node 1 is stamped");
    assert_eq!(caps.len(), 2);
    assert_eq!(caps.get(node_attrs::RANDOMIZE_CLIENT_PORT), Some(&None));
    assert_eq!(caps.get("x"), Some(&None));

    // A failing target fails the whole compile.
    let policy = types::decode(br#"{"nodeAttrs": [{"target": ["missing-host"], "attr": ["x"]}]}"#)
        .expect("a policy");
    assert!(node_attrs::compile_node_attrs(&policy, &users, &nodes).is_err());

    // An entry with no attrs is skipped before its targets are resolved.
    let policy = types::decode(br#"{"nodeAttrs": [{"target": ["missing-host"], "attr": []}]}"#)
        .expect("a policy");
    assert!(
        node_attrs::compile_node_attrs(&policy, &users, &nodes)
            .expect("empty attrs skip the target")
            .is_empty()
    );
}
