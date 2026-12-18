//! The packet filter, compiled here and by the original, on the captured policies.
//!
//! `hscontrol/policy/v2/testdata/acl_results/` is 231 policies an operator wrote
//! and the hosted control plane answered (`rust/research/policy-oracle.md`).
//! Each capture records, per node of the capture's topology, the
//! `packet_filter_rules` the hosted control plane sent that node.
//!
//! `rust/harness/goread/cmd/huscan -filter` compiles the same policy with the
//! original's own code — `NewPolicyManager`, then `FilterForNode`, which is the
//! call the original's ACL test compares against those recorded rules — and
//! dumps the reduced rules of every node the capture has answers for. This test
//! compiles the same policy with `state_rs::policy::compile` and dumps the same
//! text. The dumps are compared as bytes.
//!
//! What that proves is the compile: for the 207 accepted ACL policies and
//! their 1,678 nodes, and for the 290 accepted grant policies and their 4,115
//! nodes, every source address, every destination and port, every capability
//! rule and every rule boundary is the original's, in the original's order.
//! The comparison is against the original's compile rather than the capture's
//! recorded rules because the recorded ones are compared by the original's own
//! test with a *sorting* comparer: the capture tool was not asked to keep an
//! order, so a byte compare against it would fail on order alone. The original's
//! test is what proves its compile matches the hosted control plane; this test
//! proves this port matches the original's compile.
//!
//! The 24 ACL captures and 49 grant captures the hosted control plane refused
//! are `skip`: some are refused by both decoders (counted by
//! `tests/policy_types.rs`), some by the original's cross-field `validate()`
//! (ported in `state_rs::policy::validate` and proved by
//! `tests/policy_validate.rs`), and a few the original itself accepts. The
//! fixtures in `tests/fixtures/policy-filter/` cover grant compile paths the
//! corpus leaves unreached or invisible after reduction (an explicit `{}` app,
//! companion capabilities, `via` merge keys and exit steering, `autogroup:self`
//! capabilities, and a capability grant with an empty source set).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use serde_json::Value as Json;
use state_rs::policy::compile::{self, FilterRule, Node, User};
use state_rs::policy::types::{self, Prefix};

/// The variable that names a `huscan` binary to use instead of building one.
const HUSCAN_BIN: &str = "HEADSCALE_TEST_HUSCAN";

/// Every `*.hujson` of a directory, sorted.
fn captures(dir: &Path) -> Option<Vec<PathBuf>> {
    let dir = dir.to_path_buf();

    if !dir.is_dir() {
        eprintln!(
            "skipped: {} is not here, so the captured policies cannot be compiled",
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
        .arg("-filter")
        .args(files)
        .output()
        .expect("huscan to run");

    assert!(
        output.status.success(),
        "huscan -filter: {}",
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

/// A node of a capture's topology, the fields the compile reads
/// (`testcapture.TopologyNode`).
#[derive(Debug, serde::Deserialize)]
struct TopologyNode {
    #[serde(default)]
    ipv4: Option<String>,
    #[serde(default)]
    ipv6: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    routable_ips: Option<Vec<String>>,
    #[serde(default)]
    approved_routes: Option<Vec<String>>,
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
/// them in, so that both sides compile the same list.
fn nodes(topology: &BTreeMap<String, TopologyNode>) -> Vec<Node> {
    let users = users();
    let mut nodes = Vec::with_capacity(topology.len());

    for (index, (name, definition)) in topology.iter().enumerate() {
        let ipv4: std::net::IpAddr = definition
            .ipv4
            .as_deref()
            .unwrap_or_default()
            .parse()
            .unwrap_or_else(|error| panic!("{name}: ipv4: {error}"));
        let ipv6: std::net::IpAddr = definition
            .ipv6
            .as_deref()
            .unwrap_or_default()
            .parse()
            .unwrap_or_else(|error| panic!("{name}: ipv6: {error}"));

        let tags = definition.tags.clone().unwrap_or_default();
        let user_name = definition.user.as_deref().unwrap_or_default();

        // A tagged node is owned by its tags and has no user; an untagged one is
        // its user's, the first user unless the capture names another.
        let user_id = tags.is_empty().then(|| {
            users
                .iter()
                .find(|user| user.name == user_name)
                .unwrap_or(&users[0])
                .id
        });

        nodes.push(Node {
            id: i64::try_from(index + 1).expect("a capture has a handful of nodes"),
            given_name: name.clone(),
            ipv4: Some(ipv4),
            ipv6: Some(ipv6),
            tags,
            user_id,
            approved_routes: prefixes(&definition.approved_routes.clone().unwrap_or_default()),
            announced_routes: prefixes(&definition.routable_ips.clone().unwrap_or_default()),
            approved: false,
        });
    }

    nodes
}

/// The dump, as `huscan -filter` prints it: the policy's `acls` presence, then
/// each captured node and the rules it is given.
fn dump(policy: &types::Policy, users: &[User], nodes: &[Node], captured: &[String]) -> String {
    use std::fmt::Write;

    let mut out = String::new();

    let _ = writeln!(
        out,
        "acls {}",
        if policy.has_acls { "present" } else { "absent" }
    );

    for name in captured {
        let node = nodes
            .iter()
            .find(|node| &node.given_name == name)
            .unwrap_or_else(|| panic!("{name} is not in the topology"));
        let rules = compile::filter_for_node(policy, users, nodes, node);
        let _ = writeln!(out, "node {name} {}", rules.len());

        for rule in &rules {
            out.push_str(&rule_text(rule));
            out.push('\n');
        }
    }

    out
}

/// One rule as `huscan -filter` prints it.
fn rule_text(rule: &FilterRule) -> String {
    if !rule.cap_grant.is_empty() {
        let destinations: Vec<String> = rule
            .cap_grant
            .iter()
            .flat_map(|grant| grant.dsts.iter().map(ToString::to_string))
            .collect();
        let mut capabilities = Vec::new();

        for grant in &rule.cap_grant {
            for (name, values) in &grant.cap_map {
                let joined = values.as_deref().map(|v| v.join(";")).unwrap_or_default();

                capabilities.push(format!("{name}={joined}"));
            }
        }

        return format!(
            "cap|{}|{}|{}|{}",
            rule.src_ips.join(","),
            compile::proto_key(&rule.ip_proto),
            destinations.join(","),
            capabilities.join(","),
        );
    }

    let destinations: Vec<String> = rule
        .dst_ports
        .iter()
        .map(|destination| {
            format!(
                "{}:{}-{}",
                destination.ip, destination.ports.first, destination.ports.last
            )
        })
        .collect();

    format!(
        "{}|{}|{}",
        rule.src_ips.join(","),
        compile::proto_key(&rule.ip_proto),
        destinations.join(",")
    )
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
        "{}: the packet filter differs from the original's, from line {}\n{report}",
        path.display(),
        first + 1
    );
}

/// Compares this port's compile of every capture of `dir` to the original's.
/// Returns the policies compared, the nodes compared, the policies both
/// decoders refused, and the captures the hosted control plane refused (which
/// `huscan -filter` prints as `skip`).
fn compare_directory(dir: &Path) -> Option<(usize, usize, usize, usize)> {
    let files = captures(dir)?;

    let answers = the_original(&files);
    let mut compared = 0;
    let mut nodes_compared = 0;
    let mut refused = 0;
    let mut skipped = 0;

    for (path, answer) in files.iter().zip(&answers) {
        let capture = std::fs::read(path)
            .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
        let standard = state_rs::policy::hujson::standardize(&capture)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let json: Json = serde_json::from_slice(&standard)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));

        // The hosted control plane refused this policy: its own `validate()`
        // step answers it, and the compile never runs.
        if json["error"].as_bool().unwrap_or(false) {
            assert_eq!(
                answer,
                "skip\n",
                "{} is refused by the hosted control plane, and the original's \
                 manager still compiled it",
                path.display()
            );

            skipped += 1;

            continue;
        }

        let text =
            policy_text(&capture).unwrap_or_else(|error| panic!("{}: {error}", path.display()));

        let topology: BTreeMap<String, TopologyNode> =
            serde_json::from_value(json["topology"]["nodes"].clone())
                .unwrap_or_else(|error| panic!("{}: topology: {error}", path.display()));

        let nodes = nodes(&topology);
        let users = users();

        let mut captured: Vec<String> = json["captures"]
            .as_object()
            .map(|captures| captures.keys().cloned().collect())
            .unwrap_or_default();
        captured.sort();

        match types::decode(&text) {
            Ok(policy) => {
                let id = json["test_id"].as_str().unwrap_or_default();
                let ours = format!("test {id}\n{}", dump(&policy, &users, &nodes, &captured));

                compare(path, answer, &ours);

                compared += 1;
                nodes_compared += captured.len();
            }
            Err(error) => {
                // A policy this crate does not decode is a policy it cannot
                // compile; the original's own decode refused it too, and the
                // block it printed is its sentence, which this port does not
                // claim to reproduce.
                assert!(
                    answer.starts_with("err "),
                    "{} is refused here ({error}), the original compiles it",
                    path.display()
                );

                refused += 1;
            }
        }
    }

    assert_eq!(
        compared + refused + skipped,
        files.len(),
        "every capture is compared, refused or skipped"
    );

    Some((compared, nodes_compared, refused, skipped))
}

#[test]
fn the_captured_policies_compile_to_the_filter_the_original_compiles() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("hscontrol/policy/v2/testdata/acl_results");

    let Some((compared, nodes, refused, skipped)) = compare_directory(&dir) else {
        return;
    };

    eprintln!(
        "ACL: {compared} policies compiled and compared byte for byte, {nodes} nodes, \
         {refused} refused by both decoders, {skipped} skipped by the hosted control plane"
    );

    assert!(
        compared >= 200,
        "only {compared} policies were compared; the corpus should hold a couple hundred"
    );
}

#[test]
fn the_captured_grants_compile_to_the_filter_the_original_compiles() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("hscontrol/policy/v2/testdata/grant_results");

    let Some((compared, nodes, refused, skipped)) = compare_directory(&dir) else {
        return;
    };

    eprintln!(
        "grants: {compared} policies compiled and compared byte for byte, {nodes} nodes, \
         {refused} refused by both decoders, {skipped} skipped by the hosted control plane"
    );

    assert_eq!(
        compared + refused + skipped,
        340,
        "the grant corpus holds 340 captures"
    );
}

/// The fixtures put in front of the original what no capture reaches or shows
/// after reduction: the ACL fixture's approved exit route kept out of `SrcIPs`
/// beside a wildcard source and `util.TheInternet` as an exit node's
/// destination; the grant fixture's empty `app: {}` capability rule, companion
/// capabilities, wildcard destination, merging `via` rules, exit-node
/// `autogroup:internet` via, `autogroup:self` capabilities and a capability
/// grant with empty `SrcIPs`. See [`fixture-routes-wildcard-self`] and
/// [`fixture-grants-edge`].
///
/// [`fixture-routes-wildcard-self`]: ../tests/fixtures/policy-filter/fixture-routes-wildcard-self.hujson
/// [`fixture-grants-edge`]: ../tests/fixtures/policy-filter/fixture-grants-edge.hujson
#[test]
fn the_fixtures_compile_to_the_filter_the_original_compiles() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/policy-filter");

    let Some((compared, nodes, _, _)) = compare_directory(&dir) else {
        return;
    };

    eprintln!("{compared} fixtures compiled and compared, {nodes} nodes");
}
