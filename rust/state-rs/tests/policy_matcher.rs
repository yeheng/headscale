//! The matcher layer and the grant-derived bookkeeping: compiled here and by
//! the original, on the captured policies and on a fixture for the shapes the
//! corpus lacks.
//!
//! `rust/harness/goread/cmd/huscan -matchers` builds the original's
//! `PolicyManager` for a capture's policy and topology, then dumps for every
//! node of the topology: its `NodeNeedsPeerRecompute` and `NodeIsViaTarget`
//! answers, its `BuildPeerMap` peers, and every `Match` from `MatchersForNode`
//! (the two internet flags, `DebugString`, and the membership/overlap queries
//! applied to the node's own addresses and routes). This test builds the same
//! dump from `state_rs::policy::compile::CompiledPolicy` and
//! `state_rs::policy::matcher`, and compares the two byte for byte.
//!
//! The corpora are the ACL, grant and routes captures of
//! `hscontrol/policy/v2/testdata/`. The routes corpus carries the exit,
//! subnet, wildcard and via-route policies; the grant corpus carries the
//! `via` and `autogroup:self` grants; the ACL corpus is the general
//! allow/deny matrix. `tests/fixtures/policy-matcher/` puts in front of both
//! sides the shapes the corpus does not reach: a relay target with its
//! companion, a capability-only via tag, an agent-less via tag, a single-family
//! exit route as a lone route, and sibling self sources.
//!
//! The 24 ACL captures and 49 grant captures the hosted control plane refused
//! are `skip`, as in the filter test. A policy the port's decoder refuses is
//! counted against the original's `err` answer rather than compared.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use serde_json::Value as Json;
use state_rs::policy::compile::{CompiledPolicy, Node, User, route_ranges};
use state_rs::policy::types::{self, Prefix};

/// The variable that names a `huscan` binary to use instead of building one.
const HUSCAN_BIN: &str = "HEADSCALE_TEST_HUSCAN";

/// Every `*.hujson` of a directory, sorted.
fn captures(dir: &Path) -> Option<Vec<PathBuf>> {
    let dir = dir.to_path_buf();

    if !dir.is_dir() {
        eprintln!(
            "skipped: {} is not here, so the captured policies cannot be compared",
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
        .arg("-matchers")
        .args(files)
        .output()
        .expect("huscan to run");

    assert!(
        output.status.success(),
        "huscan -matchers: {}",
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

/// The users every capture is built with, as `huscan` builds them.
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
        let ipv4: IpAddr = definition
            .ipv4
            .as_deref()
            .unwrap_or_default()
            .parse()
            .unwrap_or_else(|error| panic!("{name}: ipv4: {error}"));
        let ipv6: IpAddr = definition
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

/// The dump, as `huscan -matchers` prints it.
fn dump(policy: &types::Policy, users: &[User], nodes: &[Node], test_id: &str) -> String {
    use std::fmt::Write;

    let compiled = CompiledPolicy::compile(policy, users, nodes);
    let peers = compiled.build_peer_map();
    let names: BTreeMap<i64, &str> = nodes
        .iter()
        .map(|node| (node.id, node.given_name.as_str()))
        .collect();
    let mut out = String::new();

    let _ = writeln!(out, "test {test_id}");

    for node in nodes {
        let matches = compiled.matchers_for_node(node);
        let mut peer_names: Vec<&str> = peers
            .get(&node.id)
            .map(|ids| ids.iter().filter_map(|id| names.get(id).copied()).collect())
            .unwrap_or_default();
        peer_names.sort_unstable();

        let _ = writeln!(
            out,
            "node {} recompute={} viatarget={} peers={} matchers={}",
            node.given_name,
            compiled.node_needs_peer_recompute(node),
            compiled.node_is_via_target(node),
            peer_names.len(),
            matches.len(),
        );

        for peer in peer_names {
            let _ = writeln!(out, "peer {peer}");
        }

        let ips = node.ips();
        let subnet_routes = node.subnet_routes();
        let all_ranges = route_ranges(&node.all_approved_routes());

        for (index, matcher) in matches.iter().enumerate() {
            let _ = writeln!(
                out,
                "match {index} internet={} capinternet={}",
                matcher.dests_is_the_internet(),
                matcher.cap_dests_is_the_internet(),
            );
            out.push_str(&matcher.debug_string());
            let _ = writeln!(
                out,
                "query {index} src_ip={} dst_ip={} src_pfx={} dst_pfx={} src_rng={} dst_rng={}",
                matcher.srcs_contains_ips(&ips),
                matcher.dests_contains_ip(&ips),
                matcher.srcs_overlaps_prefixes(&subnet_routes),
                matcher.dests_overlaps_prefixes(&subnet_routes),
                matcher.srcs_overlaps_ranges(&all_ranges),
                matcher.dests_overlaps_ranges(&all_ranges),
            );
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
        "{}: the matcher dump differs from the original's, from line {}\n{report}",
        path.display(),
        first + 1
    );
}

/// Compares this port's matcher dump of every capture of `dir` to the
/// original's. Returns the policies compared, the nodes compared, the policies
/// the port's decoder refused, and the captures the hosted control plane
/// refused.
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
        let test_id = json["test_id"].as_str().unwrap_or_default();

        match types::decode(&text) {
            Ok(policy) => {
                let ours = dump(&policy, &users, &nodes, test_id);

                compare(path, answer, &ours);

                compared += 1;
                nodes_compared += nodes.len();
            }
            Err(error) => {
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
fn the_captured_acl_policies_have_the_matchers_the_original_builds() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("hscontrol/policy/v2/testdata/acl_results");

    let Some((compared, nodes, refused, skipped)) = compare_directory(&dir) else {
        return;
    };

    eprintln!(
        "matchers ACL: {compared} policies compared byte for byte, {nodes} nodes, \
         {refused} refused, {skipped} skipped"
    );

    assert_eq!(
        compared + refused + skipped,
        231,
        "the ACL corpus holds 231 captures"
    );
    assert!(compared >= 200, "only {compared} policies were compared");
}

#[test]
fn the_captured_grant_policies_have_the_matchers_the_original_builds() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("hscontrol/policy/v2/testdata/grant_results");

    let Some((compared, nodes, refused, skipped)) = compare_directory(&dir) else {
        return;
    };

    eprintln!(
        "matchers grants: {compared} policies compared byte for byte, {nodes} nodes, \
         {refused} refused, {skipped} skipped"
    );

    assert_eq!(
        compared + refused + skipped,
        340,
        "the grant corpus holds 340 captures"
    );
    assert!(compared >= 280, "only {compared} policies were compared");
}

#[test]
fn the_captured_route_policies_have_the_matchers_the_original_builds() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("hscontrol/policy/v2/testdata/routes_results");

    let Some((compared, nodes, refused, skipped)) = compare_directory(&dir) else {
        return;
    };

    eprintln!(
        "matchers routes: {compared} policies compared byte for byte, {nodes} nodes, \
         {refused} refused, {skipped} skipped"
    );

    assert_eq!(
        compared + refused + skipped,
        153,
        "the routes corpus holds 153 captures"
    );
    assert!(compared >= 150, "only {compared} policies were compared");
}

/// The fixture puts in front of the original what no capture reaches: a relay
/// target and its skipped companion, a capability-only via tag, an agent-less
/// via target tag, a via subnet and exit steering, sibling self sources and a
/// single-family exit route as a lone route. See
/// [`fixture-matcher-edge`].
///
/// [`fixture-matcher-edge`]: ../tests/fixtures/policy-matcher/fixture-matcher-edge.hujson
#[test]
fn the_fixtures_have_the_matchers_the_original_builds() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/policy-matcher");

    let Some((compared, nodes, _, _)) = compare_directory(&dir) else {
        return;
    };

    eprintln!("matchers fixtures: {compared} policies compared, {nodes} nodes");
    assert!(compared >= 1, "the fixture must be compared");
}
