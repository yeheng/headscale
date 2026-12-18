//! Tag owners and auto-approvers: compiled here and by the original, on the
//! captured policies and on fixtures for the shapes the corpus lacks.
//!
//! `hscontrol/policy/v2/testdata/acl_results/` is 231 policies an operator wrote
//! and the hosted control plane answered. `rust/harness/goread/cmd/huscan
//! -owners` runs the original's `NewPolicyManager` over the same topology the
//! filter test uses, reads the two compiled maps out of
//! `PolicyManager.DebugString()`, and asks the manager's own decisions
//! (`NodeCanHaveTag`, `UserCanHaveTag`, `NodeCanApproveRoute`, `PolicyTags`,
//! `TagExists`, `UndefinedTag`, `TagsOwnedByTags`, `TagOwnedByTags`) a truth
//! table over candidates derived from the decoded policy and the topology. This
//! test builds the same dump from `state_rs::policy::owners` and compares the
//! two byte for byte.
//!
//! `DebugString` prints `autoApproveMap` and `tagOwnerMap` but not `exitSet`.
//! The approve rows for `0.0.0.0/0` and `::/0` observe the exit set per node,
//! which is complete: the set only ever holds node addresses.
//!
//! The corpus has no tag-as-tag-owner and no group tag owner, and only three
//! policies with an `exitNode` approver.
//! `tests/fixtures/policy-owners/fixture-owners-shapes.hujson` puts those
//! shapes in front of both sides: a tag owner, a group owner, an empty owner
//! list, a tag approver reached only as a tag owner, a wildcard username
//! approver, default routes in `autoApprovers.routes` (which an exit route
//! must ignore) and an exit-node set; and `fixture-owners-undefined-tag.hujson`
//! is refused by both.
//!
//! Two synthetic nodes the manager was never compiled with (`new-untagged`,
//! `new-tagged`) join the `NodeCanHaveTag` / `NodeCanApproveRoute` rows, to
//! exercise the fallback that checks a registering node's user because its
//! address is not in the set yet.
//!
//! The 24 captures the hosted control plane refused are `skip`, as in the
//! filter test. A policy either side refuses is counted rather than compared:
//! its refusal is the original's `validate()` or `resolveTagOwners`' own error,
//! and this port does not claim to reproduce the original's sentences.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use serde_json::Value as Json;
use state_rs::policy::compile::{Node, User};
use state_rs::policy::owners::Owners;
use state_rs::policy::types::{self, Policy, Prefix};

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
        .arg("-owners")
        .args(files)
        .output()
        .expect("huscan to run");

    assert!(
        output.status.success(),
        "huscan -owners: {}",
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
/// them in, so that both sides compile the same list.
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

        // A tagged node is owned by its tags and has no user; an untagged one is
        // its user's, the first user unless the capture names another.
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

/// The topology nodes plus two nodes the manager was not compiled with, as
/// `huscan -owners` adds them: a registering node's address is not in the
/// owner set yet, so `NodeCanHaveTag` falls back to its user (and a tagged node
/// has no user).
fn query_nodes(nodes: &[Node], users: &[User]) -> Vec<Node> {
    let mut out = nodes.to_vec();

    out.push(Node {
        id: 0,
        given_name: String::from("new-untagged"),
        ipv4: Some("100.64.0.99".parse().expect("an ipv4 address")),
        ipv6: Some("fd7a:115c:a1e0::63".parse().expect("an ipv6 address")),
        tags: Vec::new(),
        user_id: Some(users[0].id),
        approved_routes: Vec::new(),
        announced_routes: Vec::new(),
        approved: false,
    });

    out.push(Node {
        id: 0,
        given_name: String::from("new-tagged"),
        ipv4: Some("100.64.0.100".parse().expect("an ipv4 address")),
        ipv6: Some("fd7a:115c:a1e0::64".parse().expect("an ipv6 address")),
        tags: vec![String::from("tag:router")],
        user_id: None,
        approved_routes: Vec::new(),
        announced_routes: Vec::new(),
        approved: false,
    });

    out
}

/// The rows `huscan -owners` prints for the owner maps, the decisions and the
/// truth tables. Section names, counts, row formats and boolean spelling are
/// the Go side's.
fn write_section(out: &mut String, name: &str, rows: &mut Vec<String>) {
    use std::fmt::Write;

    rows.sort();

    let _ = writeln!(out, "{name} {}", rows.len());

    for row in rows {
        out.push_str(row);
        out.push('\n');
    }
}

fn ranges_text(set: &state_rs::policy::ipset::IpSet) -> String {
    set.ranges()
        .iter()
        .map(state_rs::policy::ipset::IpRange::to_text)
        .collect::<Vec<_>>()
        .join(",")
}

/// The tag strings the rows ask about: the declared tags, the tags the nodes
/// carry, one tag no policy declares and one string that is not a tag at all.
fn tag_candidates(policy: &Policy, nodes: &[Node]) -> Vec<String> {
    let mut set: BTreeSet<String> = BTreeSet::new();

    for fixed in ["tag:absent-from-policy", "router"] {
        set.insert(String::from(fixed));
    }

    for (tag, _) in &policy.tag_owners {
        set.insert(tag.to_string());
    }

    for node in nodes {
        for tag in &node.tags {
            set.insert(tag.clone());
        }
    }

    set.into_iter().collect()
}

/// The owner-tag lists the `TagsOwnedByTags`, `TagOwnedByTags` and
/// `UndefinedTag` rows ask about: the empty list, every single candidate, every
/// declared tag plus the absent one in both orders, and one duplicated entry.
fn owner_tag_sets(tags: &[String], policy_tags: &[String]) -> Vec<Vec<String>> {
    let mut sets: Vec<Vec<String>> = vec![Vec::new()];

    for tag in tags {
        sets.push(vec![tag.clone()]);
    }

    let mut all = policy_tags.to_vec();
    all.push(String::from("tag:absent-from-policy"));
    all.sort();
    sets.push(all.clone());

    let mut reversed = all;
    reversed.reverse();
    sets.push(reversed);

    if let Some(first) = policy_tags.first() {
        sets.push(vec![first.clone(), first.clone()]);
    }

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out: Vec<Vec<String>> = Vec::new();

    for set in sets {
        if seen.insert(set.join(",")) {
            out.push(set);
        }
    }

    out.sort_by_key(|set| set.join(","));

    out
}

fn next_address(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4).wrapping_add(1))),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6).wrapping_add(1))),
    }
}

fn add_route(set: &mut BTreeMap<String, Prefix>, prefix: Prefix) {
    set.insert(prefix.to_text(), prefix);
}

/// The routes the `NodeCanApproveRoute` rows ask about, derived the same way
/// `huscan -owners` derives them: fixed prefixes (both exit routes among them),
/// every policy route and a supernet, subnet and unmasked spelling of it, and
/// every node address.
fn route_candidates(policy: &Policy, nodes: &[Node]) -> Vec<Prefix> {
    let mut set: BTreeMap<String, Prefix> = BTreeMap::new();

    for text in [
        "0.0.0.0/0",
        "::/0",
        "10.0.0.0/8",
        "10.0.0.0/24",
        "10.0.0.1/8",
        "10.1.0.0/16",
        "192.168.0.0/16",
        "192.168.1.0/24",
        "192.168.1.128/25",
        "172.16.0.0/12",
        "203.0.113.0/24",
        "2001:db8::/32",
        "2001:db8::/48",
        "2001:db8:1::/48",
    ] {
        if let Ok(prefix) = types::parse_prefix(text) {
            add_route(&mut set, prefix);
        }
    }

    for (prefix, _) in &policy.auto_approvers.routes {
        let Some(prefix) = *prefix else {
            continue;
        };

        add_route(&mut set, prefix);

        let masked = prefix.masked();
        let width: u8 = if masked.address().is_ipv4() { 32 } else { 128 };
        let bits = prefix.bits();

        if bits > 0 {
            add_route(&mut set, Prefix::from_parts(masked.address(), bits - 1));
        }

        if bits < width {
            add_route(&mut set, Prefix::from_parts(masked.address(), bits + 1));
            add_route(
                &mut set,
                Prefix::from_parts(next_address(masked.address()), bits),
            );
        }
    }

    for node in nodes {
        if let Some(ipv4) = node.ipv4 {
            add_route(&mut set, Prefix::from_parts(ipv4, 32));
        }

        if let Some(ipv6) = node.ipv6 {
            add_route(&mut set, Prefix::from_parts(ipv6, 128));
        }
    }

    set.into_values().collect()
}

/// The dump, as `huscan -owners` prints it after the `test` line.
#[allow(clippy::too_many_lines)]
fn dump(policy: &Policy, owners: &Owners, users: &[User], nodes: &[Node]) -> String {
    let mut out = String::new();

    let mut rows: Vec<String> = owners
        .tag_owners()
        .iter()
        .map(|(tag, set)| format!("{tag}|{}", ranges_text(set)))
        .collect();
    write_section(&mut out, "tagowner", &mut rows);

    let mut rows: Vec<String> = owners
        .auto_approvers()
        .iter()
        .map(|(prefix, set)| format!("{}|{}", prefix.to_text(), ranges_text(set)))
        .collect();
    write_section(&mut out, "autoapprover", &mut rows);

    let policy_tags = owners.policy_tags();
    let mut rows = policy_tags.clone();
    write_section(&mut out, "policytags", &mut rows);

    let tags = tag_candidates(policy, nodes);

    let mut rows: Vec<String> = tags
        .iter()
        .map(|tag| format!("{tag}|{}", owners.tag_exists(tag)))
        .collect();
    write_section(&mut out, "tagexists", &mut rows);

    let owner_sets = owner_tag_sets(&tags, &policy_tags);

    let mut undefined = Vec::with_capacity(owner_sets.len());
    let mut tags_owned = Vec::with_capacity(owner_sets.len());

    for set in &owner_sets {
        let joined = set.join(",");
        let found = owners.undefined_tag(set);
        undefined.push(format!(
            "{joined}|{}|{}",
            found.is_some(),
            found.as_deref().unwrap_or("")
        ));
        tags_owned.push(format!(
            "{joined}|{}",
            owners.tags_owned_by_tags(policy, set).join(",")
        ));
    }

    write_section(&mut out, "undefinedtag", &mut undefined);
    write_section(&mut out, "tagsowned", &mut tags_owned);

    let mut rows = Vec::with_capacity(tags.len() * owner_sets.len());

    for tag in &tags {
        for set in &owner_sets {
            rows.push(format!(
                "{tag}|{}|{}",
                set.join(","),
                owners.tag_owned_by_tags(policy, tag, set)
            ));
        }
    }

    write_section(&mut out, "tagowned", &mut rows);

    let query = query_nodes(nodes, users);

    let mut rows = Vec::with_capacity(query.len() * tags.len());

    for node in &query {
        for tag in &tags {
            rows.push(format!(
                "{}|{tag}|{}",
                node.given_name,
                owners.node_can_have_tag(policy, users, node, tag)
            ));
        }
    }

    write_section(&mut out, "canhavetag", &mut rows);

    let mut rows = Vec::with_capacity(users.len() * tags.len());

    for user in users {
        for tag in &tags {
            rows.push(format!(
                "{}|{tag}|{}",
                user.name,
                owners.user_can_have_tag(policy, users, user, tag)
            ));
        }
    }

    write_section(&mut out, "usercanhave", &mut rows);

    let routes = route_candidates(policy, nodes);
    let mut rows = Vec::with_capacity(query.len() * routes.len());

    for node in &query {
        for route in &routes {
            rows.push(format!(
                "{}|{}|{}",
                node.given_name,
                route.to_text(),
                owners.node_can_approve_route(node, *route)
            ));
        }
    }

    write_section(&mut out, "approve", &mut rows);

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
        "{}: the owner dump differs from the original's, from line {}\n{report}",
        path.display(),
        first + 1
    );
}

/// Compares this port's owner dump of every capture of `dir` to the original's.
/// Returns the policies compared, the nodes compared, and the policies both
/// sides refused.
fn compare_directory(dir: &Path) -> Option<(usize, usize, usize)> {
    let files = captures(dir)?;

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

        // The hosted control plane refused this policy: the capture records the
        // refusal, and the filter/owners test skips it on both sides.
        if json["error"].as_bool().unwrap_or(false) {
            assert_eq!(
                answer,
                "skip\n",
                "{} is refused by the hosted control plane, and the original's \
                 manager still answered it",
                path.display()
            );

            continue;
        }

        let text =
            policy_text(&capture).unwrap_or_else(|error| panic!("{}: {error}", path.display()));

        let topology: BTreeMap<String, TopologyNode> =
            serde_json::from_value(json["topology"]["nodes"].clone())
                .unwrap_or_else(|error| panic!("{}: topology: {error}", path.display()));

        let users = users();
        let nodes = nodes(&topology);
        let id = json["test_id"].as_str().unwrap_or_default();

        match types::decode(&text) {
            Ok(policy) => match Owners::compile(&policy, &users, &nodes) {
                Ok(owners) => {
                    assert!(
                        !answer.starts_with("err "),
                        "{}: the original refused a policy this port compiled: {answer}",
                        path.display()
                    );

                    let ours = format!("test {id}\n{}", dump(&policy, &owners, &users, &nodes));

                    compare(path, answer, &ours);

                    compared += 1;
                    nodes_compared += nodes.len();
                }
                Err(error) => {
                    assert!(
                        answer.starts_with("err "),
                        "{} is refused here ({error}) and compiled by the original",
                        path.display()
                    );

                    refused += 1;
                }
            },
            Err(error) => {
                // A policy this crate does not decode is a policy it cannot
                // compile; the original's own decode refused it too, and its
                // sentence is not compared.
                assert!(
                    answer.starts_with("err "),
                    "{} is refused here ({error}), the original compiles it",
                    path.display()
                );

                refused += 1;
            }
        }
    }

    Some((compared, nodes_compared, refused))
}

#[test]
fn the_captured_policies_compile_to_the_owners_the_original_compiles() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("hscontrol/policy/v2/testdata/acl_results");

    let Some((compared, nodes, refused)) = compare_directory(&dir) else {
        return;
    };

    eprintln!(
        "{compared} policies compiled and compared byte for byte, {nodes} nodes, \
         {refused} refused by both sides"
    );

    assert!(
        compared >= 200,
        "only {compared} policies were compared; the corpus should hold a couple hundred"
    );
}

/// The shapes no capture puts together — a tag owner, a group tag owner, an
/// empty owner list, a tag approver, a group/user/wildcard approver, default
/// routes in `autoApprovers.routes`, an exit-node set — and a policy whose
/// `tagOwners` names an undeclared tag, refused by both sides. See
/// [`fixture-owners-shapes`] and [`fixture-owners-undefined-tag`].
///
/// [`fixture-owners-shapes`]: ../tests/fixtures/policy-owners/fixture-owners-shapes.hujson
/// [`fixture-owners-undefined-tag`]: ../tests/fixtures/policy-owners/fixture-owners-undefined-tag.hujson
#[test]
fn the_fixtures_compile_to_the_owners_the_original_compiles() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/policy-owners");

    let Some((compared, nodes, refused)) = compare_directory(&dir) else {
        return;
    };

    eprintln!("{compared} fixtures compared, {nodes} nodes, {refused} refused by both sides");

    assert!(compared >= 1, "no fixture was compared");
    assert!(
        refused >= 1,
        "the undefined-tag fixture was not refused by both sides"
    );
}
