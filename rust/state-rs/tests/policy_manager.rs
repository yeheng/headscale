//! The policy manager: run the original's `PolicyManager` and this port's
//! through the same step script and compare every step's answer.
//!
//! `rust/harness/goread/cmd/huscan -manager` reads each fixture in
//! `tests/fixtures/policy-manager/`, builds the original's `NewPolicyManager`,
//! runs its steps (policy writes, user and node updates, SSH policy and check
//! periods, via routes and router sessions, node capabilities and their
//! changed-node drain, per-node filters and matchers, peer maps and the tag /
//! route authorization questions) and prints each step's answer. This test
//! runs the same steps through `state_rs::policy::manager` and compares the
//! two dumps byte for byte.
//!
//! Refusals are compared as errors only: the original's error sentences are
//! not reproduced. The unit tests inside `state_rs::policy::manager` cover the
//! behaviours a step script cannot observe directly (rollback after a failed
//! recompile, cache hits and invalidation, concurrent access and the
//! malformed-nextdns helper).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::Value as Json;
use state_rs::policy::compile::{FilterRule, Node, User};
use state_rs::policy::manager::PolicyManager;
use state_rs::policy::node_attrs::NodeCapMap;
use state_rs::policy::types::{self, Prefix};
use tailcfg_rs::{RawMessage, SSHAction, SSHRule};

/// The variable that names a `huscan` binary to use instead of building one.
const HUSCAN_BIN: &str = "HEADSCALE_TEST_HUSCAN";

/// Every `*.hujson` of a directory, sorted.
fn fixtures(dir: &Path) -> Option<Vec<PathBuf>> {
    let dir = dir.to_path_buf();

    if !dir.is_dir() {
        eprintln!(
            "skipped: {} is not here, so the policy manager cannot be compared",
            dir.display()
        );

        return None;
    }

    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("the fixtures to be listed")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "hujson")
        })
        .collect();
    files.sort();

    assert!(!files.is_empty(), "{} holds no fixture", dir.display());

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
        .arg("-manager")
        .args(files)
        .output()
        .expect("huscan to run");

    assert!(
        output.status.success(),
        "huscan -manager: {}",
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
        "one dump per fixture: {} dumps, {} files",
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
            let _ = write!(
                report,
                "line {}:\n  original: {theirs}\n  ported:   {ours}\n",
                line + 1
            );
        }
    }

    panic!(
        "{}: the manager dump differs from the original's, from line {}\n{report}",
        path.display(),
        first + 1
    );
}

#[derive(Clone, Default, Deserialize)]
struct FixtureUser {
    #[serde(default)]
    id: i64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    provider_identifier: Option<String>,
}

#[derive(Clone, Default, Deserialize)]
struct FixtureNode {
    #[serde(default)]
    id: i64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    ipv4: Option<String>,
    #[serde(default)]
    ipv6: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    user_id: Option<i64>,
    #[serde(default)]
    approved_routes: Vec<String>,
    #[serde(default)]
    announced_routes: Vec<String>,
    /// `types.Node.Approved`: the fixture harness of the original never sets it,
    /// so a fixture node is not approved unless it says so.
    #[serde(default)]
    approved: bool,
}

#[derive(Clone, Default, Deserialize)]
struct FixtureSession {
    #[serde(default)]
    node_id: i64,
    #[serde(default)]
    since: String,
}

#[derive(Default, Deserialize)]
struct FixtureStep {
    op: String,
    #[serde(default)]
    policy: Option<Json>,
    #[serde(default)]
    users: Option<Vec<FixtureUser>>,
    #[serde(default)]
    nodes: Option<Vec<FixtureNode>>,
    #[serde(default)]
    node_id: Option<i64>,
    #[serde(default)]
    src_id: Option<i64>,
    #[serde(default)]
    dst_id: Option<i64>,
    #[serde(default)]
    local_user: Option<String>,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    viewer_id: Option<i64>,
    #[serde(default)]
    peer_id: Option<i64>,
    #[serde(default)]
    sessions: Option<Vec<FixtureSession>>,
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    user_id: Option<i64>,
    #[serde(default)]
    route: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    owner_tags: Option<Vec<String>>,
    #[serde(default)]
    node_ids: Option<Vec<i64>>,
    #[serde(default)]
    node: Option<FixtureNode>,
}

#[derive(Deserialize)]
struct Fixture {
    #[serde(default)]
    policy: Option<Json>,
    #[serde(default)]
    users: Vec<FixtureUser>,
    #[serde(default)]
    nodes: Vec<FixtureNode>,
    #[serde(default)]
    steps: Vec<FixtureStep>,
}

fn fixture_users(specs: &[FixtureUser]) -> Vec<User> {
    specs
        .iter()
        .map(|spec| User {
            id: spec.id,
            name: spec.name.clone(),
            email: spec.email.clone(),
            provider_identifier: spec.provider_identifier.clone(),
        })
        .collect()
}

fn fixture_nodes(specs: &[FixtureNode], users: &[User]) -> Result<Vec<Node>, String> {
    let mut out = Vec::with_capacity(specs.len());

    for spec in specs {
        let parse_ip = |text: &Option<String>, family: &str| -> Result<Option<IpAddr>, String> {
            match text.as_deref() {
                None | Some("") => Ok(None),
                Some(text) => text.parse::<IpAddr>().map(Some).map_err(|error| {
                    format!("node {} ipv{f4} {text:?}: {error}", spec.name, f4 = family)
                }),
            }
        };

        let ipv4 = parse_ip(&spec.ipv4, "4")?;
        let ipv6 = parse_ip(&spec.ipv6, "6")?;

        let parse_routes = |routes: &[String], kind: &str| -> Result<Vec<Prefix>, String> {
            routes
                .iter()
                .map(|route| {
                    types::parse_prefix(route).map_err(|error| {
                        format!("node {} {kind} route {route:?}: {error}", spec.name)
                    })
                })
                .collect()
        };

        let approved_routes = parse_routes(&spec.approved_routes, "approved")?;
        let announced_routes = parse_routes(&spec.announced_routes, "announced")?;

        let user_id = if spec.tags.is_empty() {
            spec.user_id
        } else {
            None
        };

        if let Some(uid) = user_id
            && !users.iter().any(|user| user.id == uid)
        {
            return Err(format!(
                "node {}: user {uid} is not in the fixture users",
                spec.name
            ));
        }

        out.push(Node {
            id: spec.id,
            given_name: spec.name.clone(),
            ipv4,
            ipv6,
            tags: spec.tags.clone(),
            user_id,
            approved_routes,
            announced_routes,
            approved: spec.approved,
        });
    }

    Ok(out)
}

fn fixture_policy_bytes(value: Option<&Json>) -> Result<Vec<u8>, String> {
    match value {
        None | Some(Json::Null) => Ok(Vec::new()),
        Some(Json::String(text)) => Ok(text.as_bytes().to_vec()),
        Some(other) => serde_json::to_vec(other).map_err(|error| error.to_string()),
    }
}

fn bool_bit(value: bool) -> &'static str {
    if value { "1" } else { "0" }
}

fn write_count_join(out: &mut String, label: &str, values: &[String]) {
    if values.is_empty() {
        let _ = writeln!(out, "{label} 0");

        return;
    }

    let _ = writeln!(out, "{label} {} {}", values.len(), values.join(" "));
}

fn write_count_join_ints(out: &mut String, label: &str, values: &[i64]) {
    let parts: Vec<String> = values.iter().map(ToString::to_string).collect();

    write_count_join(out, label, &parts);
}

fn write_prefix_line(out: &mut String, label: &str, prefixes: &[Prefix]) {
    let parts: Vec<String> = prefixes.iter().map(ToString::to_string).collect();

    write_count_join(out, label, &parts);
}

fn raw_message_list_text(values: Option<&Vec<RawMessage>>) -> String {
    let Some(values) = values else {
        return String::from("null");
    };

    let parts: Vec<String> = values
        .iter()
        .map(|raw| {
            if raw.is_null() || raw.as_str().is_empty() {
                String::from("null")
            } else {
                raw.as_str().to_owned()
            }
        })
        .collect();

    format!("[{}]", parts.join(","))
}

fn write_ssh_policy_rules(out: &mut String, rules: &[SSHRule]) {
    for (index, rule) in rules.iter().enumerate() {
        let _ = writeln!(out, "rule {index}");

        let principals = rule.principals.as_deref().unwrap_or_default();
        let _ = writeln!(out, "principals {}", principals.len());
        for principal in principals {
            let _ = writeln!(out, "principal {}", principal.node_ip);
        }

        let ssh_users = rule.ssh_users.as_ref();
        let _ = writeln!(out, "sshUsers {}", ssh_users.map_or(0, BTreeMap::len));
        if let Some(ssh_users) = ssh_users {
            for (key, value) in ssh_users {
                let _ = writeln!(out, "sshUser {key}|{value}");
            }
        }

        let action: SSHAction = rule.action.clone().unwrap_or_default();
        let session = action.session_duration.unwrap_or(0);
        let recorders = action.recorders.as_ref().map_or(0, Vec::len);
        let on_recording = action.on_recording_failure.is_some();

        let _ = writeln!(
            out,
            "action reject={} accept={} sessionDuration={} allowAgentForwarding={} holdAndDelegate={} allowLocalPortForwarding={} allowRemotePortForwarding={} message={} recorders={} onRecordingFailure={}",
            action.reject,
            action.accept,
            session,
            action.allow_agent_forwarding,
            action.hold_and_delegate,
            action.allow_local_port_forwarding,
            action.allow_remote_port_forwarding,
            action.message,
            recorders,
            on_recording
        );

        let accept_env = rule.accept_env.as_deref().unwrap_or_default();
        let _ = writeln!(out, "acceptEnv {}", accept_env.len());
        for env in accept_env {
            let _ = writeln!(out, "env {env}");
        }
    }
}

/// One rule as `huscan -filter` and `huscan -manager` print it.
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
            state_rs::policy::compile::proto_key(&rule.ip_proto),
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
        state_rs::policy::compile::proto_key(&rule.ip_proto),
        destinations.join(","),
    )
}

fn find_node(nodes: &[Node], id: i64) -> Option<&Node> {
    nodes.iter().find(|node| node.id == id)
}

fn select_nodes(nodes: &[Node], node_ids: Option<&[i64]>) -> Result<Vec<Node>, String> {
    let Some(ids) = node_ids else {
        return Ok(nodes.to_vec());
    };

    let mut selected = Vec::with_capacity(ids.len());

    for id in ids {
        let node =
            find_node(nodes, *id).ok_or_else(|| format!("node {id} is not in the fixture"))?;

        selected.push(node.clone());
    }

    Ok(selected)
}

fn step_node(step: &FixtureStep, nodes: &[Node], users: &[User]) -> Result<Node, String> {
    if let Some(spec) = step.node.as_ref() {
        let mut built = fixture_nodes(std::slice::from_ref(spec), users)?;

        return built
            .pop()
            .ok_or_else(|| String::from("the step node is empty"));
    }

    find_node(nodes, step.node_id.unwrap_or_default())
        .cloned()
        .ok_or_else(|| String::from("the step node is not in the fixture"))
}

#[allow(clippy::too_many_lines)] // one arm per fixture step operation
fn run_fixture(fixture: &Fixture) -> Result<String, String> {
    let policy_bytes = fixture_policy_bytes(fixture.policy.as_ref())?;
    let mut users = fixture_users(&fixture.users);
    let mut nodes = fixture_nodes(&fixture.nodes, &users)?;

    let Ok(manager) = PolicyManager::new(&policy_bytes, users.clone(), nodes.clone()) else {
        return Ok(String::from("init err\n"));
    };

    let mut out = String::from("init ok\n");

    for step in &fixture.steps {
        match step.op.as_str() {
            "dump" => {
                let _ = writeln!(out, "version {}", manager.version());
                write_count_join(&mut out, "ambiguous", &manager.ambiguous_users());
                write_count_join(&mut out, "policy_tags", &manager.policy_tags());

                if let Some(dm) = manager.derp_map() {
                    let regions = dm.regions.as_ref().map_or(0, BTreeMap::len);
                    let _ = writeln!(out, "derp 1 {regions}");
                } else {
                    let _ = writeln!(out, "derp 0 0");
                }

                let _ = writeln!(out, "generation {}", manager.nodes_generation());
                let _ = writeln!(out, "nodes {}", nodes.len());

                for node in &nodes {
                    let _ = writeln!(
                        out,
                        "node {} {} recompute={} via={}",
                        node.id,
                        node.given_name,
                        bool_bit(manager.node_needs_peer_recompute(node)),
                        bool_bit(manager.node_is_via_target(node)),
                    );

                    let caps = manager.node_cap_map(node.id).unwrap_or_default();
                    let _ = writeln!(out, "node_caps {} {}", node.id, caps.len());

                    for (name, values) in &caps {
                        let _ = writeln!(
                            out,
                            "cap {} {} {}",
                            node.id,
                            name,
                            raw_message_list_text(values.as_ref())
                        );
                    }
                }
            }
            "set_policy" => {
                let Ok(bytes) = fixture_policy_bytes(step.policy.as_ref()) else {
                    out.push_str("set_policy err\n");

                    continue;
                };

                match manager.set_policy(&bytes) {
                    Ok(changed) => {
                        let _ = writeln!(out, "set_policy ok {}", bool_bit(changed));
                    }
                    Err(_) => out.push_str("set_policy err\n"),
                }
            }
            "set_users" => {
                let new_users = fixture_users(step.users.as_deref().unwrap_or_default());

                match manager.set_users(new_users.clone()) {
                    Ok((policy_changed, peers_changed)) => {
                        users = new_users;
                        let _ = writeln!(
                            out,
                            "set_users ok policy={} peers={}",
                            bool_bit(policy_changed),
                            bool_bit(peers_changed)
                        );
                    }
                    Err(_) => out.push_str("set_users err\n"),
                }
            }
            "set_nodes" => {
                let Ok(new_nodes) =
                    fixture_nodes(step.nodes.as_deref().unwrap_or_default(), &users)
                else {
                    out.push_str("set_nodes err\n");

                    continue;
                };

                match manager.set_nodes(new_nodes.clone()) {
                    Ok(changed) => {
                        nodes = new_nodes;
                        let _ = writeln!(out, "set_nodes ok {}", bool_bit(changed));
                    }
                    Err(_) => out.push_str("set_nodes err\n"),
                }
            }
            "ssh_policy" => {
                let Some(node) = find_node(&nodes, step.node_id.unwrap_or_default()) else {
                    out.push_str("ssh_policy err\n");

                    continue;
                };

                match manager.ssh_policy(step.base_url.as_deref().unwrap_or_default(), node) {
                    Ok(policy) => {
                        let rules = policy.rules.unwrap_or_default();
                        let _ = writeln!(out, "ssh_policy ok {}", rules.len());
                        write_ssh_policy_rules(&mut out, &rules);
                    }
                    Err(_) => out.push_str("ssh_policy err\n"),
                }
            }
            "ssh_check" => {
                let (period, matched) = manager.ssh_check_params(
                    step.src_id.unwrap_or_default(),
                    step.dst_id.unwrap_or_default(),
                    step.local_user.as_deref().unwrap_or_default(),
                );
                let _ = writeln!(out, "ssh_check {period} {}", bool_bit(matched));
            }
            "via_routes" => {
                let viewer = find_node(&nodes, step.viewer_id.unwrap_or_default());
                let peer = find_node(&nodes, step.peer_id.unwrap_or_default());

                let (Some(viewer), Some(peer)) = (viewer, peer) else {
                    out.push_str("via_routes err\n");

                    continue;
                };

                let result = manager.via_routes_for_peer(viewer, peer);
                write_prefix_line(&mut out, "via include", &result.include);
                write_prefix_line(&mut out, "via exclude", &result.exclude);
                write_prefix_line(&mut out, "via use_primary", &result.use_primary);
            }
            "clear_router_session" => {
                manager.set_router_session(None);
                out.push_str("router_session ok\n");
            }
            "set_router_session" => {
                let sessions = step.sessions.as_deref().unwrap_or_default();
                let mut parsed = BTreeMap::new();
                let mut bad = false;

                for session in sessions {
                    if let Ok(since) = chrono::DateTime::parse_from_rfc3339(&session.since) {
                        parsed.insert(session.node_id, since.with_timezone(&chrono::Utc));
                    } else {
                        bad = true;

                        break;
                    }
                }

                if bad {
                    out.push_str("router_session err\n");

                    continue;
                }

                manager.set_router_session(Some(Box::new(move |id| parsed.get(&id).copied())));
                out.push_str("router_session ok\n");
            }
            "drain_caps" => {
                let mut ids = manager.nodes_with_changed_cap_map();
                ids.sort_unstable();
                write_count_join_ints(&mut out, "drain_caps", &ids);
            }
            "filter_for_node" => {
                let Some(node) = find_node(&nodes, step.node_id.unwrap_or_default()) else {
                    out.push_str("filter_for_node err\n");

                    continue;
                };

                let rules = manager.filter_for_node(node);
                let _ = writeln!(out, "filter_for_node {}", rules.len());

                for rule in &rules {
                    let _ = writeln!(out, "{}", rule_text(rule));
                }
            }
            "matchers_for_node" => {
                let Some(node) = find_node(&nodes, step.node_id.unwrap_or_default()) else {
                    out.push_str("matchers_for_node err\n");

                    continue;
                };

                let matchers = manager.matchers_for_node(node);
                let _ = writeln!(out, "matchers_for_node {}", matchers.len());

                for (index, matcher) in matchers.iter().enumerate() {
                    let _ = writeln!(
                        out,
                        "match {index} internet={} capinternet={}",
                        bool_bit(matcher.dests_is_the_internet()),
                        bool_bit(matcher.cap_dests_is_the_internet())
                    );
                    out.push_str(&matcher.debug_string());
                }
            }
            "build_peer_map" => {
                let Ok(selected) = select_nodes(&nodes, step.node_ids.as_deref()) else {
                    out.push_str("build_peer_map err\n");

                    continue;
                };

                let peer_map = manager.build_peer_map(&selected);

                for (id, peers) in &peer_map {
                    let parts: Vec<String> = peers.iter().map(ToString::to_string).collect();
                    write_count_join(&mut out, &format!("build_peer_map {id}"), &parts);
                }
            }
            "node_can_have_tag" => match step_node(step, &nodes, &users) {
                Ok(node) => {
                    let _ = writeln!(
                        out,
                        "node_can_have_tag {}",
                        bool_bit(
                            manager
                                .node_can_have_tag(&node, step.tag.as_deref().unwrap_or_default())
                        )
                    );
                }
                Err(_) => out.push_str("node_can_have_tag err\n"),
            },
            "user_can_have_tag" => {
                let user_id = step.user_id.unwrap_or_default();
                let user = users.iter().find(|user| user.id == user_id);

                match user {
                    Some(user) => {
                        let _ =
                            writeln!(
                                out,
                                "user_can_have_tag {}",
                                bool_bit(manager.user_can_have_tag(
                                    user,
                                    step.tag.as_deref().unwrap_or_default()
                                ))
                            );
                    }
                    None => out.push_str("user_can_have_tag err\n"),
                }
            }
            "node_can_approve_route" => {
                let Some(node) = find_node(&nodes, step.node_id.unwrap_or_default()) else {
                    out.push_str("node_can_approve_route err\n");

                    continue;
                };

                let Ok(prefix) = types::parse_prefix(step.route.as_deref().unwrap_or_default())
                else {
                    out.push_str("node_can_approve_route err\n");

                    continue;
                };

                let _ = writeln!(
                    out,
                    "node_can_approve_route {}",
                    bool_bit(manager.node_can_approve_route(node, prefix))
                );
            }
            "tag_exists" => {
                let _ = writeln!(
                    out,
                    "tag_exists {}",
                    bool_bit(manager.tag_exists(step.tag.as_deref().unwrap_or_default()))
                );
            }
            "undefined_tag" => {
                let tags = step.tags.clone().unwrap_or_default();

                if let Some(tag) = manager.undefined_tag(&tags) {
                    let _ = writeln!(out, "undefined_tag 1 {tag}");
                } else {
                    out.push_str("undefined_tag 0\n");
                }
            }
            "tags_owned_by_tags" => {
                let owner_tags = step.owner_tags.clone().unwrap_or_default();
                let owned = manager.tags_owned_by_tags(&owner_tags);
                write_count_join(&mut out, "tags_owned_by_tags", &owned);
            }
            "node_cap_maps_for_peers" => {
                let Ok(selected) = select_nodes(&nodes, step.node_ids.as_deref()) else {
                    out.push_str("node_cap_maps_for_peers err\n");

                    continue;
                };

                let Some(caps) = manager.node_cap_maps_for_peers(&selected) else {
                    out.push_str("node_cap_maps_for_peers nil\n");

                    continue;
                };

                let _ = writeln!(out, "node_cap_maps_for_peers {}", caps.len());

                for (id, cap_map) in &caps {
                    let _: &NodeCapMap = cap_map;
                    let _ = writeln!(out, "peer_caps {id} {}", cap_map.len());

                    for (name, values) in cap_map {
                        let _ = writeln!(
                            out,
                            "cap {} {}",
                            name,
                            raw_message_list_text(values.as_ref())
                        );
                    }
                }
            }
            other => {
                let _ = writeln!(out, "unknown op {other}");
            }
        }
    }

    Ok(out)
}

/// Compares the port's dump of every fixture in `tests/fixtures/policy-manager/`.
#[test]
fn the_manager_fixtures_match_the_original() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("policy-manager");

    let Some(files) = fixtures(&dir) else {
        return;
    };

    let answers = the_original(&files);
    let mut compared = 0;

    for (path, answer) in files.iter().zip(&answers) {
        let content = std::fs::read(path)
            .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
        let standard = state_rs::policy::hujson::standardize(&content)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let fixture: Fixture = serde_json::from_slice(&standard)
            .unwrap_or_else(|error| panic!("{}: fixture: {error}", path.display()));

        let ours =
            run_fixture(&fixture).unwrap_or_else(|error| panic!("{}: {error}", path.display()));

        compare(path, answer, &ours);
        compared += 1;
    }

    eprintln!("policy manager: {compared} fixtures compared byte for byte");
}
