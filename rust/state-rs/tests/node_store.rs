//! `NodeStore` against the original: every fixture of
//! `tests/fixtures/node-store/` runs through the original's `NewNodeStore`
//! (`rust/harness/goread/cmd/huskan -nodestore`) and through
//! `state_rs::node_store`, and each step's answer is compared byte for byte.
//!
//! A fixture names its nodes, an adjacency rule and a list of steps: puts,
//! updates, deletes, the admin rename, the guarded writes and claims, and the
//! reads. The dump renders every node on one line, in the original's own
//! words for every error.
//!
//! Two things of the original walk Go maps and are not compared: its
//! `DebugString`, and which of two nodes sharing a machine key and a user
//! keeps the machine-key index's slot when their taggedness differs. A
//! fixture never puts two such nodes together; this port's slot is the node
//! with the lowest ID.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, OnceLock};

use serde::Deserialize;
use serde_json::Value as Json;
use state_rs::codec::{GoAddr, GoPrefix};
use state_rs::node_store::{NodeStore, NodeStoreError, PeersFunc, Snapshot};
use state_rs::time::GoTime;
use state_rs::types::{Node, test_node};
use tailcfg_rs::{MachineKey, NodeKey};

/// The variable that names a `huscan` binary to use instead of building one.
const HUSCAN_BIN: &str = "HEADSCALE_TEST_HUSCAN";

fn huscan_binary() -> &'static Path {
    static HUSCAN: OnceLock<PathBuf> = OnceLock::new();

    HUSCAN.get_or_init(|| {
        if let Some(named) = std::env::var_os(HUSCAN_BIN) {
            let named = PathBuf::from(named);
            assert!(named.is_file(), "{HUSCAN_BIN} names no file");

            return named;
        }

        let built = Path::new(env!("CARGO_MANIFEST_DIR")).join("../harness/bin/huscan");

        if built.is_file() {
            return built;
        }

        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../harness/goread");
        let binary = Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join("huscan");

        let output = Command::new("go")
            .arg("build")
            .arg("-o")
            .arg(&binary)
            .arg("./cmd/huscan")
            .current_dir(&source)
            .env("GOFLAGS", "-mod=mod")
            .env("GOPROXY", "off")
            .output()
            .expect("go build to start");

        assert!(
            output.status.success(),
            "go build: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        binary
    })
}

#[derive(Clone, Default, Deserialize)]
struct NodeSpec {
    id: i64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    ipv4: String,
    #[serde(default)]
    ipv6: String,
    #[serde(default)]
    tags: Option<Vec<String>>,
    user_id: Option<i64>,
    #[serde(default)]
    approved_routes: Vec<String>,
    announced_routes: Option<Vec<String>>,
    #[serde(default)]
    approved: bool,
    online: Option<bool>,
    #[serde(default)]
    unhealthy: bool,
    #[serde(default)]
    session_start: String,
    expiry: Option<String>,
    #[serde(default)]
    key_expiry_disabled: bool,
    #[serde(default)]
    machine_key: String,
    #[serde(default)]
    node_key: String,
}

#[derive(Clone, Default, Deserialize)]
struct Set {
    name: Option<String>,
    hostname: Option<String>,
    ipv4: Option<String>,
    ipv6: Option<String>,
    tags: Option<Vec<String>>,
    user_id: Option<i64>,
    #[serde(default)]
    clear_user: bool,
    approved_routes: Option<Vec<String>>,
    announced_routes: Option<Vec<String>>,
    approved: Option<bool>,
    online: Option<bool>,
    #[serde(default)]
    clear_online: bool,
    unhealthy: Option<bool>,
    session_start: Option<String>,
    expiry: Option<String>,
    #[serde(default)]
    clear_expiry: bool,
    key_expiry_disabled: Option<bool>,
    machine_key: Option<String>,
    node_key: Option<String>,
}

#[derive(Clone, Deserialize)]
struct Update {
    node_id: i64,
    set: Set,
}

#[derive(Clone, Deserialize)]
struct When {
    field: String,
    equals: bool,
}

#[derive(Clone, Default, Deserialize)]
struct Step {
    op: String,
    node: Option<Box<NodeSpec>>,
    #[serde(default)]
    node_id: i64,
    #[serde(default)]
    node_ids: Vec<i64>,
    set: Option<Box<Set>>,
    #[serde(default)]
    updates: Vec<Update>,
    #[serde(default)]
    name: String,
    #[serde(default)]
    revision: String,
    #[serde(default)]
    bump_name: bool,
    when: Option<When>,
    #[serde(default)]
    node_key: String,
    #[serde(default)]
    machine_key: String,
    user_id: Option<i64>,
    #[serde(default)]
    user_ids: Vec<i64>,
    #[serde(default)]
    route: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    after: i64,
}

#[derive(Clone, Deserialize)]
struct Fixture {
    peers: Json,
    #[serde(default)]
    nodes: Vec<NodeSpec>,
    #[serde(default)]
    steps: Vec<Step>,
}

fn prefixes(texts: &[String]) -> Vec<GoPrefix> {
    texts.iter().map(|text| GoPrefix::parse(text).expect("a prefix")).collect()
}

fn time(text: &str) -> Option<GoTime> {
    if text.is_empty() {
        return None;
    }

    Some(GoTime::parse(text).expect("a time"))
}

fn key(text: &str, prefix: &str, id: i64) -> [u8; 32] {
    let text = if text.is_empty() {
        format!("{id:064x}")
    } else {
        text.to_owned()
    };

    let parsed = if prefix == "mkey:" {
        MachineKey::parse(&format!("mkey:{text}")).expect("a machine key").0
    } else {
        NodeKey::parse(&format!("nodekey:{text}")).expect("a node key").0
    };

    parsed
}

/// `nsBuildNode`: a fixture node as the original's `types.Node`.
fn build_node(spec: &NodeSpec) -> Node {
    let mut node = test_node(spec.id, &spec.name);

    if !spec.hostname.is_empty() {
        node.hostname = spec.hostname.clone();
    }

    if !spec.ipv4.is_empty() {
        node.ipv4 = GoAddr::parse(&spec.ipv4);
    }

    if !spec.ipv6.is_empty() {
        node.ipv6 = GoAddr::parse(&spec.ipv6);
    }

    node.machine_key = MachineKey(key(&spec.machine_key, "mkey:", spec.id));
    node.node_key = NodeKey(key(&spec.node_key, "nodekey:", spec.id));
    node.tags = spec.tags.clone();
    node.user_id = spec.user_id;
    node.approved = spec.approved;
    node.is_online = spec.online;
    node.unhealthy = spec.unhealthy;
    node.key_expiry_disabled = spec.key_expiry_disabled;
    node.approved_routes = Some(prefixes(&spec.approved_routes));

    // A route is served once approved and announced; a fixture that names
    // only its approved routes announces them.
    let announced = spec.announced_routes.as_ref().unwrap_or(&spec.approved_routes);
    node.announced_routes = prefixes(announced);

    node.session_start = time(&spec.session_start);
    node.expiry = spec.expiry.as_deref().map(|text| time(text).unwrap_or_else(GoTime::zero));

    node
}

/// `nsApplySet`: the patch, inside an update closure.
fn apply_set(node: &mut Node, set: &Set) -> Result<(), String> {
    if let Some(name) = &set.name {
        node.given_name = name.clone();
    }

    if let Some(hostname) = &set.hostname {
        node.hostname = hostname.clone();
    }

    if let Some(ipv4) = &set.ipv4 {
        node.ipv4 = Some(
            GoAddr::parse(ipv4).ok_or_else(|| format!("invalid IPv4 address {ipv4:?}"))?,
        );
    }

    if let Some(ipv6) = &set.ipv6 {
        node.ipv6 = Some(
            GoAddr::parse(ipv6).ok_or_else(|| format!("invalid IPv6 address {ipv6:?}"))?,
        );
    }

    if let Some(tags) = &set.tags {
        node.tags = Some(tags.clone());
    }

    if set.user_id.is_some() {
        node.user_id = set.user_id;
    }

    if set.clear_user {
        node.user_id = None;
    }

    if let Some(routes) = &set.approved_routes {
        node.approved_routes = Some(prefixes(routes));
    }

    if let Some(routes) = &set.announced_routes {
        node.announced_routes = prefixes(routes);
    }

    if let Some(approved) = set.approved {
        node.approved = approved;
    }

    if set.online.is_some() {
        node.is_online = set.online;
    }

    if set.clear_online {
        node.is_online = None;
    }

    if let Some(unhealthy) = set.unhealthy {
        node.unhealthy = unhealthy;
    }

    if let Some(started) = &set.session_start {
        node.session_start = Some(
            time(started).ok_or_else(|| format!("invalid session start {started:?}"))?,
        );
    }

    if let Some(expiry) = &set.expiry {
        node.expiry = Some(time(expiry).ok_or_else(|| format!("invalid expiry {expiry:?}"))?);
    }

    if set.clear_expiry {
        node.expiry = None;
    }

    if let Some(disabled) = set.key_expiry_disabled {
        node.key_expiry_disabled = disabled;
    }

    if let Some(machine_key) = &set.machine_key {
        node.machine_key = MachineKey(key(machine_key, "mkey:", node.id));
    }

    if let Some(node_key) = &set.node_key {
        node.node_key = NodeKey(key(node_key, "nodekey:", node.id));
    }

    Ok(())
}

fn set_of(step: &Step) -> Set {
    step.set.as_deref().cloned().unwrap_or_default()
}

/// `nsPeersFunc`: the fixture's adjacency rule, IDs ascending.
fn peers_func(rule: &Json) -> PeersFunc {
    let rule = rule.clone();

    Arc::new(move |nodes: &[Node]| {
        let mut out: BTreeMap<i64, Vec<i64>> = BTreeMap::new();

        if let Some(explicit) = rule.get("explicit").and_then(Json::as_object) {
            for node in nodes {
                let ids: Vec<i64> = explicit
                    .get(&node.id.to_string())
                    .and_then(Json::as_array)
                    .map(|ids| ids.iter().filter_map(Json::as_i64).collect())
                    .unwrap_or_default();

                out.insert(node.id, ids);
            }

            return out;
        }

        let rule = rule.as_str().unwrap_or_default();

        for node in nodes {
            let peers: Vec<i64> = nodes
                .iter()
                .filter(|other| match rule {
                    "all" => other.id != node.id,
                    "same-user" => {
                        other.id != node.id && other.typed_user_id() == node.typed_user_id()
                    }
                    _ => false,
                })
                .map(|other| other.id)
                .collect();

            out.insert(node.id, peers);
        }

        out
    })
}

fn rfc3339(instant: chrono::DateTime<chrono::Utc>) -> String {
    instant.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn node_line(node: &Node) -> String {
    let tags: Vec<&str> = node.tags.iter().flatten().map(String::as_str).collect();

    let mut routes: Vec<&GoPrefix> = node.approved_routes.iter().flatten().collect();
    routes.sort_by(|a, b| state_rs::node_store::prefix_compare(a, b));
    let routes: Vec<String> = routes.iter().map(|route| route.to_string()).collect();

    let expiry = node
        .expiry
        .as_ref()
        .map_or_else(|| String::from("-"), |expiry| expiry.utc().timestamp().to_string());

    let session = node.session_start.as_ref().map_or_else(GoTime::zero, |t| t.clone());

    format!(
        "node {} name={} host={} user={} tags=[{}] approved={} online={} unhealthy={} session={} expiry={} routes=[{}] rev={}",
        node.id,
        node.given_name,
        node.hostname,
        node.typed_user_id(),
        tags.join(","),
        node.approved,
        node.online(),
        node.unhealthy,
        rfc3339(session.utc()),
        expiry,
        routes.join(","),
        node.revision()
    )
}

fn node_lines(out: &mut String, nodes: Vec<Node>) {
    let mut nodes = nodes;
    nodes.sort_by_key(|node| node.id);

    for node in nodes {
        out.push_str(&node_line(&node));
        out.push('\n');
    }
}

fn optional_line(out: &mut String, node: Option<Node>) {
    match node {
        Some(node) => {
            out.push_str(&node_line(&node));
            out.push('\n');
        }
        None => out.push_str("none\n"),
    }
}

fn join_ids(ids: &[i64]) -> String {
    ids.iter().map(ToString::to_string).collect::<Vec<_>>().join(",")
}

fn answered(out: &mut String, answer: Result<Option<Node>, NodeStoreError>) {
    match answer {
        Ok(Some(node)) => {
            out.push_str(&node_line(&node));
            out.push('\n');
        }
        Ok(None) => out.push_str("ok\n"),
        Err(error) => out.push_str(&format!("err {error}\n")),
    }
}

/// `nodeStoreCapture`: the fixture through this port's NodeStore.
fn ours(fixture: &Fixture) -> String {
    let nodes: Vec<Node> = fixture.nodes.iter().map(build_node).collect();
    let store = NodeStore::new(nodes, peers_func(&fixture.peers), 1, std::time::Duration::from_millis(1));
    store.start();

    let mut out = String::new();

    for (index, step) in fixture.steps.iter().enumerate() {
        out.push_str(&format!("step {index} {}\n", step.op));

        match step.op.as_str() {
            "put" => optional_line(&mut out, store.put_node(build_node(step.node.as_deref().expect("a node")))),
            "update" => {
                let set = set_of(step);
                let (pre, post) = store.update_node_diff(step.node_id, Box::new(move |node| {
                    let _ = apply_set(node, &set);
                }));

                out.push_str("pre ");
                optional_line(&mut out, pre);
                out.push_str("post ");
                optional_line(&mut out, post);
            }
            "update_multi" => {
                let updates: BTreeMap<i64, _> = step
                    .updates
                    .iter()
                    .map(|update| {
                        let set = update.set.clone();
                        (update.node_id, Box::new(move |node: &mut Node| { let _ = apply_set(node, &set); }) as _)
                    })
                    .collect();

                store.update_nodes(updates);
                node_lines(&mut out, store.list_nodes());
            }
            "delete" => out.push_str(&format!("peers [{}]\n", join_ids(&store.delete_node(step.node_id)))),
            "delete_multi" => {
                let updates: BTreeMap<i64, _> = step
                    .updates
                    .iter()
                    .map(|update| {
                        let set = update.set.clone();
                        (update.node_id, Box::new(move |node: &mut Node| { let _ = apply_set(node, &set); }) as _)
                    })
                    .collect();

                for (id, peers) in store.delete_nodes(&step.node_ids, updates) {
                    out.push_str(&format!("peers {id} [{}]\n", join_ids(&peers)));
                }
            }
            "set_name" => answered(&mut out, store.set_given_name(step.node_id, &step.name)),
            "update_if" => {
                let set = set_of(step);
                let check = Box::new(move |node: &mut Node| apply_set(node, &set));
                answered(
                    &mut out,
                    store.update_node_if(step.node_id, &step.revision, step.bump_name, check),
                );
            }
            "begin_delete_if" => answered(&mut out, store.begin_delete_if(step.node_id, &step.revision)),
            "begin_delete_when" => {
                let when = step.when.as_ref().expect("a when");
                let (field, equals) = (when.field.clone(), when.equals);
                let check = Box::new(move |node: &mut Node| {
                    let holds = match field.as_str() {
                        "unhealthy" => node.unhealthy == equals,
                        "approved" => node.approved == equals,
                        _ => return Err(format!("unknown when field {field:?}")),
                    };

                    if holds {
                        Ok(())
                    } else {
                        Err(String::from("check refused"))
                    }
                });

                answered(&mut out, store.begin_delete_when(step.node_id, check));
            }
            "cancel_delete" => {
                store.cancel_delete(step.node_id);
                out.push_str("ok\n");
            }
            "rebuild_peers" => {
                store.rebuild_peer_maps();
                out.push_str("ok\n");
            }
            "stop" => {
                store.stop();
                out.push_str("ok\n");
            }
            "is_stopped" => {
                // The original keeps the flag to itself; the harness asks it
                // through a guarded write's answer.
                let stopped = matches!(
                    store.update_node_if(0, "", false, Box::new(|_| Ok(()))),
                    Err(NodeStoreError::Stopped)
                );
                out.push_str(&format!("stopped {stopped}\n"));
            }
            "get" => optional_line(&mut out, store.get_node(step.node_id)),
            "get_by_key" => optional_line(
                &mut out,
                store.get_node_by_node_key(key(&step.node_key, "nodekey:", 0)),
            ),
            "tagged_by_machine_key" => node_lines(
                &mut out,
                store.get_tagged_nodes_by_machine_key(key(&step.machine_key, "mkey:", 0)),
            ),
            "machine_key_all_users" => {
                for (uid, node) in store.get_nodes_by_machine_key_all_users(key(&step.machine_key, "mkey:", 0)) {
                    out.push_str(&format!("user {uid} node {}\n", node.id));
                }
            }
            "list" => node_lines(&mut out, store.list_nodes()),
            "list_peers" => {
                let peers: Vec<i64> = store.list_peers(step.node_id).into_iter().map(|node| node.id).collect();
                out.push_str(&format!("peers [{}]\n", join_ids(&peers)));
            }
            "list_peer_ids" => out.push_str(&format!("peers [{}]\n", join_ids(&store.list_peer_ids(step.node_id)))),
            "list_by_user" => node_lines(&mut out, store.list_nodes_by_user(step.user_id.unwrap_or(0))),
            "list_by_users" => {
                let by_user = store.list_nodes_by_users(&step.user_ids);

                for uid in &step.user_ids {
                    out.push_str(&format!("user {uid}\n"));
                    node_lines(&mut out, by_user.get(uid).cloned().unwrap_or_default());
                }
            }
            "primary_routes_string" => out.push_str(&store.primary_routes_string()),
            "primary_route_for" => {
                let prefix = GoPrefix::parse(&step.route).expect("a prefix");

                match store.primary_route_for(&prefix) {
                    Some(id) => out.push_str(&format!("primary {id}\n")),
                    None => out.push_str("primary none\n"),
                }
            }
            "primary_routes_for_node" => {
                let routes: Vec<String> = store.primary_routes_for_node(step.node_id).iter().map(ToString::to_string).collect();
                out.push_str(&format!("routes [{}]\n", routes.join(",")));
            }
            "ha_nodes" => {
                for (prefix, ids) in store.ha_nodes() {
                    out.push_str(&format!("ha {prefix} [{}]\n", join_ids(&ids)));
                }
            }
            "is_node_healthy" => out.push_str(&format!("healthy {}\n", store.is_node_healthy(step.node_id))),
            "router_session" => {
                let (since, eligible) = store.router_session(step.node_id);
                out.push_str(&format!("session {} eligible {eligible}\n", rfc3339(since.utc())));
            }
            "nodes_after" => node_lines(&mut out, store.index().nodes_after(step.after).to_vec()),
            "nodes_with_tag" => node_lines(&mut out, store.index().nodes_with_tag(&step.tag)),
            "tags" => out.push_str(&format!("tags [{}]\n", store.index().tags().join(","))),
            other => out.push_str(&format!("err unknown op {other:?}\n")),
        }
    }

    store.stop();
    let _ = Snapshot::default();

    out
}

/// Every `*.hujson` of the fixture directory, sorted.
fn fixtures() -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/node-store");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("the fixtures to be listed")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "hujson"))
        .collect();
    files.sort();

    assert!(!files.is_empty(), "{} holds no fixture", dir.display());

    files
}

/// What the original answers for a fixture: its dump, without the marker line.
fn the_original(path: &Path) -> String {
    let output = Command::new(huscan_binary())
        .arg("-nodestore")
        .arg(path)
        .output()
        .expect("huskan to run");

    let said = String::from_utf8_lossy(&output.stdout).into_owned();

    said.lines()
        .skip_while(|line| line.starts_with("---"))
        .map(|line| format!("{line}\n"))
        .collect()
}

#[test]
fn the_node_store_fixtures_match_the_original() {
    for path in fixtures() {
        let text = std::fs::read_to_string(&path).expect("the fixture");
        let fixture: Fixture = serde_json::from_str(&text).expect("the fixture as JSON");
        let theirs = the_original(&path);
        let ours = ours(&fixture);

        assert_eq!(ours, theirs, "{}", path.display());
    }
}
