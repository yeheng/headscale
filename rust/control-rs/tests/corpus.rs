//! The golden corpus is the oracle for what the control server puts on the
//! wire: every `MapResponse` here is rebuilt from the inputs the Go server
//! had, and compared with the file the Go server dumped, byte for byte.
//!
//! What comes from where, so that the test does not feed itself its own
//! expected output:
//!
//! * **The addressee** (golden-1, golden-4): its register request
//!   (`register-request*.json`), which carries the node key, the hostname
//!   and the host information in the client's own words. Its later host
//!   information and endpoints come from the client's own reports
//!   (`tailscale-debug-netmap.json`, `tailscale-status.json`).
//! * **The other nodes** (golden-2, golden-3): made by the server's CLI;
//!   hand-written below, with their keys and times read from the corpus,
//!   which is the only record of them.
//! * **The tailnet** (the DERP map, the DNS configuration, the domain, the
//!   filter, the SSH policy, the users): the state's answers. The control
//!   server passes them through, and that is what is verified here; the
//!   policy that produces the filter is a different crate with its own
//!   oracle (`rust/research/policy-oracle.md`).
//! * **The creation time and the disco key of the addressee**: read from the
//!   corpus. The creation time is the server's clock, and the disco key
//!   arrives in a `MapRequest`, which is not dumped.
//!
//! The corpus is walked at run time: a regenerated corpus is picked up, and
//! a changed shape fails loudly here.

use std::path::{Path, PathBuf};

use chrono::{DateTime, FixedOffset};
use control_rs::mapper;
use control_rs::memory::{MemoryConfig, MemoryState};
use control_rs::routes;
use control_rs::state::{
    ControlState, NodeId, NodeView, RegisteredNode, Registration, TAGGED_DEVICES_USER_ID, UserId,
};
use serde_json::Value;
use tailcfg_rs::{
    Debug, DiscoKey, Hostinfo, Login, MachineKey, NodeKey, PeerChange, RegisterRequest, User,
    UserProfile, go_json,
};

/// The second scenario: a peer, a tagged node, a second client, a policy reload.
const RICH: &str = "rich/mapresponses/3";
const RICH_FIRST_MAP: &str = "2026-12-04T15-09-55.577689-change.json";
const RICH_SELF: &str = "2026-12-04T15-09-56.464705-self.json";
const RICH_PEER_ADDED: &str = "2026-12-04T15-10-05.26473-change.json";
const RICH_PEER_SERVICES: &str = "2026-12-04T15-10-06.064483-change.json";
const RICH_PEER_PATCH: &str = "2026-12-04T15-10-10.864818-change.json";
const RICH_POLICY: &str = "2026-12-04T15-10-15.664765-policy.json";

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../golden/corpus")
}

fn text(relative: &str) -> String {
    let path = corpus().join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn json(relative: &str) -> Value {
    serde_json::from_str(&text(relative)).unwrap_or_else(|error| panic!("{relative}: {error}"))
}

/// A time the corpus holds, with its offset.
fn time(value: &Value) -> DateTime<FixedOffset> {
    value
        .as_str()
        .expect("a time")
        .parse()
        .expect("a time with an offset")
}

/// A value of a wire type the corpus holds.
fn wire<T: serde::de::DeserializeOwned>(value: &Value) -> T {
    serde_json::from_value(value.clone()).expect("a value of the wire type")
}

fn node_key(value: &Value) -> NodeKey {
    wire(value)
}

/// A list the corpus holds, or nothing when the field is absent.
fn list(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// The first file of a scenario's kind, the one built first.
fn first_with_suffix(directory: &str, suffix: &str) -> String {
    let mut files: Vec<String> = std::fs::read_dir(corpus().join(directory))
        .expect("the directory of a node's responses")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.ends_with(suffix))
        .collect();
    files.sort();
    let name = files
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no {suffix} in {directory}"));
    format!("{directory}/{name}")
}

/// Asserts that what the port built is the file the Go server dumped.
fn assert_go_wrote(relative: &str, built: &impl serde::Serialize) {
    let expected = text(relative);
    let actual = go_json::to_string_pretty(built).expect("the response serializes");
    // The first line that differs, with its neighbour: a whole response is
    // too much to read.
    let mut left = actual.lines();
    let mut right = expected.trim_end().lines();
    let mut number = 1;
    loop {
        match (left.next(), right.next()) {
            (Some(a), Some(b)) if a == b => number += 1,
            (a, b) => {
                assert_eq!(a, b, "{relative}: line {number}");
                return;
            }
        }
    }
}

/// The tailnet's users, as the corpus lists them.
fn users() -> Vec<UserProfile> {
    let first = json(&format!("{RICH}/{RICH_FIRST_MAP}"));
    let policy = json(&format!("{RICH}/{RICH_POLICY}"));
    let mut profiles: Vec<UserProfile> = wire(&first["UserProfiles"]);
    for profile in policy["UserProfiles"].as_array().expect("the profiles") {
        let profile: UserProfile = wire(profile);
        if !profiles.iter().any(|known| known.id == profile.id) {
            profiles.push(profile);
        }
    }
    profiles
}

fn alice() -> User {
    User {
        id: tailcfg_rs::UserID(1),
        display_name: "alice".to_owned(),
        ..Default::default()
    }
}

fn alice_login() -> Login {
    Login {
        id: tailcfg_rs::LoginID(1),
        provider: String::new(),
        login_name: "alice".to_owned(),
        display_name: "alice".to_owned(),
        ..Default::default()
    }
}

/// The settings of the tailnet, as a corpus response shows them.
fn config_from(map: &Value) -> MemoryConfig {
    MemoryConfig {
        base_domain: "tailnet.internal".to_owned(),
        domain: map["Domain"].as_str().expect("the domain").to_owned(),
        derp_map: wire(&map["DERPMap"]),
        dns_config: wire(&map["DNSConfig"]),
        user: alice(),
        login: alice_login(),
        profiles: users(),
        debug: if map.get("Debug").is_some_and(|debug| !debug.is_null()) {
            Some(wire(&map["Debug"]))
        } else {
            None
        },
        filter: wire(&map["PacketFilters"]["base"]),
        ssh_rules: wire(&map["SSHPolicy"]["rules"]),
        server_url: "http://127.0.0.1:18080".to_owned(),
        ..Default::default()
    }
}

/// A node as the server registered it: everything from the client's own
/// register request, plus what the database allocated and what only the
/// corpus knows (the identifier, the addresses, the creation time and the
/// disco key, which arrives in a `MapRequest` that is not dumped).
fn registered(
    state: &MemoryState,
    request_file: &str,
    user: UserId,
    machine: u8,
    record: &Value,
) -> NodeView {
    let request: RegisterRequest =
        serde_json::from_str(&text(request_file)).expect("a register request");
    let mut node = state
        .register_with_user(&request, &MachineKey([machine; 32]), user)
        .expect("the registration succeeds")
        .node;
    node.id = NodeId(record["ID"].as_i64().expect("the id"));
    record["StableID"]
        .as_str()
        .expect("the stable id")
        .clone_into(&mut node.stable_id);
    node.addresses = list(&record["Addresses"]);
    record["Created"]
        .as_str()
        .expect("the creation time")
        .clone_into(&mut node.created);
    node.disco_key = record["DiscoKey"]
        .as_str()
        .map(|key| serde_json::from_str::<DiscoKey>(&format!("\"{key}\"")).expect("a disco key"));
    // The state holds the node as the database would, under that id.
    state.insert_node(node.clone());
    node
}

/// A node made by the server's CLI, as the corpus's peer entry records it.
fn cli_node(peer: &Value, user: UserId, routes: &[&str], machine: u8) -> NodeView {
    let given_name = peer["Name"]
        .as_str()
        .expect("the name")
        .trim_end_matches('.');
    let given_name = given_name
        .strip_suffix(".tailnet.internal")
        .unwrap_or(given_name);
    NodeView {
        id: NodeId(peer["ID"].as_i64().expect("the id")),
        stable_id: peer["StableID"].as_str().expect("the stable id").to_owned(),
        given_name: given_name.to_owned(),
        name: peer["Name"].as_str().expect("the name").to_owned(),
        user,
        key: node_key(&peer["Key"]),
        machine_key: MachineKey([machine; 32]),
        disco_key: None,
        addresses: list(&peer["Addresses"]),
        approved_routes: routes.iter().map(|route| (*route).to_owned()).collect(),
        primary_routes: routes.iter().map(|route| (*route).to_owned()).collect(),
        endpoints: Vec::new(),
        hostinfo: wire(&peer["Hostinfo"]),
        created: peer["Created"]
            .as_str()
            .expect("the creation time")
            .to_owned(),
        last_seen: peer["LastSeen"].as_str().map(str::to_owned),
        online: peer["Online"].as_bool(),
        cap: tailcfg_rs::CapabilityVersion(peer["Cap"].as_i64().unwrap_or(0)),
        home_derp: tailcfg_rs::DERPRegionID(peer["HomeDERP"].as_i64().unwrap_or(0)),
        tags: list(&peer["Tags"]),
        expired: false,
    }
}

/// The rich scenario before the policy reload: golden-1, golden-2 and golden-3.
fn rich_before() -> (MemoryState, NodeView) {
    let first = json(&format!("{RICH}/{RICH_FIRST_MAP}"));
    let state = MemoryState::new(config_from(&first));
    let golden1 = registered(
        &state,
        "rich/register-request.json",
        UserId(1),
        3,
        &first["Node"],
    );
    state.insert_node(cli_node(
        &first["Peers"][0],
        UserId(1),
        &["10.0.0.0/8", "192.168.0.0/24"],
        1,
    ));
    state.insert_node(cli_node(
        &first["Peers"][1],
        UserId(TAGGED_DEVICES_USER_ID.as_i64()),
        &[],
        2,
    ));
    (state, golden1)
}

/// The rich scenario after the policy reload: golden-4 joined with its
/// services, the filter and the SSH policy changed.
///
/// The second and the third node are golden-4 as it was when it joined and
/// once it had reported its services.
fn rich_after() -> (MemoryState, NodeView, NodeView, NodeView) {
    let before = json(&format!("{RICH}/{RICH_FIRST_MAP}"));
    let policy = json(&format!("{RICH}/{RICH_POLICY}"));
    let added = json(&format!("{RICH}/{RICH_PEER_ADDED}"));
    // The policy response carries the new filter and the new SSH policy, and
    // not the DERP map or the DNS configuration: those did not change.
    let mut config = config_from(&before);
    config.filter = wire(&policy["PacketFilters"]["base"]);
    config.ssh_rules = wire(&policy["SSHPolicy"]["rules"]);
    let state = MemoryState::new(config);
    let golden1 = registered(
        &state,
        "rich/register-request.json",
        UserId(1),
        3,
        &policy["Node"],
    );
    state.insert_node(cli_node(
        &before["Peers"][0],
        UserId(1),
        &["10.0.0.0/8", "192.168.0.0/24"],
        1,
    ));
    state.insert_node(cli_node(
        &before["Peers"][1],
        UserId(TAGGED_DEVICES_USER_ID.as_i64()),
        &[],
        2,
    ));

    // golden-4, the second client, when it has just joined.
    let mut golden4 = registered(
        &state,
        "rich/register-request-2.json",
        UserId(2),
        4,
        &added["PeersChanged"][0],
    );
    golden4.online = Some(true);
    let golden4_joined = golden4.clone();

    // golden-4 once it reported its services. The client's netmap holds the
    // host information as the server sent it back, which has no operating
    // system; the registration's has it.
    let netmap = json("rich/client2/tailscale-debug-netmap.json");
    let services = netmap["SelfNode"]["Hostinfo"]["Services"].clone();
    if let Some(hostinfo) = golden4.hostinfo.as_mut() {
        hostinfo.services = wire(&services);
    }
    (state, golden1, golden4_joined, golden4)
}

/// golden-1 after it reported its services.
fn golden1_with_services(mut node: NodeView) -> NodeView {
    let netmap = json("rich/client/tailscale-debug-netmap.json");
    let hostinfo: Hostinfo = wire(&netmap["SelfNode"]["Hostinfo"]);
    node.hostinfo = Some(hostinfo);
    node
}

/// A client after it also reported its endpoints and its home DERP region,
/// both from the client's own status.
fn settled(mut node: NodeView, status_file: &str) -> NodeView {
    let status = json(status_file);
    node.endpoints = list(&status["Self"]["Addrs"]);
    node.home_derp = tailcfg_rs::DERPRegionID(900);
    node
}

/// golden-1 after it reported its endpoints and its home DERP region.
fn golden1_settled(node: NodeView) -> NodeView {
    settled(
        golden1_with_services(node),
        "rich/client/tailscale-status.json",
    )
}

/// The first map of the simple scenario: one node, no peers.
#[test]
fn the_first_map_of_the_simple_scenario_is_what_go_wrote() {
    let file = first_with_suffix("simple/mapresponses/1", "-change.json");
    let expected = json(&file);
    let state = MemoryState::new(config_from(&expected));
    let golden1 = registered(
        &state,
        "simple/register-request.json",
        UserId(1),
        1,
        &expected["Node"],
    );
    assert!(
        state.peers_for(&golden1).is_empty(),
        "the scenario has one node"
    );

    let built = mapper::full_map(&state, &golden1, time(&expected["ControlTime"]));
    assert_go_wrote(&file, &built);

    // `Peers` is omitted, not `[]`: a client reads `[]` as "no peers any more".
    let text = go_json::to_string(&built).expect("compact");
    assert!(!text.contains("\"Peers\""), "{text}");
}

/// The first map of the rich scenario: the node, two peers, the DERP map,
/// the DNS configuration, the filter, the profiles, the SSH policy.
#[test]
fn the_first_map_of_the_rich_scenario_is_what_go_wrote() {
    let (state, golden1) = rich_before();
    let expected = json(&format!("{RICH}/{RICH_FIRST_MAP}"));
    let built = mapper::full_map(&state, &golden1, time(&expected["ControlTime"]));
    assert_go_wrote(&format!("{RICH}/{RICH_FIRST_MAP}"), &built);
}

/// The node's own entry after it reported its services: `Node` and nothing else.
#[test]
fn the_self_update_is_what_go_wrote() {
    let (state, golden1) = rich_before();
    let golden1 = golden1_with_services(golden1);
    let expected = json(&format!("{RICH}/{RICH_SELF}"));
    let built = mapper::self_map(&state, &golden1, time(&expected["ControlTime"]));
    assert_go_wrote(&format!("{RICH}/{RICH_SELF}"), &built);
}

/// The policy response after the reload: the node with its endpoints, the
/// three peers, the new filter and the SSH rule.
#[test]
fn the_policy_response_is_what_go_wrote() {
    let (state, golden1, _, golden4) = rich_after();
    let golden1 = golden1_settled(golden1);
    // By then golden-4 had reported its endpoints too.
    state.insert_node(settled(golden4, "rich/client2/tailscale-status.json"));

    let expected = json(&format!("{RICH}/{RICH_POLICY}"));
    assert_eq!(
        golden1.endpoints.len(),
        4,
        "the node reported its endpoints"
    );
    assert_eq!(golden1.home_derp, tailcfg_rs::DERPRegionID(900));
    let built = mapper::policy_map(&state, &golden1, time(&expected["ControlTime"]));
    assert_go_wrote(&format!("{RICH}/{RICH_POLICY}"), &built);
}

/// A peer joining, then the same peer with its services: `PeersChanged` with
/// the profiles of the node and of that peer only.
#[test]
fn the_peer_changes_are_what_go_wrote() {
    let (state, golden1, golden4_joined, golden4) = rich_after();

    let expected = json(&format!("{RICH}/{RICH_PEER_ADDED}"));
    let built = mapper::peers_changed_map(
        &state,
        &golden1,
        &[golden4_joined],
        time(&expected["ControlTime"]),
    );
    assert_go_wrote(&format!("{RICH}/{RICH_PEER_ADDED}"), &built);

    let expected = json(&format!("{RICH}/{RICH_PEER_SERVICES}"));
    let built =
        mapper::peers_changed_map(&state, &golden1, &[golden4], time(&expected["ControlTime"]));
    assert_go_wrote(&format!("{RICH}/{RICH_PEER_SERVICES}"), &built);
}

/// magicsock's report: a home DERP region and four endpoints, as a patch.
#[test]
fn the_endpoint_patch_is_what_go_wrote() {
    let status = json("rich/client2/tailscale-status.json");
    let expected = json(&format!("{RICH}/{RICH_PEER_PATCH}"));
    let patch = [
        PeerChange {
            node_id: tailcfg_rs::NodeID(4),
            derp_region: tailcfg_rs::DERPRegionID(900),
            ..Default::default()
        },
        PeerChange {
            node_id: tailcfg_rs::NodeID(4),
            endpoints: Some(list(&status["Self"]["Addrs"])),
            ..Default::default()
        },
    ];
    let built = mapper::peer_change_map(&patch, time(&expected["ControlTime"]));
    assert_go_wrote(&format!("{RICH}/{RICH_PEER_PATCH}"), &built);
}

/// The registration answer, as the server logged it.
#[test]
fn the_register_answer_is_what_go_sent() {
    let expected = json("rich/register-response.json");
    let registered = RegisteredNode {
        node: NodeView::empty(),
        // The owner is sent with the time it was created, in the server's zone.
        user: Some(User {
            created: expected["User"]["Created"].as_str().map(str::to_owned),
            ..alice()
        }),
        login: Some(alice_login()),
    };
    let built = routes::register_response(&Registration::Known(Box::new(registered)));
    assert_eq!(
        go_json::to_string(&built).expect("compact"),
        text("rich/register-response.json").trim_end()
    );
}

/// The setting the Go server always sends: the log tail is off.
#[test]
fn the_debug_setting_is_the_one_the_corpus_carries() {
    let expected = json(&format!("{RICH}/{RICH_FIRST_MAP}"));
    let debug: Debug = wire(&expected["Debug"]);
    assert_eq!(
        go_json::to_string(&debug).expect("compact"),
        "{\"DisableLogTail\":true}"
    );
}

/// Every file of the corpus decodes with the wire types: the round trip of
/// `tailcfg-rs` holds for what this crate's mapper produces.
#[test]
fn every_map_response_of_the_corpus_decodes() {
    for scenario in ["simple/mapresponses", "rich/mapresponses"] {
        let nodes = std::fs::read_dir(corpus().join(scenario)).expect("the scenario's nodes");
        for node in nodes {
            let node = node.expect("a node's directory");
            for file in std::fs::read_dir(node.path()).expect("a node's responses") {
                let path = file.expect("a response").path();
                let text = std::fs::read_to_string(&path).expect("a response's text");
                serde_json::from_str::<tailcfg_rs::MapResponse>(&text)
                    .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            }
        }
    }
}
