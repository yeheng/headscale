//! The state double the connection-layer tests ask.
//!
//! The double is a test fixture, not a state implementation: it answers the
//! `ControlState` trait with what a test puts into it. This file exercises the
//! double itself — the lookups, the peer list, the filter, the change feed and
//! the log of the map responses that were built — so that a later wave that
//! ports the mapper or the batcher can trust it.

mod support;

use std::sync::Arc;

use control_rs::state::{Change, ControlState, MapKind, NodeId, NodeView};
use support::{REGISTRATION_REFUSED, TestState, test_node};
use tailcfg_rs::{FilterRule, MachineKey, MapResponse, NetPortRange, PortRange};

/// A packet filter of its own, so the test can tell it from the default one.
fn a_filter() -> Vec<FilterRule> {
    vec![FilterRule {
        src_ips: Some(vec!["100.64.0.0/10".to_owned()]),
        src_bits: None,
        dst_ports: Some(vec![NetPortRange {
            ip: "100.64.0.0/10".to_owned(),
            bits: None,
            ports: PortRange::any(),
        }]),
        ip_proto: None,
        cap_grant: None,
    }]
}

#[tokio::test]
async fn the_double_finds_its_nodes() {
    let alice = test_node(1, "alice");
    let bob = test_node(2, "bob");
    let state = TestState::new(vec![alice.clone(), bob.clone()]);

    let found = state
        .node_by_id(alice.id)
        .expect("the node is found by its id");
    assert_eq!(found.name, "alice.example.test.");

    let found = state
        .node_by_node_key(&bob.key)
        .expect("the node is found by its node key");
    assert_eq!(found.id, bob.id);

    let found = state
        .node_by_machine_key(bob.machine_key.as_bytes())
        .expect("the node is found by its machine key");
    assert_eq!(found.id, bob.id);

    assert!(state.node_by_id(NodeId(99)).is_none());
    assert!(state.node_by_machine_key(&[0u8; 32]).is_none());
}

#[tokio::test]
async fn the_peers_are_the_other_nodes_sorted_by_id() {
    let alice = test_node(1, "alice");
    let bob = test_node(2, "bob");
    let carol = test_node(3, "carol");
    let state = TestState::new(vec![alice.clone(), bob.clone(), carol.clone()]);

    let peers = state.peers_for(&alice);
    assert_eq!(
        peers.iter().map(|peer| peer.id).collect::<Vec<NodeId>>(),
        vec![bob.id, carol.id]
    );

    // A test may hide a peer.
    state.set_visible_peers([bob.id]);
    let peers = state.peers_for(&alice);
    assert_eq!(
        peers.iter().map(|peer| peer.id).collect::<Vec<NodeId>>(),
        vec![bob.id]
    );

    // The node itself is never one of its peers.
    state.clear_visible_peers();
    assert!(
        !state
            .peers_for(&alice)
            .iter()
            .any(|peer| peer.id == alice.id)
    );
}

#[tokio::test]
async fn the_filter_is_the_one_the_test_configures() {
    let alice = test_node(1, "alice");
    let state = TestState::new(vec![alice.clone()]);

    // The default is the filter of a tailnet without a policy.
    assert_ne!(state.filter_for(&alice), [] as [FilterRule; 0]);

    state.set_filter(a_filter());
    let filter = state.filter_for(&alice);
    assert_eq!(filter.len(), 1);
    assert_eq!(
        filter[0].src_ips.as_deref(),
        Some(["100.64.0.0/10".to_owned()].as_slice())
    );
}

#[tokio::test]
async fn a_change_reaches_the_sessions() {
    let alice = test_node(1, "alice");
    let bob = test_node(2, "bob");
    let state = TestState::new(vec![alice.clone(), bob.clone()]);

    let mut feed = state.changes();
    state.notify_node_change(bob.id);

    let change = feed.recv().await.expect("the change arrives");
    assert_eq!(change, Change::Node(bob.id));

    // The feed is the real one: another change arrives too.
    state.notify(Change::Policy);
    let change = feed.recv().await.expect("the change arrives");
    assert_eq!(change, Change::Policy);
}

#[tokio::test]
async fn the_built_map_responses_are_logged() {
    let alice = test_node(1, "alice");
    let state = TestState::new(vec![alice.clone()]);

    assert!(state.built_responses().is_empty());

    let response = MapResponse {
        domain: "example.test".to_owned(),
        ..Default::default()
    };
    state.map_response_built(alice.id, MapKind::Full, &response);

    let built = state.built_responses();
    assert_eq!(built.len(), 1);
    assert_eq!(built[0].node, alice.id);
    assert_eq!(built[0].kind, MapKind::Full);
    assert_eq!(built[0].response.domain, "example.test");
}

#[tokio::test]
async fn the_double_works_behind_the_trait() {
    let alice = test_node(1, "alice");
    let state = Arc::new(TestState::new(vec![alice.clone()]));
    let as_trait: Arc<dyn ControlState> = state.clone();

    assert_eq!(as_trait.domain(), "example.test");
    assert_eq!(as_trait.base_domain(), "example.test");
    assert!(as_trait.node_by_id(alice.id).is_some());
    assert_eq!(as_trait.peers_for(&alice), [] as [NodeView; 0]);
    assert_eq!(
        as_trait.keep_alive(),
        control_rs::state::KEEP_ALIVE_INTERVAL
    );
}

#[tokio::test]
async fn a_tagged_node_belongs_to_the_tagged_devices_user() {
    let mut tagged = test_node(1, "tagged");
    tagged.tags = vec!["tag:server".to_owned()];
    let state = TestState::new(vec![tagged.clone()]);

    let (user, login) = state.owner_of(&tagged);
    assert_eq!(
        user.as_ref().map(|user| user.display_name.as_str()),
        Some("Tagged Devices")
    );
    assert_eq!(
        login.as_ref().map(|login| login.login_name.as_str()),
        Some("tagged-devices")
    );
}

#[tokio::test]
async fn the_registrations_are_refused_and_never_panic() {
    let alice = test_node(1, "alice");
    let state = TestState::new(vec![alice.clone()]);
    let request = tailcfg_rs::RegisterRequest {
        version: tailcfg_rs::CapabilityVersion(150),
        node_key: alice.key,
        ..Default::default()
    };
    let machine_key = MachineKey([7u8; 32]);

    let refused = state
        .register_with_key(&request, &machine_key)
        .expect_err("the registration is refused");
    assert_eq!(refused.message(), REGISTRATION_REFUSED);

    let refused = state
        .register_with_user(&request, &machine_key, alice.user)
        .expect_err("the registration is refused");
    assert_eq!(refused.message(), REGISTRATION_REFUSED);

    let refused = state
        .register_interactive(&request, &machine_key)
        .expect_err("the registration is refused");
    assert_eq!(refused.message(), REGISTRATION_REFUSED);

    let refused = state
        .followup(&request, &machine_key)
        .expect_err("the follow-up is refused");
    assert_eq!(refused.message(), REGISTRATION_REFUSED);

    let refused = state
        .expire_node(alice.id, "2026-01-01T00:00:00Z")
        .expect_err("the expiry is refused");
    assert_eq!(refused.message(), REGISTRATION_REFUSED);
}
