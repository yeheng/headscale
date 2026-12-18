//! The change algebra, against the original's own test file.
//!
//! Go's `hscontrol/types/change/change_test.go` is the specification: every
//! test in it is ported here with its assertions kept. Go uses reflection to
//! notice a field that no test classifies; Rust has no reflection, so the port
//! builds [`Change`] with an exhaustive struct literal, which a new field
//! breaks until it is classified.

use chrono::{DateTime, Duration, FixedOffset, Utc};
use control_rs::{NodeId, NodeView};
use state_rs::change;
use state_rs::change::{BOOL_FIELD_NAMES, Change, MergeError};
use tailcfg_rs::{DiscoKey, Hostinfo, NodeID, NodeKey, PeerChange, PingRequest};

/// The node under test.
const SELF: NodeId = NodeId(1);

/// Every field of [`Change`], in the order the original declares them.
const CHANGE_FIELDS: [&str; 15] = [
    "reason",
    "target_node",
    "origin_node",
    "include_self",
    "include_derp_map",
    "include_dns",
    "include_domain",
    "include_policy",
    "peers_changed",
    "peers_removed",
    "peer_patches",
    "send_all_peers",
    "deleted_nodes",
    "requires_runtime_peer_computation",
    "ping_request",
];

/// A change with everything empty.
///
/// The literal is exhaustive on purpose: Go's test uses reflection to notice a
/// new field (`change_test.go:17-34`), and here a new field breaks the build
/// of this file until it is classified.
fn empty_change() -> Change {
    Change {
        reason: String::new(),
        target_node: NodeId(0),
        origin_node: NodeId(0),
        include_self: false,
        include_derp_map: false,
        include_dns: false,
        include_domain: false,
        include_policy: false,
        peers_changed: Vec::new(),
        peers_removed: Vec::new(),
        peer_patches: Vec::new(),
        send_all_peers: false,
        deleted_nodes: Vec::new(),
        requires_runtime_peer_computation: false,
        ping_request: None,
    }
}

/// Sets the named field to a non-zero value.
///
/// Go's `setNonZero` (`change_test.go:92-111`): a node id field gets the id
/// under test, a string gets a text, a bool is set, a list gets one element
/// and a pointer becomes a non-nil pointer to a zero value.
fn set_field(change: &mut Change, name: &str, id: NodeId) {
    match name {
        "reason" => change.reason = String::from("set"),
        "target_node" => change.target_node = id,
        "origin_node" => change.origin_node = id,
        "include_self" => change.include_self = true,
        "include_derp_map" => change.include_derp_map = true,
        "include_dns" => change.include_dns = true,
        "include_domain" => change.include_domain = true,
        "include_policy" => change.include_policy = true,
        "peers_changed" => change.peers_changed = vec![id],
        "peers_removed" => change.peers_removed = vec![id],
        "peer_patches" => change.peer_patches = vec![PeerChange::default()],
        "send_all_peers" => change.send_all_peers = true,
        "deleted_nodes" => change.deleted_nodes = vec![id],
        "requires_runtime_peer_computation" => change.requires_runtime_peer_computation = true,
        "ping_request" => change.ping_request = Some(PingRequest::default()),
        other => panic!("unknown Change field {other}"),
    }
}

/// The value of the named field, when it is a boolean one.
fn bool_field_value(change: &Change, name: &str) -> Option<bool> {
    match name {
        "include_self" => Some(change.include_self),
        "include_derp_map" => Some(change.include_derp_map),
        "include_dns" => Some(change.include_dns),
        "include_domain" => Some(change.include_domain),
        "include_policy" => Some(change.include_policy),
        "send_all_peers" => Some(change.send_all_peers),
        "requires_runtime_peer_computation" => Some(change.requires_runtime_peer_computation),
        _ => None,
    }
}

/// A time with an offset, as the port takes it.
fn at(text: &str) -> DateTime<FixedOffset> {
    DateTime::parse_from_rfc3339(text).expect("a time with an offset")
}

/// The change the coalescer builds out of a run of peer deltas.
fn merged(peers: Vec<NodeId>, patches: Vec<PeerChange>) -> Change {
    Change {
        reason: "coalesced peer changes".to_owned(),
        peers_changed: peers,
        peer_patches: patches,
        ..empty_change()
    }
}

/// The patch of a change.
fn patch(change: &Change) -> PeerChange {
    change.peer_patches.first().cloned().expect("the patch")
}

/// A ping request with the given URL.
fn request(url: &str) -> PingRequest {
    PingRequest {
        url: url.to_owned(),
        ..PingRequest::default()
    }
}

#[test]
fn the_bool_field_names_match_the_struct() {
    let change = empty_change();

    let bool_fields: Vec<&str> = CHANGE_FIELDS
        .iter()
        .copied()
        .filter(|name| bool_field_value(&change, name).is_some())
        .collect();

    assert_eq!(bool_fields.len(), 7, "the struct has seven boolean fields");
    assert_eq!(
        BOOL_FIELD_NAMES.to_vec(),
        bool_fields,
        "the list names every boolean field of the struct"
    );

    for name in BOOL_FIELD_NAMES {
        let mut set = empty_change();
        set_field(&mut set, name, SELF);

        assert_eq!(
            bool_field_value(&set, name),
            Some(true),
            "{name} is a boolean field of the struct"
        );
        assert_eq!(
            bool_field_value(&empty_change(), name),
            Some(false),
            "{name} is false in an empty change"
        );
    }
}

#[test]
fn a_full_update_subsumes_every_field_but_the_ping() {
    // true: the field carries a command the full cannot re-render.
    let carried = [
        ("reason", false),      // logging only
        ("target_node", false), // routing; the full is queued per node
        ("origin_node", false), // self detection; the full includes self
        ("include_self", false),
        ("include_derp_map", false),
        ("include_dns", false),
        ("include_domain", false),
        ("include_policy", false),
        ("peers_changed", false), // send_all_peers re-lists every peer
        ("peers_removed", false), // diffed from the full's peer list
        ("peer_patches", false),  // peers rendered from current state
        ("send_all_peers", false),
        ("deleted_nodes", false), // torn down before the collapse
        ("requires_runtime_peer_computation", false), // send_all_peers recomputes
        ("ping_request", true),
    ];

    assert_eq!(
        carried.len(),
        CHANGE_FIELDS.len(),
        "classify every Change field"
    );

    for (name, is_carried) in carried {
        // Addressed to self, so only the field under test decides.
        let mut change = empty_change();
        change.target_node = SELF;
        set_field(&mut change, name, SELF);

        let got = change::collapse_to_full(SELF, &[change.clone(), change::full_update()]);

        let mut want = vec![change::full_update()];
        if is_carried {
            want.push(change::ping_node(
                SELF,
                change.ping_request.clone().expect("the ping request"),
            ));
        }

        assert_eq!(want, got, "{name}");
    }
}

/// The table is the original's own, one case per line.
#[test]
#[allow(clippy::too_many_lines)] // the table is the original's, one case per line
fn is_empty() {
    let tests: Vec<(&str, Change, bool)> = vec![
        ("zero value is empty", empty_change(), true),
        (
            "only reason is still empty",
            Change {
                reason: "test".to_owned(),
                ..empty_change()
            },
            true,
        ),
        (
            "include_self not empty",
            Change {
                include_self: true,
                ..empty_change()
            },
            false,
        ),
        (
            "include_derp_map not empty",
            Change {
                include_derp_map: true,
                ..empty_change()
            },
            false,
        ),
        (
            "include_dns not empty",
            Change {
                include_dns: true,
                ..empty_change()
            },
            false,
        ),
        (
            "include_domain not empty",
            Change {
                include_domain: true,
                ..empty_change()
            },
            false,
        ),
        (
            "include_policy not empty",
            Change {
                include_policy: true,
                ..empty_change()
            },
            false,
        ),
        (
            "send_all_peers not empty",
            Change {
                send_all_peers: true,
                ..empty_change()
            },
            false,
        ),
        (
            "peers_changed not empty",
            Change {
                peers_changed: vec![NodeId(1)],
                ..empty_change()
            },
            false,
        ),
        (
            "peers_removed not empty",
            Change {
                peers_removed: vec![NodeId(1)],
                ..empty_change()
            },
            false,
        ),
        (
            "deleted_nodes not empty",
            Change {
                deleted_nodes: vec![NodeId(1)],
                ..empty_change()
            },
            false,
        ),
        (
            "peer_patches not empty",
            Change {
                peer_patches: vec![PeerChange::default()],
                ..empty_change()
            },
            false,
        ),
        (
            "ping_request not empty",
            Change {
                ping_request: Some(request("https://example.com")),
                ..empty_change()
            },
            false,
        ),
    ];

    for (name, change, want) in tests {
        assert_eq!(want, change.is_empty(), "{name}");
    }
}

#[test]
fn is_self_only() {
    let tests: Vec<(&str, Change, bool)> = vec![
        ("empty is not self only", empty_change(), false),
        (
            "include_self without target_node is not self only",
            Change {
                include_self: true,
                ..empty_change()
            },
            false,
        ),
        (
            "target_node without include_self is not self only",
            Change {
                target_node: NodeId(1),
                ..empty_change()
            },
            false,
        ),
        (
            "target_node with include_self is self only",
            Change {
                target_node: NodeId(1),
                include_self: true,
                ..empty_change()
            },
            true,
        ),
        (
            "self only with send_all_peers is not self only",
            Change {
                target_node: NodeId(1),
                include_self: true,
                send_all_peers: true,
                ..empty_change()
            },
            false,
        ),
        (
            "self only with peers_changed is not self only",
            Change {
                target_node: NodeId(1),
                include_self: true,
                peers_changed: vec![NodeId(2)],
                ..empty_change()
            },
            false,
        ),
        (
            "self only with peers_removed is not self only",
            Change {
                target_node: NodeId(1),
                include_self: true,
                peers_removed: vec![NodeId(2)],
                ..empty_change()
            },
            false,
        ),
        (
            "self only with deleted_nodes is not self only",
            Change {
                target_node: NodeId(1),
                include_self: true,
                deleted_nodes: vec![NodeId(2)],
                ..empty_change()
            },
            false,
        ),
        (
            "self only with peer_patches is not self only",
            Change {
                target_node: NodeId(1),
                include_self: true,
                peer_patches: vec![PeerChange::default()],
                ..empty_change()
            },
            false,
        ),
        (
            "self only with other include flags is still self only",
            Change {
                target_node: NodeId(1),
                include_self: true,
                include_policy: true,
                include_dns: true,
                ..empty_change()
            },
            true,
        ),
    ];

    for (name, change, want) in tests {
        assert_eq!(want, change.is_self_only(), "{name}");
    }
}

/// The table is the original's own, one case per line.
#[test]
#[allow(clippy::too_many_lines)] // the table is the original's, one case per line
fn merge() {
    let tests: Vec<(&str, Change, Change, Change)> = vec![
        (
            "empty merge",
            empty_change(),
            empty_change(),
            empty_change(),
        ),
        (
            "bool fields OR together",
            Change {
                include_self: true,
                include_policy: true,
                ..empty_change()
            },
            Change {
                include_derp_map: true,
                include_policy: true,
                ..empty_change()
            },
            Change {
                include_self: true,
                include_derp_map: true,
                include_policy: true,
                ..empty_change()
            },
        ),
        (
            "all bool fields merge",
            Change {
                include_self: true,
                include_dns: true,
                include_policy: true,
                ..empty_change()
            },
            Change {
                include_derp_map: true,
                include_domain: true,
                send_all_peers: true,
                ..empty_change()
            },
            Change {
                include_self: true,
                include_derp_map: true,
                include_dns: true,
                include_domain: true,
                include_policy: true,
                send_all_peers: true,
                ..empty_change()
            },
        ),
        (
            "peers deduplicated and sorted",
            Change {
                peers_changed: vec![NodeId(3), NodeId(1)],
                ..empty_change()
            },
            Change {
                peers_changed: vec![NodeId(2), NodeId(1)],
                ..empty_change()
            },
            Change {
                peers_changed: vec![NodeId(1), NodeId(2), NodeId(3)],
                ..empty_change()
            },
        ),
        (
            "peers removed deduplicated",
            Change {
                peers_removed: vec![NodeId(1), NodeId(2)],
                ..empty_change()
            },
            Change {
                peers_removed: vec![NodeId(2), NodeId(3)],
                ..empty_change()
            },
            Change {
                peers_removed: vec![NodeId(1), NodeId(2), NodeId(3)],
                ..empty_change()
            },
        ),
        (
            "deleted nodes deduplicated",
            Change {
                deleted_nodes: vec![NodeId(1), NodeId(2)],
                ..empty_change()
            },
            Change {
                deleted_nodes: vec![NodeId(2), NodeId(3)],
                ..empty_change()
            },
            Change {
                deleted_nodes: vec![NodeId(1), NodeId(2), NodeId(3)],
                ..empty_change()
            },
        ),
        (
            "peer patches concatenated",
            Change {
                peer_patches: vec![PeerChange {
                    node_id: NodeID(1),
                    ..PeerChange::default()
                }],
                ..empty_change()
            },
            Change {
                peer_patches: vec![PeerChange {
                    node_id: NodeID(2),
                    ..PeerChange::default()
                }],
                ..empty_change()
            },
            Change {
                peer_patches: vec![
                    PeerChange {
                        node_id: NodeID(1),
                        ..PeerChange::default()
                    },
                    PeerChange {
                        node_id: NodeID(2),
                        ..PeerChange::default()
                    },
                ],
                ..empty_change()
            },
        ),
        (
            "reasons combined when different",
            Change {
                reason: "route change".to_owned(),
                ..empty_change()
            },
            Change {
                reason: "tag change".to_owned(),
                ..empty_change()
            },
            Change {
                reason: "route change; tag change".to_owned(),
                ..empty_change()
            },
        ),
        (
            "same reason not duplicated",
            Change {
                reason: "policy".to_owned(),
                ..empty_change()
            },
            Change {
                reason: "policy".to_owned(),
                ..empty_change()
            },
            Change {
                reason: "policy".to_owned(),
                ..empty_change()
            },
        ),
        (
            "empty reason takes other",
            empty_change(),
            Change {
                reason: "update".to_owned(),
                ..empty_change()
            },
            Change {
                reason: "update".to_owned(),
                ..empty_change()
            },
        ),
        (
            "origin_node preserved from first",
            Change {
                origin_node: NodeId(42),
                ..empty_change()
            },
            Change {
                include_policy: true,
                ..empty_change()
            },
            Change {
                origin_node: NodeId(42),
                include_policy: true,
                ..empty_change()
            },
        ),
        (
            "origin_node preserved from second when first is zero",
            Change {
                include_policy: true,
                ..empty_change()
            },
            Change {
                origin_node: NodeId(42),
                ..empty_change()
            },
            Change {
                origin_node: NodeId(42),
                include_policy: true,
                ..empty_change()
            },
        ),
        (
            "origin_node first wins when both set",
            Change {
                origin_node: NodeId(1),
                ..empty_change()
            },
            Change {
                origin_node: NodeId(2),
                ..empty_change()
            },
            Change {
                origin_node: NodeId(1),
                ..empty_change()
            },
        ),
        (
            "target_node preserved from first",
            Change {
                target_node: NodeId(42),
                ..empty_change()
            },
            Change {
                include_self: true,
                ..empty_change()
            },
            Change {
                target_node: NodeId(42),
                include_self: true,
                ..empty_change()
            },
        ),
        (
            "target_node preserved from second when first is zero",
            Change {
                include_self: true,
                ..empty_change()
            },
            Change {
                target_node: NodeId(42),
                ..empty_change()
            },
            Change {
                target_node: NodeId(42),
                include_self: true,
                ..empty_change()
            },
        ),
        (
            "ping_request preserved from first",
            Change {
                ping_request: Some(request("first")),
                ..empty_change()
            },
            Change {
                include_self: true,
                ..empty_change()
            },
            Change {
                ping_request: Some(request("first")),
                include_self: true,
                ..empty_change()
            },
        ),
        (
            "ping_request preserved from second when first is nil",
            Change {
                include_self: true,
                ..empty_change()
            },
            Change {
                ping_request: Some(request("second")),
                ..empty_change()
            },
            Change {
                ping_request: Some(request("second")),
                include_self: true,
                ..empty_change()
            },
        ),
        (
            "ping_request first wins when both set",
            Change {
                ping_request: Some(request("first")),
                ..empty_change()
            },
            Change {
                ping_request: Some(request("second")),
                ..empty_change()
            },
            Change {
                ping_request: Some(request("first")),
                ..empty_change()
            },
        ),
    ];

    for (name, left, right, want) in tests {
        let got = left.merge(&right).expect("the two changes merge");
        assert_eq!(want, got, "{name}");
    }
}

#[test]
fn is_broadcast_policy_change() {
    let mut origin_update = change::policy_change();
    origin_update.origin_node = NodeId(7);

    let mut targeted = change::policy_change();
    targeted.target_node = NodeId(7);

    let tests: Vec<(&str, Change, bool)> = vec![
        ("policy change", change::policy_change(), true),
        ("self-update recompute", origin_update, true),
        ("targeted recompute", targeted, false),
        ("online patch", change::node_online(NodeId(1)), false),
        ("full update", change::full_update(), false),
        ("derp map", change::derp_map(), false),
    ];

    for (name, change, want) in tests {
        assert_eq!(want, change.is_broadcast_policy_change(), "{name}");
    }
}

#[test]
fn dedupe_policy_changes() {
    // A runtime recompute stamped with the node that caused it, as a tag
    // write returns it. The mapper renders it like any other recompute, so
    // it must coalesce like any other.
    let mut origin_recompute = change::policy_change();
    origin_recompute.origin_node = NodeId(7);

    let tests: Vec<(&str, Vec<Change>, Vec<Change>)> = vec![
        ("nil is a no-op", Vec::new(), Vec::new()),
        (
            "single policy change is unchanged",
            vec![change::policy_change()],
            vec![change::policy_change()],
        ),
        (
            "identical policy changes collapse to one",
            vec![
                change::policy_change(),
                change::policy_change(),
                change::policy_change(),
            ],
            vec![change::policy_change()],
        ),
        (
            "peer patches survive between collapsed policy changes",
            vec![
                change::node_online(NodeId(1)),
                change::policy_change(),
                change::node_online(NodeId(2)),
                change::policy_change(),
                change::node_offline(NodeId(3), at("0001-01-01T00:00:00Z")),
            ],
            vec![
                change::node_online(NodeId(1)),
                change::policy_change(),
                change::node_online(NodeId(2)),
                change::node_offline(NodeId(3), at("0001-01-01T00:00:00Z")),
            ],
        ),
        (
            "node_added is preserved, not treated as a recompute",
            vec![
                change::policy_change(),
                change::node_added(NodeId(5)),
                change::policy_change(),
            ],
            vec![change::policy_change(), change::node_added(NodeId(5))],
        ),
        (
            "recompute carrying origin_node collapses into the canonical one",
            vec![
                change::policy_change(),
                origin_recompute.clone(),
                change::policy_change(),
            ],
            vec![change::policy_change()],
        ),
        (
            "recomputes carrying origin_node collapse to one",
            vec![origin_recompute.clone(), origin_recompute.clone()],
            vec![origin_recompute],
        ),
        (
            "changes without any recompute are unchanged",
            vec![change::node_online(NodeId(1)), change::derp_map()],
            vec![change::node_online(NodeId(1)), change::derp_map()],
        ),
    ];

    for (name, changes, want) in tests {
        assert_eq!(want, change::dedupe_policy_changes(&changes), "{name}");
    }
}

#[test]
fn coalesce_peer_deltas() {
    let ping = change::ping_node(SELF, request("https://example.com/ping"));

    let tests: Vec<(&str, Vec<Change>, Vec<Change>)> = vec![
        (
            "single delta is unchanged",
            vec![change::node_added(NodeId(2))],
            vec![change::node_added(NodeId(2))],
        ),
        (
            "join storm folds into one change",
            vec![
                change::node_added(NodeId(3)),
                change::node_online(NodeId(3)),
                change::node_added(NodeId(2)),
                change::node_online(NodeId(2)),
            ],
            vec![merged(vec![NodeId(2), NodeId(3)], Vec::new())],
        ),
        (
            "patches for peers sent whole are dropped, others kept in order",
            vec![
                change::node_online(NodeId(4)),
                change::node_added(NodeId(2)),
                change::node_offline(NodeId(4), at("0001-01-01T00:00:00Z")),
                change::node_online(NodeId(2)),
            ],
            vec![merged(
                vec![NodeId(2)],
                vec![
                    patch(&change::node_online(NodeId(4))),
                    patch(&change::node_offline(NodeId(4), at("0001-01-01T00:00:00Z"))),
                ],
            )],
        ),
        (
            "runs do not cross other changes",
            vec![
                change::node_added(NodeId(2)),
                change::node_online(NodeId(2)),
                change::policy_change(),
                change::node_added(NodeId(3)),
                change::peers_removed(vec![NodeId(4)]),
                change::node_online(NodeId(5)),
                ping.clone(),
                change::node_online(NodeId(6)),
            ],
            vec![
                merged(vec![NodeId(2)], Vec::new()),
                change::policy_change(),
                change::node_added(NodeId(3)),
                change::peers_removed(vec![NodeId(4)]),
                change::node_online(NodeId(5)),
                ping.clone(),
                change::node_online(NodeId(6)),
            ],
        ),
        (
            "deletions fold into one removal ahead of the tick",
            vec![
                change::node_added(NodeId(2)),
                change::node_removed(NodeId(5), vec![SELF])[1].clone(),
                change::node_online(NodeId(3)),
                change::policy_change(),
                change::node_removed(NodeId(4), vec![SELF])[1].clone(),
                change::node_added(NodeId(6)),
            ],
            vec![
                Change {
                    reason: "node removed".to_owned(),
                    peers_removed: vec![NodeId(4), NodeId(5)],
                    deleted_nodes: vec![NodeId(4), NodeId(5)],
                    ..empty_change()
                },
                merged(
                    vec![NodeId(2)],
                    vec![patch(&change::node_online(NodeId(3)))],
                ),
                change::policy_change(),
                change::node_added(NodeId(6)),
            ],
        ),
        (
            "the node's own change is a self update, not a peer delta",
            vec![
                change::node_added(NodeId(2)),
                change::node_added(SELF),
                change::node_added(NodeId(3)),
            ],
            vec![
                change::node_added(NodeId(2)),
                change::node_added(SELF),
                change::node_added(NodeId(3)),
            ],
        ),
    ];

    for (name, changes, want) in tests {
        assert_eq!(want, change::coalesce_peer_deltas(SELF, &changes), "{name}");
    }
}

#[test]
fn every_field_is_classified_for_the_peer_delta_fold() {
    let folds = [
        ("reason", true),       // logging only
        ("target_node", true),  // a node's pending only holds its own
        ("origin_node", false), // set to self: a self update
        ("include_self", false),
        ("include_derp_map", false),
        ("include_dns", false),
        ("include_domain", false),
        ("include_policy", false),
        ("peers_changed", true),
        ("peers_removed", false), // must stay ordered against re-adds
        ("peer_patches", true),
        ("send_all_peers", false),
        ("deleted_nodes", false),
        ("requires_runtime_peer_computation", false),
        ("ping_request", false),
    ];

    assert_eq!(
        folds.len(),
        CHANGE_FIELDS.len(),
        "classify every Change field"
    );

    for (name, want) in folds {
        let mut change = Change {
            peers_changed: vec![NodeId(2)],
            ..empty_change()
        };
        set_field(&mut change, name, SELF);

        assert_eq!(want, change.is_peer_delta(SELF), "{name}");
    }
}

#[test]
fn every_field_is_classified_for_the_deletion_hoist() {
    let hoists = [
        ("reason", true),
        ("target_node", true),
        ("origin_node", false),
        ("include_self", false),
        ("include_derp_map", false),
        ("include_dns", false),
        ("include_domain", false),
        ("include_policy", false),
        ("peers_changed", false),
        ("peers_removed", true),
        ("peer_patches", false),
        ("send_all_peers", false),
        ("deleted_nodes", true),
        ("requires_runtime_peer_computation", false),
        ("ping_request", false),
    ];

    assert_eq!(
        hoists.len(),
        CHANGE_FIELDS.len(),
        "classify every Change field"
    );

    for (name, want) in hoists {
        let mut change = change::node_removed(NodeId(2), vec![SELF])[1].clone();
        set_field(&mut change, name, SELF);

        assert_eq!(want, change.is_deletion(), "{name}");
    }
}

#[test]
fn the_constructors() {
    let tests: Vec<(&str, Change, &str)> = vec![
        ("full update", change::full_update(), "full update"),
        ("policy only", change::policy_only(), "policy update"),
        ("derp map", change::derp_map(), "DERP map update"),
    ];

    for (name, change, want_reason) in tests {
        assert_eq!(want_reason, change.reason, "{name}");
    }

    assert_eq!(
        Change {
            reason: "full update".to_owned(),
            include_self: true,
            include_derp_map: true,
            include_dns: true,
            include_domain: true,
            include_policy: true,
            send_all_peers: true,
            ..empty_change()
        },
        change::full_update()
    );

    assert_eq!(
        Change {
            reason: "policy update".to_owned(),
            include_policy: true,
            ..empty_change()
        },
        change::policy_only()
    );

    assert_eq!(
        Change {
            reason: "DERP map update".to_owned(),
            include_derp_map: true,
            ..empty_change()
        },
        change::derp_map()
    );
}

#[test]
fn self_update() {
    let change = change::self_update(NodeId(42));

    assert_eq!("self update", change.reason);
    assert_eq!(NodeId(42), change.target_node);
    assert!(change.include_self);
    assert!(
        change.include_dns,
        "the DNS config derives from the node's own cap map and hostinfo"
    );
    assert!(change.is_self_only());
}

#[test]
fn policy_and_peers() {
    let change = change::policy_and_peers(vec![NodeId(1), NodeId(2), NodeId(3)]);

    assert_eq!("policy and peers update", change.reason);
    assert!(change.include_policy);
    assert_eq!(vec![NodeId(1), NodeId(2), NodeId(3)], change.peers_changed);
}

#[test]
fn peers_changed() {
    let change = change::peers_changed("routes approved", vec![NodeId(1), NodeId(2)]);

    assert_eq!("routes approved", change.reason);
    assert_eq!(vec![NodeId(1), NodeId(2)], change.peers_changed);
    assert!(!change.include_policy);
}

#[test]
fn peers_removed() {
    let change = change::peers_removed(vec![NodeId(1), NodeId(2), NodeId(3)]);

    assert_eq!("peers removed", change.reason);
    assert_eq!(vec![NodeId(1), NodeId(2), NodeId(3)], change.peers_removed);
}

#[test]
fn node_removed() {
    let changes = change::node_removed(NodeId(42), vec![NodeId(7), NodeId(9)]);

    assert_eq!(3, changes.len());
    assert_eq!("node removed", changes[0].reason);
    assert_eq!(
        NodeId(42),
        changes[0].target_node,
        "the teardown reaches no other node"
    );
    assert_eq!(Vec::<NodeId>::new(), changes[0].peers_removed);
    assert_eq!(vec![NodeId(42)], changes[0].deleted_nodes);

    for (index, peer) in [NodeId(7), NodeId(9)].into_iter().enumerate() {
        let change = &changes[index + 1];
        assert_eq!(peer, change.target_node);
        assert_eq!(vec![NodeId(42)], change.peers_removed);
        assert_eq!(
            vec![NodeId(42)],
            change.deleted_nodes,
            "a peer's removal folds with the tick's other deletions"
        );
        assert!(change.is_deletion());
    }
}

#[test]
fn peer_patched() {
    let change = change::peer_patched(
        "endpoint change",
        vec![PeerChange {
            node_id: NodeID(1),
            ..PeerChange::default()
        }],
    );

    assert_eq!("endpoint change", change.reason);
    assert_eq!(
        vec![PeerChange {
            node_id: NodeID(1),
            ..PeerChange::default()
        }],
        change.peer_patches
    );
}

#[test]
fn change_type() {
    let tests: Vec<(&str, Change, &str)> = vec![
        ("full update", change::full_update(), "full"),
        ("self only", change::self_update(NodeId(1)), "self"),
        (
            "policy with runtime computation",
            change::policy_change(),
            "policy",
        ),
        (
            "patch only",
            change::peer_patched(
                "test",
                vec![PeerChange {
                    node_id: NodeID(1),
                    ..PeerChange::default()
                }],
            ),
            "patch",
        ),
        (
            "peers changed",
            change::peers_changed("test", vec![NodeId(1), NodeId(2)]),
            "peers",
        ),
        (
            "peers removed",
            change::peers_removed(vec![NodeId(1), NodeId(2)]),
            "peers",
        ),
        ("config - DERP map", change::derp_map(), "config"),
        ("config - DNS", change::dns_config(), "config"),
        (
            "config - policy only (no runtime)",
            change::policy_only(),
            "config",
        ),
        (
            "ping request",
            Change {
                ping_request: Some(request("https://example.com")),
                target_node: NodeId(1),
                ..empty_change()
            },
            "ping",
        ),
        ("empty", empty_change(), "empty"),
    ];

    for (name, change, want) in tests {
        assert_eq!(want, change.change_type(), "{name}");
    }
}

#[test]
fn ping_node() {
    let request = PingRequest {
        url: "https://example.com/ping".to_owned(),
        url_is_noise: true,
        log: true,
        ..PingRequest::default()
    };

    let change = change::ping_node(NodeId(42), request.clone());

    assert_eq!("ping node", change.reason);
    assert_eq!(NodeId(42), change.target_node);
    assert_eq!(Some(request), change.ping_request);
    assert!(change.is_targeted_to_node());
    assert!(!change.is_empty());
    assert_eq!("ping", change.change_type());
}

#[test]
fn collapse_to_full_keeps_pings() {
    let pr_a = request("https://example.com/ping/a");
    let pr_b = request("https://example.com/ping/b");
    let pr_other = request("https://example.com/ping/other");

    let tests: Vec<(&str, Vec<Change>, Vec<Change>)> = vec![
        (
            "nil yields a lone full",
            Vec::new(),
            vec![change::full_update()],
        ),
        (
            "state changes are subsumed",
            vec![
                change::node_online(NodeId(2)),
                change::policy_change(),
                change::self_update(SELF),
                change::user_removed(),
            ],
            vec![change::full_update()],
        ),
        (
            "pings follow the full in order",
            vec![
                change::ping_node(SELF, pr_a.clone()),
                change::node_online(NodeId(2)),
                change::ping_node(SELF, pr_b.clone()),
            ],
            vec![
                change::full_update(),
                change::ping_node(SELF, pr_a.clone()),
                change::ping_node(SELF, pr_b.clone()),
            ],
        ),
        (
            "ping for another node is not taken",
            vec![
                change::ping_node(NodeId(2), pr_other.clone()),
                change::ping_node(SELF, pr_a.clone()),
            ],
            vec![change::full_update(), change::ping_node(SELF, pr_a.clone())],
        ),
        (
            "merged ping is rescued ping-only",
            vec![
                change::ping_node(SELF, pr_a.clone())
                    .merge(&change::node_online(NodeId(3)))
                    .expect("the changes merge")
                    .merge(&change::self_update(SELF))
                    .expect("the changes merge"),
            ],
            vec![change::full_update(), change::ping_node(SELF, pr_a.clone())],
        ),
        (
            "untargeted ping is dropped",
            vec![Change {
                reason: "broadcast ping".to_owned(),
                ping_request: Some(pr_a.clone()),
                ..empty_change()
            }],
            vec![change::full_update()],
        ),
        (
            "fulls never stack",
            vec![
                change::full_update(),
                change::ping_node(SELF, pr_a.clone()),
                change::user_added(),
                change::full_update(),
            ],
            vec![change::full_update(), change::ping_node(SELF, pr_a.clone())],
        ),
    ];

    for (name, changes, want) in tests {
        let got = change::collapse_to_full(SELF, &changes);

        assert_eq!(want, got, "{name}");

        assert!(!got.is_empty(), "{name}");
        assert!(got[0].is_full(), "{name}: the first entry must be the full");

        for change in &got[1..] {
            assert!(!change.is_full(), "{name}: only one full per collapse");
            assert_eq!(
                &change::ping_node(SELF, change.ping_request.clone().expect("the ping request")),
                change,
                "{name}: the rescued entries are ping-only"
            );
        }
    }
}

#[test]
fn unique_node_ids() {
    let tests: Vec<(&str, Vec<NodeId>, Vec<NodeId>)> = vec![
        ("nil input", Vec::new(), Vec::new()),
        ("empty input", Vec::new(), Vec::new()),
        ("single element", vec![NodeId(1)], vec![NodeId(1)]),
        (
            "no duplicates",
            vec![NodeId(1), NodeId(2), NodeId(3)],
            vec![NodeId(1), NodeId(2), NodeId(3)],
        ),
        (
            "with duplicates",
            vec![NodeId(3), NodeId(1), NodeId(2), NodeId(1), NodeId(3)],
            vec![NodeId(1), NodeId(2), NodeId(3)],
        ),
        (
            "all same",
            vec![NodeId(5), NodeId(5), NodeId(5), NodeId(5)],
            vec![NodeId(5)],
        ),
    ];

    for (name, input, want) in tests {
        assert_eq!(want, change::unique_node_ids(&input), "{name}");
    }
}

#[test]
fn node_online_offline_for_a_subnet_router() {
    let route = "10.0.0.0/24".to_owned();
    let view = NodeView {
        id: NodeId(1),
        approved_routes: vec![route.clone()],
        hostinfo: Some(Hostinfo {
            routable_ips: Some(vec![route]),
            ..Hostinfo::default()
        }),
        ..NodeView::empty()
    };
    // The port's node view has no subnet router predicate, so the fixture's
    // routes are the evidence that the node is one.
    assert!(
        !view.approved_routes.is_empty(),
        "the test node must be a subnet router"
    );

    let seen = at("2026-01-02T03:04:05.123456789Z");

    let tests: Vec<(&str, Change, bool, Option<String>)> = vec![
        ("online", change::node_online(view.id), true, None),
        (
            "offline",
            change::node_offline(view.id, seen),
            false,
            Some("2026-01-02T03:04:05.123456789Z".to_owned()),
        ),
    ];

    for (name, change, want_online, want_seen) in tests {
        // A subnet router's online/offline transition rides the lightweight
        // peer patch, not a full update: the gated policy change that the
        // connect and disconnect paths emit owns the netmap recompute.
        assert!(
            !change.is_full(),
            "{name}: a subnet router's online/offline must be a peer patch, not a full update"
        );

        assert!(
            !change.peer_patches.is_empty(),
            "{name}: expected an online/offline peer patch"
        );

        let patch = &change.peer_patches[0];
        assert_eq!(NodeID::from(view.id), patch.node_id);
        assert_eq!(Some(want_online), patch.online);
        assert_eq!(want_seen, patch.last_seen);
    }
}

/// A relogin is delivered to the peers as an incremental peer patch, not a
/// whole-node add. A whole-node add is non-patchifiable on the tailscale
/// client whenever the hostinfo changed (which it does on relogin), forcing
/// the broken node-mutation-add path that strands a re-keyed, momentarily
/// endpoint-less peer.
#[test]
fn node_key_rotated_emits_a_patch_not_a_whole_node() {
    let expiry = (Utc::now() + Duration::hours(24)).with_timezone(&Utc);
    let node_key = NodeKey::parse(&format!("nodekey:{}", "ab".repeat(32))).expect("a node key");
    let disco_key = DiscoKey::parse(&format!("discokey:{}", "cd".repeat(32))).expect("a disco key");

    let view = NodeView {
        id: NodeId(7),
        key: node_key,
        disco_key: Some(disco_key),
        endpoints: vec!["192.168.1.9:41641".to_owned()],
        ..NodeView::empty()
    };

    let change = change::node_key_rotated(&view, Some(expiry.into()));

    assert!(
        !change.is_full(),
        "a relogin must be a peer patch, not a full update"
    );
    assert!(
        change.peers_changed.is_empty(),
        "a relogin must not emit a whole-node peers_changed"
    );
    assert_eq!(
        1,
        change.peer_patches.len(),
        "a relogin must emit exactly one peer patch"
    );

    let patch = &change.peer_patches[0];
    assert_eq!(NodeID::from(view.id), patch.node_id);
    assert_eq!(
        Some(node_key),
        patch.key,
        "the patch must carry the rotated key"
    );
    assert_eq!(
        Some(disco_key),
        patch.disco_key,
        "the patch must carry the disco key"
    );
    assert_eq!(
        patch.key_expiry,
        Some(control_rs::time::go_utc(expiry)),
        "the patch must carry the key expiry to (un)expire the peer"
    );
    assert_eq!(
        Some(vec!["192.168.1.9:41641".to_owned()]),
        patch.endpoints,
        "the patch must carry the endpoints"
    );
}

/// The patch carries the expiry in UTC, as the original's node view does.
/// PostgreSQL loads it in the server's zone, where an expiry late in 9999 is
/// already in the year 10000, which Go's `encoding/json` refuses.
#[test]
fn node_key_rotated_sends_the_expiry_in_utc() {
    let latest = at("9999-12-31T23:59:59Z");
    let loaded = latest.with_timezone(&FixedOffset::east_opt(60 * 60).expect("an offset"));

    let view = NodeView {
        id: NodeId(7),
        ..NodeView::empty()
    };

    let change = change::node_key_rotated(&view, Some(loaded));
    assert_eq!(1, change.peer_patches.len());

    let patch = &change.peer_patches[0];
    assert_eq!(
        Some("9999-12-31T23:59:59Z".to_owned()),
        patch.key_expiry,
        "the expiry is written in UTC"
    );

    // Go marshals the patch without an error.
    tailcfg_rs::go_json::to_string(patch).expect("the patch is written");
}

/// The port's deviation from Go: Go panics when two changes are targeted at
/// different nodes, the port answers an error.
#[test]
fn merging_two_changes_for_different_nodes_is_an_error() {
    let left = Change {
        target_node: NodeId(1),
        ..empty_change()
    };
    let right = Change {
        target_node: NodeId(2),
        ..empty_change()
    };

    let error = left.merge(&right).expect_err("two targets do not merge");

    assert_eq!(
        MergeError::DifferentTargetNode {
            left: NodeId(1),
            right: NodeId(2)
        },
        error
    );
    assert_eq!(
        "cannot merge changes with different TargetNode: 1 != 2",
        error.to_string()
    );
}

/// The port's deviation from Go: Go's peer change holds a pointer to a time
/// and writes it with `omitzero`, which drops the zero time. The port's peer
/// change holds the text, so the port drops the zero time as well.
#[test]
fn the_zero_time_is_not_written() {
    let zero = at("0001-01-01T00:00:00Z");

    let offline = change::node_offline(NodeId(1), zero);
    assert_eq!(None, offline.peer_patches[0].last_seen);

    let expiry = change::key_expiry(NodeId(1), Some(zero));
    assert_eq!(None, expiry.peer_patches[0].key_expiry);

    let without = change::key_expiry(NodeId(1), None);
    assert_eq!(None, without.peer_patches[0].key_expiry);

    let rotated = change::node_key_rotated(
        &NodeView {
            id: NodeId(1),
            ..NodeView::empty()
        },
        Some(zero),
    );
    assert_eq!(None, rotated.peer_patches[0].key_expiry);
}

/// A time keeps the offset it was read with, the way Go writes it.
#[test]
fn a_time_keeps_its_offset_on_the_wire() {
    let time = at("2026-01-02T03:04:05.123456789+01:00");

    let change = change::node_offline(NodeId(1), time);

    assert_eq!(
        Some("2026-01-02T03:04:05.123456789+01:00".to_owned()),
        change.peer_patches[0].last_seen
    );
}

/// The size of a list of changes: the changes and what they carry.
#[test]
fn changes_size_counts_the_changes_and_what_they_carry() {
    let changes = vec![
        change::peers_changed("peers", vec![NodeId(1), NodeId(2)]),
        change::peers_removed(vec![NodeId(3)]),
        change::node_online(NodeId(4)),
    ];

    // Three changes, two changed peers, one removed peer and one patch.
    assert_eq!(7, change::changes_size(&changes));
    assert_eq!(0, change::changes_size(&[]));
}

/// The split of a tick's changes into the broadcast ones and the targeted
/// ones, and the filter that keeps what a node may receive.
#[test]
fn the_changes_are_split_and_filtered() {
    let broadcast = change::derp_map();
    let targeted = change::self_update(SELF);

    let (broadcasts, targeteds) =
        change::split_targeted_and_broadcast(&[broadcast.clone(), targeted.clone()]);

    assert_eq!(vec![broadcast.clone()], broadcasts);
    assert_eq!(vec![targeted.clone()], targeteds);

    let changes = vec![broadcast.clone(), targeted.clone()];
    assert_eq!(
        vec![broadcast.clone(), targeted.clone()],
        change::filter_for_node(SELF, &changes)
    );
    assert_eq!(
        vec![broadcast.clone()],
        change::filter_for_node(NodeId(2), &changes),
        "a targeted change reaches its target only"
    );
    assert!(change::has_full(&[change::full_update()]));
    assert!(!change::has_full(&[broadcast]));
}

/// The rest of the constructors, which the original's test file does not
/// cover on their own.
#[test]
fn the_other_constructors() {
    assert_eq!("full self update", change::full_self(SELF).reason);
    assert_eq!(SELF, change::full_self(SELF).target_node);

    assert_eq!("DNS config update", change::dns_config().reason);
    assert!(change::dns_config().include_dns);

    assert_eq!("user added", change::user_added().reason);
    assert!(change::user_added().is_full());
    assert_eq!("user removed", change::user_removed().reason);
    assert!(change::user_removed().is_full());

    assert_eq!("extra records update", change::extra_records().reason);
    assert!(change::extra_records().include_dns);

    let change = change::endpoint_or_derp_update(PeerChange {
        node_id: NodeID(9),
        ..PeerChange::default()
    });
    assert_eq!("endpoint/DERP update", change.reason);
    assert_eq!(1, change.peer_patches.len());

    let expiry = at("2026-01-02T03:04:05Z");
    let change = change::key_expiry_for(SELF, expiry);
    assert_eq!("key expiry", change.reason);
    assert_eq!(SELF, change.origin_node);
    assert_eq!(
        Some("2026-01-02T03:04:05Z".to_owned()),
        change.peer_patches[0].key_expiry
    );

    let change = change::node_added(SELF);
    assert_eq!("node added", change.reason);
    assert_eq!(SELF, change.origin_node);
    assert_eq!(vec![SELF], change.peers_changed);
}
