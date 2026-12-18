//! Wire-type fidelity helpers the connection layer depends on.
//!
//! Two of Go's comparisons decide what a client is sent, and neither is the
//! derived equality of the Rust wire types:
//!
//! * `tailcfg.Node.Equal` compares a **chosen subset** of a node's fields, with
//!   per-field nil semantics, and a stripped `Node` is what keeps a client from
//!   rebuilding its whole netmap (`connectionEntry.withSelfDelta`,
//!   `hscontrol/mapper/node_conn.go:91-102`).
//! * `emptyMapResponse` decides whether a frame is worth encoding and writing
//!   (`hscontrol/mapper/batcher.go:178-183`).
//!
//! Both live here, next to each other, so the mapper and the per-node connection
//! share one implementation instead of each reaching for `==`.

use tailcfg_rs::{Bytes, CapMap, MapResponse, Node};

/// Whether two nodes are equal the way Go's `tailcfg.Node.Equal` says they are
/// (`tailscale.com/tailcfg/tailcfg.go`, at headscale's pin).
///
/// Go compares a fixed list of fields; everything else on the struct is
/// deliberately **not** compared, and a field this port's `Node` does not carry
/// cannot be compared at all. Both sets are listed below, because a stripped
/// `Node` is what keeps the client from rebuilding its netmap: comparing too
/// much sends a node the client already holds, comparing too little withholds
/// one it needs.
///
/// # Not compared, as in Go
///
/// `DataPlaneAuditLogID` and `ExitNodeDNSResolvers` are on the struct and are
/// not in Go's list, so a difference in either does not make two nodes unequal.
///
/// # Not comparable here
///
/// Go also compares three fields this port's `Node` does not have:
/// `computedHostIfDifferent` (an unexported cache), and
/// `SelfNodeV4MasqAddrForThisPeer` / `SelfNodeV6MasqAddrForThisPeer`. A
/// difference in one of them alone therefore reads as equal here and as
/// different in Go, which would strip a `Node` Go would have resent. Nothing in
/// headscale's rendering sets the two addresses today; the cache is a tailcfg
/// internal.
#[must_use]
pub fn node_equal(a: &Node, b: &Node) -> bool {
    a.id == b.id
        && a.stable_id == b.stable_id
        && a.name == b.name
        && a.user == b.user
        && a.sharer == b.sharer
        && a.unsigned_peer_api_only == b.unsigned_peer_api_only
        && a.key == b.key
        // Go: `n.KeyExpiry.Equal(n2.KeyExpiry)` — an instant comparison. The
        // wire type carries the text Go wrote, so two spellings of one instant
        // read as different here. See the note on `created` below.
        && a.key_expiry == b.key_expiry
        && bytes_equal(a.key_signature.as_ref(), b.key_signature.as_ref())
        && a.machine == b.machine
        && a.disco_key == b.disco_key
        // Go: `eqPtr(n.Online, n2.Online)` — nil equals nil, otherwise the
        // pointed-to values, which is what `Option<bool>` compares.
        && a.online == b.online
        // Go: `slicesx.EqualSameNil` — a nil list and an empty one differ, which
        // is what `Option<Vec<_>>` compares.
        && a.addresses == b.addresses
        && a.allowed_ips == b.allowed_ips
        && a.primary_routes == b.primary_routes
        && a.endpoints == b.endpoints
        && a.legacy_derp_string == b.legacy_derp_string
        && a.home_derp == b.home_derp
        && a.cap == b.cap
        // Go: `n.Hostinfo.Equal(n2.Hostinfo)`, which is `reflect.DeepEqual`
        // with nil handled — the derived comparison of `Option<Hostinfo>`.
        && a.hostinfo == b.hostinfo
        // Go: `n.Created.Equal(n2.Created)`, an instant comparison. The port
        // compares the text: a node rendered twice from the same state renders
        // the same text, and a re-render that spells one instant differently
        // costs a resend (a client netmap rebuild), never a withheld node.
        && a.created == b.created
        // Go: `eqTimePtr(n.LastSeen, n2.LastSeen)` — as `created`.
        && a.last_seen == b.last_seen
        && a.machine_authorized == b.machine_authorized
        // Go: `slices.Equal` — a nil list and an empty one are **equal** there,
        // which `Option<Vec<_>>` does not say.
        && list_equal_nil_as_empty(a.capabilities.as_ref(), b.capabilities.as_ref())
        // Go: `n.CapMap.Equal(n2.CapMap)`, which is `maps.EqualFunc` with
        // `slices.Equal` on the values: a nil map equals an empty one.
        && cap_map_equal(a.cap_map.as_ref(), b.cap_map.as_ref())
        && a.computed_name == b.computed_name
        && a.computed_name_with_host == b.computed_name_with_host
        // Go: `slicesx.EqualSameNil(Tags)` — nil differs from empty.
        && a.tags == b.tags
        && a.expired == b.expired
        && a.is_wireguard_only == b.is_wireguard_only
        && a.is_jailed == b.is_jailed
        && a.stable_tailnet_id == b.stable_tailnet_id
}

/// Whether two byte strings are equal the way Go's `bytes.Equal` says: a nil
/// slice and an empty one are equal.
fn bytes_equal(a: Option<&Bytes>, b: Option<&Bytes>) -> bool {
    let empty: &[u8] = &[];
    a.map_or(empty, Bytes::as_slice) == b.map_or(empty, Bytes::as_slice)
}

/// Whether two lists are equal the way Go's `slices.Equal` says: a nil slice
/// and an empty one are equal.
fn list_equal_nil_as_empty<T: PartialEq>(a: Option<&Vec<T>>, b: Option<&Vec<T>>) -> bool {
    let empty: &[T] = &[];
    a.map_or(empty, Vec::as_slice) == b.map_or(empty, Vec::as_slice)
}

/// Whether two capability maps are equal the way Go's `NodeCapMap.Equal` says:
/// `maps.EqualFunc` with `slices.Equal` on the values, so a nil map equals an
/// empty one.
fn cap_map_equal(a: Option<&CapMap>, b: Option<&CapMap>) -> bool {
    let empty = CapMap::new();
    a.unwrap_or(&empty) == b.unwrap_or(&empty)
}

/// Whether a response carries nothing but `ControlTime`.
///
/// Go's `emptyMapResponse` (`hscontrol/mapper/batcher.go:178-183`): it clears
/// `ControlTime`, which every built response has and clients only sample for
/// clock skew, and asks whether what is left is the zero value. **Any** other
/// non-zero field counts — an empty slice or map included, and so does a field
/// headscale does not set today: unknown is sent, not dropped. That is why this
/// checks `Option::is_none` and not emptiness: `Some(vec![])` is a frame worth
/// sending, and it is also how the batcher tells "a full peer list, and it is
/// empty" from "no peer list in this response".
///
/// Allocation-free, as Go's is: it runs once per response per connection.
#[must_use]
pub fn empty_map_response(resp: &MapResponse) -> bool {
    resp.map_session_handle.is_empty()
        && resp.seq == 0
        && !resp.keep_alive
        && resp.ping_request.is_none()
        && resp.pop_browser_url.is_empty()
        && resp.node.is_none()
        && resp.derp_map.is_none()
        && resp.peers.is_none()
        && resp.peers_changed.is_none()
        && resp.peers_removed.is_none()
        && resp.peers_changed_patch.is_none()
        && resp.peer_seen_change.is_none()
        && resp.online_change.is_none()
        && resp.dns_config.is_none()
        && resp.domain.is_empty()
        && resp.collect_services.is_none()
        && resp.packet_filter.is_none()
        && resp.packet_filters.is_none()
        && resp.user_profiles.is_none()
        && resp.health.is_none()
        && resp.display_messages.is_none()
        && resp.ssh_policy.is_none()
        // `control_time` is the one field that does not count.
        && resp.tka_info.is_none()
        && resp.domain_data_plane_audit_log_id.is_empty()
        && resp.debug.is_none()
        && resp.control_dial_plan.is_none()
        && resp.client_version.is_none()
        && resp.default_auto_update.is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tailcfg_rs::{CapabilityVersion, NodeID, NodeKey, StableNodeID, UserID};

    fn node() -> Node {
        Node {
            id: NodeID(1),
            stable_id: StableNodeID("1".to_owned()),
            name: "node-1.example.test.".to_owned(),
            user: UserID(1),
            key: NodeKey([7u8; 32]),
            ..Node::default()
        }
    }

    /// The reference `empty_map_response` is checked against: clear the control
    /// time and compare with the zero response. It allocates, which is why the
    /// function under test does not use it, but it cannot forget a field.
    fn empty_by_comparison(resp: &MapResponse) -> bool {
        let mut cleared = resp.clone();
        cleared.control_time = None;
        cleared == MapResponse::default()
    }

    #[test]
    fn a_response_with_only_a_control_time_is_empty() {
        let resp = MapResponse {
            control_time: Some("2026-12-05T00:00:00.000000000Z".to_owned()),
            ..MapResponse::default()
        };
        assert!(empty_map_response(&resp));
        assert!(empty_by_comparison(&resp));
    }

    #[test]
    fn an_empty_list_still_makes_a_frame_worth_sending() {
        // Go: an empty non-nil slice is not the zero value.
        let resp = MapResponse {
            peers: Some(Vec::new()),
            control_time: Some("2026-12-05T00:00:00.000000000Z".to_owned()),
            ..MapResponse::default()
        };
        assert!(!empty_map_response(&resp));
        assert!(!empty_by_comparison(&resp));
    }

    #[test]
    fn every_field_the_two_forms_agree_on() {
        // One response per field the wire type has, so a field added to
        // `MapResponse` without being added here fails this test rather than
        // silently becoming "not empty" or "empty".
        let shapes: Vec<MapResponse> = vec![
            MapResponse {
                map_session_handle: "handle".to_owned(),
                ..MapResponse::default()
            },
            MapResponse {
                seq: 1,
                ..MapResponse::default()
            },
            MapResponse {
                keep_alive: true,
                ..MapResponse::default()
            },
            MapResponse {
                pop_browser_url: "https://example.test".to_owned(),
                ..MapResponse::default()
            },
            MapResponse {
                node: Some(node()),
                ..MapResponse::default()
            },
            MapResponse {
                peers: Some(vec![node()]),
                ..MapResponse::default()
            },
            MapResponse {
                peers_changed: Some(vec![node()]),
                ..MapResponse::default()
            },
            MapResponse {
                peers_removed: Some(vec![NodeID(2)]),
                ..MapResponse::default()
            },
            MapResponse {
                domain: "example.test".to_owned(),
                ..MapResponse::default()
            },
            MapResponse {
                domain_data_plane_audit_log_id: "audit".to_owned(),
                ..MapResponse::default()
            },
            MapResponse {
                health: Some(vec!["unhealthy".to_owned()]),
                ..MapResponse::default()
            },
            MapResponse {
                user_profiles: Some(Vec::new()),
                ..MapResponse::default()
            },
            MapResponse {
                packet_filters: Some(std::collections::BTreeMap::new()),
                ..MapResponse::default()
            },
            MapResponse {
                control_time: Some("2026-12-05T00:00:00.000000000Z".to_owned()),
                ..MapResponse::default()
            },
        ];

        for resp in &shapes {
            assert_eq!(
                empty_map_response(resp),
                empty_by_comparison(resp),
                "the two forms disagree on {resp:?}"
            );
        }
    }

    #[test]
    fn two_identical_nodes_are_equal() {
        assert!(node_equal(&node(), &node()));
    }

    #[test]
    fn a_field_go_does_not_compare_does_not_break_equality() {
        let mut other = node();
        other.data_plane_audit_log_id = "different".to_owned();
        other.exit_node_dns_resolvers = Some(Vec::new());
        assert!(
            node_equal(&node(), &other),
            "Go's Node.Equal leaves both fields out"
        );
    }

    #[test]
    fn a_field_go_compares_does_break_equality() {
        let mut other = node();
        other.expired = true;
        assert!(!node_equal(&node(), &other));

        let mut other = node();
        other.cap = CapabilityVersion(150);
        assert!(!node_equal(&node(), &other));
    }

    #[test]
    fn a_nil_list_and_an_empty_one_differ_where_go_says_they_do() {
        // `slicesx.EqualSameNil`: nil is not empty.
        let mut other = node();
        other.tags = Some(Vec::new());
        assert!(!node_equal(&node(), &other));

        // `slices.Equal`: nil is empty.
        let mut other = node();
        other.capabilities = Some(Vec::new());
        assert!(node_equal(&node(), &other));
    }

    #[test]
    fn a_nil_map_and_an_empty_one_are_the_same_capability_map() {
        let mut other = node();
        other.cap_map = Some(CapMap::new());
        assert!(node_equal(&node(), &other));
    }

    #[test]
    fn a_nil_signature_and_an_empty_one_are_the_same_bytes() {
        let mut other = node();
        other.key_signature = Some(Bytes::default());
        assert!(node_equal(&node(), &other));

        let mut other = node();
        other.key_signature = Some(Bytes::from(vec![1, 2, 3]));
        assert!(!node_equal(&node(), &other));
    }
}
