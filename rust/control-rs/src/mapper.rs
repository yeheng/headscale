//! The `MapResponse` builder: what the server tells a node.
//!
//! The Go original builds it in `hscontrol/mapper/builder.go`, with the
//! builder's methods named after the parts of the response they fill in. The
//! port keeps that shape: the state hands over the pieces (the peers, the
//! filter, the SSH policy, the DNS configuration, the DERP map, the user
//! profiles, the capability map) and this module assembles them into the
//! wire's `tailcfg.MapResponse`.
//!
//! The field *presence* is the load-bearing part, and the golden corpus is
//! the oracle:
//!
//! * `Peers` is `omitempty`: an empty peer list must be **omitted**, never
//!   `[]`.
//! * `PacketFilters` carries `{"base": [...]}`; a `null` value under a key
//!   **deletes** that filter (`controlclient/map.go`).
//! * `SSHPolicy` must be present: an absent policy means "keep the rules the
//!   client already has" (`hscontrol/policy/v2/filter.go:500-502`).
//! * `Node` must be present in the first response of a stream.

use std::collections::BTreeMap;

use chrono::{DateTime, FixedOffset};
use tailcfg_rs::{
    CapMap, FilterRule, Hostinfo, MapResponse, Node, NodeID, OptBool, PeerChange, SSHPolicy,
    Service, ServiceProto, StableNodeID, UserProfile,
};

use crate::state::{ControlState, NodeView, TAGGED_DEVICES_USER_ID};
use crate::time::go_local;

/// The baseline capability map every node receives.
///
/// Go's `TailNode` stamps it on every node, whatever the policy says
/// (`hscontrol/types/node.go:1550-1579`): the SSH capability, the SSH
/// environment variables, the admin capability (headscale has no user roles,
/// so every user counts as an admin), the file sharing capability and the
/// default auto update setting.
///
/// The values are **empty non-nil lists**, not `null`: a `null` would mean
/// "this capability has no value at all".
#[must_use]
pub fn baseline_cap_map(auto_update_enabled: bool) -> CapMap {
    let mut map: CapMap = BTreeMap::new();
    map.insert("https://tailscale.com/cap/ssh".to_owned(), Vec::new());
    map.insert("ssh-env-vars".to_owned(), Vec::new());
    map.insert("https://tailscale.com/cap/is-admin".to_owned(), Vec::new());
    map.insert(
        "https://tailscale.com/cap/file-sharing".to_owned(),
        Vec::new(),
    );
    let value = if auto_update_enabled { "true" } else { "false" };
    map.insert(
        "default-auto-update".to_owned(),
        vec![
            tailcfg_rs::RawMessage::from_json(value)
                .unwrap_or_else(|_| tailcfg_rs::RawMessage::null()),
        ],
    );
    map
}

/// The part of a node's reported host information its own map entry carries.
///
/// `types.SelfHostinfo` (`hscontrol/types/node.go:1626-1637`): only the
/// hostname, the request tags, the routable IPs and the services survive; a
/// node that reported nothing gets `None`, which the wire omits.
#[must_use]
pub fn self_hostinfo(view: &NodeView) -> Option<Hostinfo> {
    let Some(reported) = view.hostinfo.as_ref() else {
        // Go returns the invalid view, which the wire omits.
        return None;
    };
    Some(Hostinfo {
        hostname: reported.hostname.clone(),
        request_tags: reported.request_tags.clone(),
        routable_ips: reported.routable_ips.clone(),
        services: reported.services.clone(),
        ..Hostinfo::default()
    })
}

/// The part of a node's reported host information its peers are sent.
///
/// `types.PeerHostinfo` (`hscontrol/types/node.go:1643-1665`): the hostname,
/// the operating system, the services but the DNS proxy, the SSH host keys
/// and the app connector.
///
/// The fields start empty and are only set when there is something to set:
/// a node whose only service is the DNS proxy has **no** `Services` on the
/// wire, not an empty list. A node that reported nothing gets `None`, which
/// the wire omits.
#[must_use]
pub fn peer_hostinfo(view: &NodeView) -> Option<Hostinfo> {
    let reported = view.hostinfo.as_ref()?;
    let services: Vec<Service> = reported
        .services
        .iter()
        .flatten()
        .filter(|service| service.proto != ServiceProto::peerapi_dns())
        .cloned()
        .collect();
    Some(Hostinfo {
        hostname: reported.hostname.clone(),
        os: reported.os.clone(),
        services: (!services.is_empty()).then_some(services),
        ssh_host_keys: reported
            .ssh_host_keys
            .clone()
            .filter(|keys| !keys.is_empty()),
        app_connector: (reported.app_connector == Some(OptBool::True)).then_some(OptBool::True),
        ..Hostinfo::default()
    })
}

/// The node's own entry in the map.
///
/// `WithSelfNode` (`hscontrol/mapper/builder.go:84-130`): only a node's own
/// entry is authorised, its capability version is deliberately zero (a client
/// knows its own version), and it carries no online state.
#[must_use]
pub fn self_node(view: &NodeView, cap_map: CapMap) -> Node {
    Node {
        id: NodeID(view.id.as_i64()),
        stable_id: StableNodeID(view.stable_id.clone()),
        name: view.name.clone(),
        user: view.user.into(),
        key: view.key,
        disco_key: view.disco_key,
        addresses: Some(view.addresses.clone()),
        allowed_ips: Some(view.allowed_ips()),
        endpoints: optional_list(&view.endpoints),
        home_derp: view.home_derp,
        hostinfo: self_hostinfo(view),
        created: Some(view.created.clone()),
        // "A client knows its own version and connection."
        cap: tailcfg_rs::CapabilityVersion(0),
        machine_authorized: true,
        cap_map: if cap_map.is_empty() {
            None
        } else {
            Some(cap_map)
        },
        // "only a node's own entry is authorised".
        expired: false,
        primary_routes: optional_list(&view.primary_routes),
        tags: optional_list(&view.tags),
        ..Default::default()
    }
}

/// A peer's entry in the map.
///
/// Go's `buildTailPeers` (`hscontrol/mapper/builder.go:334-408`): a peer
/// carries its capability version, its online state and, when it is offline,
/// the time it was last seen. It carries no machine authorization: only a
/// node's own entry is authorised.
#[must_use]
pub fn peer_node(view: &NodeView) -> Node {
    Node {
        id: NodeID(view.id.as_i64()),
        stable_id: StableNodeID(view.stable_id.clone()),
        name: view.name.clone(),
        user: view.user.into(),
        key: view.key,
        disco_key: view.disco_key,
        addresses: Some(view.addresses.clone()),
        allowed_ips: Some(view.allowed_ips()),
        endpoints: optional_list(&view.endpoints),
        home_derp: view.home_derp,
        hostinfo: peer_hostinfo(view),
        created: Some(view.created.clone()),
        cap: view.cap,
        online: view.online,
        last_seen: view.last_seen.clone(),
        expired: view.expired,
        primary_routes: optional_list(&view.primary_routes),
        tags: optional_list(&view.tags),
        ..Default::default()
    }
}

/// The peers of a node, as the wire's nodes, sorted by their id.
///
/// Go sorts the peers by their node id (`hscontrol/mapper/builder.go:398-403`).
#[must_use]
pub fn peer_nodes(peers: &[NodeView]) -> Vec<Node> {
    let mut nodes: Vec<Node> = peers.iter().map(peer_node).collect();
    nodes.sort_by_key(|node| node.id);
    nodes
}

/// The packet filters, always under the key `base`.
///
/// Go's `WithPacketFilters` (`hscontrol/mapper/builder.go:255-274`): the map
/// always has the key `base`, and the value is the filter the policy
/// produced, even when it is empty.
#[must_use]
pub fn packet_filters(filter: Vec<FilterRule>) -> BTreeMap<String, Option<Vec<FilterRule>>> {
    let mut filters = BTreeMap::new();
    filters.insert("base".to_owned(), Some(filter));
    filters
}

/// The SSH policy, never absent.
///
/// "Never nil: clients read a nil `SSHPolicy` as 'keep the previous rules' and
/// we always want to overwrite them" (`hscontrol/policy/v2/filter.go:496-502`).
#[must_use]
pub fn ssh_policy(rules: Vec<tailcfg_rs::SSHRule>) -> SSHPolicy {
    SSHPolicy { rules: Some(rules) }
}

/// The first map response of a stream: everything the node needs to know.
///
/// The Go original's `fullMapResponse` is never called — it carries a
/// `//nolint:unused` (`hscontrol/mapper/mapper.go:259`) — so the first map a
/// client gets is a *change* built by `buildFromChange`, and that is what
/// the golden corpus holds. This response is that change: the node's own
/// entry, the DERP map, the DNS configuration, the domain, the packet
/// filters, the user profiles, the SSH policy, the control time and the
/// debug settings.
///
/// Note that `CollectServices` is **not** set: only the unused
/// `fullMapResponse` sets it (`hscontrol/mapper/builder.go:148-150`), and the
/// corpus proves the first map does not carry it.
#[must_use]
pub fn full_map(
    state: &dyn ControlState,
    node: &NodeView,
    now: DateTime<FixedOffset>,
) -> MapResponse {
    let peers = state.peers_for(node);
    MapResponse {
        node: Some(self_node(node, state.cap_map_for(node))),
        derp_map: Some(state.derp_map()),
        dns_config: Some(state.dns_config_for(node)),
        domain: state.domain().to_owned(),
        packet_filters: Some(packet_filters(state.filter_for(node))),
        peers: peers_of(&peers),
        user_profiles: user_profiles(state, node, &peers),
        ssh_policy: Some(ssh_policy(state.ssh_policy_for(node))),
        control_time: Some(go_local(now)),
        debug: state.debug(),
        ..Default::default()
    }
}

/// The response that carries only the node's own entry.
///
/// Go's `selfMapResponse` (`hscontrol/mapper/mapper.go:281-296`): the peers
/// are left out, so the node does not think it got a new peer list.
#[must_use]
pub fn self_map(
    state: &dyn ControlState,
    node: &NodeView,
    now: DateTime<FixedOffset>,
) -> MapResponse {
    MapResponse {
        node: Some(self_node(node, state.cap_map_for(node))),
        control_time: Some(go_local(now)),
        ..Default::default()
    }
}

/// The response a policy change produces.
///
/// Go's `policyChangeResponse` (`hscontrol/mapper/mapper.go:298-330`): the
/// packet filters, the SSH policy and the node's own entry. The DNS
/// configuration is left out on purpose: it forces the client into a full
/// netmap rebuild.
#[must_use]
pub fn policy_map(
    state: &dyn ControlState,
    node: &NodeView,
    now: DateTime<FixedOffset>,
) -> MapResponse {
    let peers = state.peers_for(node);
    MapResponse {
        node: Some(self_node(node, state.cap_map_for(node))),
        packet_filters: Some(packet_filters(state.filter_for(node))),
        peers_changed: peers_of(&peers),
        user_profiles: user_profiles(state, node, &peers),
        ssh_policy: Some(ssh_policy(state.ssh_policy_for(node))),
        control_time: Some(go_local(now)),
        ..Default::default()
    }
}

/// The response that carries the peers that changed.
#[must_use]
pub fn peers_changed_map(
    state: &dyn ControlState,
    node: &NodeView,
    peers: &[NodeView],
    now: DateTime<FixedOffset>,
) -> MapResponse {
    MapResponse {
        peers_changed: peers_of(peers),
        user_profiles: user_profiles(state, node, peers),
        control_time: Some(go_local(now)),
        ..Default::default()
    }
}

/// The response that carries the peers that are gone.
///
/// The frame is built by hand, outside the builder
/// (`hscontrol/mapper/batcher.go:194-205`), and the golden corpus has no
/// reference for it.
#[must_use]
pub fn peers_removed_map(
    removed: &[tailcfg_rs::NodeID],
    now: DateTime<FixedOffset>,
) -> MapResponse {
    MapResponse {
        peers_removed: if removed.is_empty() {
            None
        } else {
            Some(removed.to_vec())
        },
        control_time: Some(go_local(now)),
        ..Default::default()
    }
}

/// The peers, as the wire's list, or nothing when there are none.
///
/// `Peers` is `omitempty`, so an empty list must be omitted and never
/// written as `[]`.
fn peers_of(peers: &[NodeView]) -> Option<Vec<Node>> {
    if peers.is_empty() {
        return None;
    }
    Some(peer_nodes(peers))
}

/// The user profiles of a response, or nothing when there are none.
///
/// Go's `WithUserProfiles` (`hscontrol/mapper/builder.go:203-230`): the
/// profile of the node's owner and of the owners of the peers *in this
/// response*, sorted by user id (the state builds them); and, for a tagged
/// node, one more for the node itself. A tagged node sees itself as a user
/// of its own, past every real user id (`taggedSelfUserID`), so that the
/// shared tagged-devices user does not make every tagged peer look like a
/// device of the same owner.
///
/// Public because the change-driven builder in `state-rs` assembles a
/// response from a change's flags and needs this one piece; it is the same
/// function the golden corpus proved, not a second copy of it.
#[must_use]
pub fn user_profiles(
    state: &dyn ControlState,
    node: &NodeView,
    peers: &[NodeView],
) -> Option<Vec<UserProfile>> {
    let mut profiles = state.user_profiles_for(node, peers);
    if node.is_tagged() {
        let base_domain = state.base_domain();
        let fqdn = if base_domain.is_empty() {
            node.given_name.clone()
        } else {
            format!("{}.{}.", node.given_name, base_domain)
        };
        profiles.push(UserProfile {
            id: tailcfg_rs::UserID(TAGGED_DEVICES_USER_ID.as_i64() + 1 + node.id.as_i64()),
            login_name: fqdn.trim_end_matches('.').to_owned(),
            display_name: node.given_name.clone(),
            profile_pic_url: String::new(),
            groups: None,
        });
    }
    if profiles.is_empty() {
        return None;
    }
    Some(profiles)
}

/// The response that carries a peer's endpoint or home DERP change.
///
/// Go's batcher builds it by hand when magicsock reports a change
/// (`hscontrol/mapper/batcher.go`): only the patch and the control time.
#[must_use]
pub fn peer_change_map(changes: &[PeerChange], now: DateTime<FixedOffset>) -> MapResponse {
    MapResponse {
        peers_changed_patch: if changes.is_empty() {
            None
        } else {
            Some(changes.to_vec())
        },
        control_time: Some(go_local(now)),
        ..Default::default()
    }
}

/// A list, or nothing when it is empty: Go's `omitempty` drops both.
fn optional_list(values: &[String]) -> Option<Vec<String>> {
    if values.is_empty() {
        return None;
    }
    Some(values.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{ChangeFeed, NodeId, RegisterError, RegisteredNode, Registration, UserId};
    use tailcfg_rs::{CapabilityVersion, DERPRegionID, DiscoKey, MachineKey, NodeKey, Service};
    use tailcfg_rs::{DERPMap, DNSConfig, Login, SSHRule, User};

    fn node() -> NodeView {
        NodeView {
            id: NodeId(1),
            stable_id: "1".to_owned(),
            given_name: "golden-1".to_owned(),
            name: "golden-1.tailnet.internal.".to_owned(),
            user: UserId(1),
            key: NodeKey([3u8; 32]),
            machine_key: MachineKey([4u8; 32]),
            disco_key: Some(DiscoKey([5u8; 32])),
            addresses: vec![
                "100.64.0.1/32".to_owned(),
                "fd7a:115c:a1e0::1/128".to_owned(),
            ],
            created: "2026-12-04T07:09:40.088547Z".to_owned(),
            cap: CapabilityVersion(152),
            home_derp: DERPRegionID(0),
            ..NodeView::empty()
        }
    }

    #[test]
    fn the_self_node_hides_what_a_client_already_knows() {
        let node = self_node(&node(), baseline_cap_map(false));
        let json = serde_json::to_string(&node).expect("the node serialises");
        assert!(
            !json.contains("\"Cap\""),
            "the self Cap is deliberately zero"
        );
        assert!(!json.contains("\"Online\""));
        assert!(!json.contains("\"LastSeen\""));
        assert!(!json.contains("\"Expired\""));
        assert!(json.contains("\"MachineAuthorized\":true"));
        assert_eq!(node.allowed_ips, node.addresses);
    }

    #[test]
    fn the_baseline_cap_map_is_a_set_of_empty_lists() {
        let map = baseline_cap_map(false);
        assert_eq!(
            map.get("https://tailscale.com/cap/ssh"),
            Some(&Vec::new()),
            "a baseline capability carries an empty, non-nil list"
        );
        let value = map
            .get("default-auto-update")
            .expect("the default auto update capability");
        assert_eq!(value.len(), 1);
        assert_eq!(value[0].as_str(), "false");
    }

    #[test]
    fn the_self_hostinfo_keeps_only_four_fields() {
        let mut view = node();
        view.hostinfo = Some(Hostinfo {
            hostname: "golden-1".to_owned(),
            os: "linux".to_owned(),
            ..Default::default()
        });
        let hostinfo = self_hostinfo(&view).expect("the node reported something");
        assert_eq!(hostinfo.hostname, "golden-1");
        assert!(
            hostinfo.os.is_empty(),
            "the self entry has no operating system"
        );
    }

    #[test]
    fn the_peer_hostinfo_drops_the_dns_proxy() {
        let mut view = node();
        view.hostinfo = Some(Hostinfo {
            hostname: "golden-1".to_owned(),
            os: "linux".to_owned(),
            services: Some(vec![
                Service {
                    proto: ServiceProto::peerapi4(),
                    port: 1234,
                    description: String::new(),
                },
                Service {
                    proto: ServiceProto::peerapi_dns(),
                    port: 1,
                    description: String::new(),
                },
            ]),
            ..Default::default()
        });
        let hostinfo = peer_hostinfo(&view).expect("the node reported something");
        let services = hostinfo.services.expect("the services are kept");
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].proto, ServiceProto::peerapi4());
        assert_eq!(hostinfo.os, "linux");
    }

    /// A node whose only service is the DNS proxy has no `Services` on the
    /// wire: Go's list starts nil and stays nil.
    #[test]
    fn a_peer_with_only_the_dns_proxy_has_no_services() {
        let mut view = node();
        view.hostinfo = Some(Hostinfo {
            hostname: "golden-4".to_owned(),
            services: Some(vec![Service {
                proto: ServiceProto::peerapi_dns(),
                port: 1,
                description: String::new(),
            }]),
            ..Default::default()
        });
        let hostinfo = peer_hostinfo(&view).expect("the node reported something");
        assert!(hostinfo.services.is_none(), "an empty list is not written");
        let peer = peer_node(&view);
        let text = tailcfg_rs::go_json::to_string(&peer).expect("a node");
        assert!(!text.contains("Services"), "{text}");
    }

    /// A node that reported nothing has no `Hostinfo` at all, on either side.
    #[test]
    fn a_node_without_a_report_has_no_hostinfo() {
        let view = node();
        assert!(self_hostinfo(&view).is_none());
        assert!(peer_hostinfo(&view).is_none());
        let text = tailcfg_rs::go_json::to_string(&peer_node(&view)).expect("a node");
        assert!(!text.contains("Hostinfo"), "{text}");
    }

    /// A tagged node sees itself as a user of its own, past every real user
    /// id (`taggedSelfUserID`), after the profiles of the owners.
    #[test]
    fn a_tagged_node_gets_a_profile_of_its_own() {
        let mut view = node();
        view.tags = vec!["tag:server".to_owned()];
        let profiles = user_profiles(&NoUsers, &view, &[]).expect("the tagged node's profile");
        assert_eq!(profiles.len(), 1);
        assert_eq!(
            profiles[0].id,
            tailcfg_rs::UserID(TAGGED_DEVICES_USER_ID.as_i64() + 1 + 1)
        );
        assert_eq!(profiles[0].login_name, "golden-1.tailnet.internal");
        assert_eq!(profiles[0].display_name, "golden-1");

        let plain = node();
        assert!(
            user_profiles(&NoUsers, &plain, &[]).is_none(),
            "nothing to write"
        );
    }

    /// A state that knows no node and no user.
    struct NoUsers;

    impl ControlState for NoUsers {
        fn node_by_machine_key(&self, _machine_key: &[u8; 32]) -> Option<NodeView> {
            None
        }

        fn node_by_id(&self, _id: NodeId) -> Option<NodeView> {
            None
        }

        fn node_by_node_key(&self, _key: &tailcfg_rs::NodeKey) -> Option<NodeView> {
            None
        }

        fn register_with_key(
            &self,
            _request: &tailcfg_rs::RegisterRequest,
            _machine_key: &tailcfg_rs::MachineKey,
        ) -> Result<Registration, RegisterError> {
            Err(RegisterError::Refused(String::new()))
        }

        fn register_with_user(
            &self,
            _request: &tailcfg_rs::RegisterRequest,
            _machine_key: &tailcfg_rs::MachineKey,
            _user: UserId,
        ) -> Result<RegisteredNode, RegisterError> {
            Err(RegisterError::Refused(String::new()))
        }

        fn register_interactive(
            &self,
            _request: &tailcfg_rs::RegisterRequest,
            _machine_key: &tailcfg_rs::MachineKey,
        ) -> Result<String, RegisterError> {
            Err(RegisterError::Refused(String::new()))
        }

        fn followup(
            &self,
            _request: &tailcfg_rs::RegisterRequest,
            _machine_key: &tailcfg_rs::MachineKey,
        ) -> Result<Registration, RegisterError> {
            Err(RegisterError::Refused(String::new()))
        }

        fn expire_node(&self, _id: NodeId, _at: &str) -> Result<NodeView, RegisterError> {
            Err(RegisterError::Refused(String::new()))
        }

        fn owner_of(&self, _node: &NodeView) -> (Option<User>, Option<Login>) {
            (None, None)
        }

        fn peers_for(&self, _node: &NodeView) -> Vec<NodeView> {
            Vec::new()
        }

        fn filter_for(&self, _node: &NodeView) -> Vec<FilterRule> {
            Vec::new()
        }

        fn ssh_policy_for(&self, _node: &NodeView) -> Vec<SSHRule> {
            Vec::new()
        }

        fn dns_config_for(&self, _node: &NodeView) -> DNSConfig {
            DNSConfig::default()
        }

        fn derp_map(&self) -> DERPMap {
            DERPMap::default()
        }

        fn user_profiles_for(&self, _node: &NodeView, _peers: &[NodeView]) -> Vec<UserProfile> {
            Vec::new()
        }

        fn cap_map_for(&self, _node: &NodeView) -> CapMap {
            CapMap::new()
        }

        fn domain(&self) -> &'static str {
            ""
        }

        fn base_domain(&self) -> &'static str {
            "tailnet.internal"
        }

        fn changes(&self) -> ChangeFeed {
            // A feed nobody writes to.
            let (sender, receiver) = tokio::sync::broadcast::channel(1);
            drop(sender);
            ChangeFeed::new(receiver)
        }
    }
}
