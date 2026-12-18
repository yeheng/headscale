//! The map request and the map response: what the client asks for and what
//! the server tells it.
//!
//! `tailcfg.MapRequest` (`tailcfg/tailcfg.go:1438-1551`),
//! `tailcfg.MapResponse` (`tailcfg/tailcfg.go:2008-2220`),
//! `tailcfg.PeerChange` (`tailcfg/tailcfg.go:3033-3077`),
//! `tailcfg.PingRequest` (`tailcfg/tailcfg.go:1901-1938`),
//! `tailcfg.Debug` (`tailcfg/tailcfg.go:2373-2390`),
//! `tailcfg.ControlDialPlan` (`tailcfg/tailcfg.go:2337-2370`),
//! `tailcfg.ClientVersion` (`tailcfg/tailcfg.go:2305-2333`),
//! `tailcfg.DisplayMessage` (`tailcfg/tailcfg.go:2222-2256`) and
//! `tailcfg.TKAInfo` (`tailcfg/tka.go:87-102`).
//!
//! The presence rules matter more here than anywhere else:
//!
//! * `MapResponse.Peers` is `omitempty`: an empty peer list must be
//!   **omitted**, never `[]`.
//! * `MapResponse.PacketFilters` carries `{"base": [...]}`; a `null` value
//!   under a key **deletes** that filter
//!   (`controlclient/map.go`, `updateStateFromResponse`).
//! * `MapResponse.SSHPolicy` must be present: a missing policy means "keep
//!   the rules the client already has".
//! * `MapResponse.Node` must be present in the first response of a stream.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::derp::DERPMap;
use crate::dns::DNSConfig;
use crate::filter::FilterRule;
use crate::ids::{CapabilityVersion, DERPRegionID, NodeID};
use crate::keys::{DiscoKey, HardwareAttestationKey, NodeKey};
use crate::node::{Hostinfo, Node};
use crate::serde_util::{
    Bytes, CapMap, OptBool, is_false, is_none_or_empty, is_none_or_empty_bytes,
    is_none_or_empty_map, is_zero_f64, is_zero_i64, serialize_f64,
};
use crate::ssh::SSHPolicy;
use crate::user::UserProfile;

/// `tailcfg.MapRequest`: what the client sends to `POST /machine/map`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MapRequest {
    /// The client's capability version.
    #[serde(rename = "Version")]
    pub version: CapabilityVersion,
    /// The compression the client wants: `"zstd"` or `""`.
    #[serde(rename = "Compress", skip_serializing_if = "String::is_empty")]
    pub compress: String,
    /// Whether the server should send keep-alives.
    #[serde(rename = "KeepAlive", skip_serializing_if = "is_false")]
    pub keep_alive: bool,
    /// The node's WireGuard key.
    #[serde(rename = "NodeKey")]
    pub node_key: NodeKey,
    /// The node's disco key.
    #[serde(rename = "DiscoKey")]
    pub disco_key: DiscoKey,
    /// The hardware attestation key of the node, if it has one.
    #[serde(
        rename = "HardwareAttestationKey",
        skip_serializing_if = "Option::is_none"
    )]
    pub hardware_attestation_key: Option<HardwareAttestationKey>,
    /// The signature of the hardware attestation key.
    #[serde(
        rename = "HardwareAttestationKeySignature",
        skip_serializing_if = "is_none_or_empty_bytes"
    )]
    pub hardware_attestation_key_signature: Option<Bytes>,
    /// When the hardware attestation key was signed.
    #[serde(
        rename = "HardwareAttestationKeySignatureTimestamp",
        skip_serializing_if = "Option::is_none"
    )]
    pub hardware_attestation_key_signature_timestamp: Option<String>,
    /// Whether the client wants a stream of map responses.
    #[serde(rename = "Stream", skip_serializing_if = "is_false")]
    pub stream: bool,
    /// The client's own host information.
    #[serde(rename = "Hostinfo")]
    pub hostinfo: Option<Hostinfo>,
    /// The handle of the map session the client wants to reattach to.
    #[serde(rename = "MapSessionHandle", skip_serializing_if = "String::is_empty")]
    pub map_session_handle: String,
    /// The last sequence number the client processed in that session.
    #[serde(rename = "MapSessionSeq", skip_serializing_if = "is_zero_i64")]
    pub map_session_seq: i64,
    /// The client's UDP endpoints.
    #[serde(rename = "Endpoints", skip_serializing_if = "is_none_or_empty")]
    pub endpoints: Option<Vec<String>>,
    /// The kinds of the endpoints above, in the same order.
    #[serde(rename = "EndpointTypes", skip_serializing_if = "is_none_or_empty")]
    pub endpoint_types: Option<Vec<crate::wire::EndpointType>>,
    /// The hash of the latest AUM the client applied.
    #[serde(rename = "TKAHead", skip_serializing_if = "String::is_empty")]
    pub tka_head: String,
    /// Whether the client only wanted to fetch the DERP map.
    #[serde(rename = "ReadOnly", skip_serializing_if = "is_false")]
    pub read_only: bool,
    /// Whether the client is fine with the peers being left out.
    #[serde(rename = "OmitPeers", skip_serializing_if = "is_false")]
    pub omit_peers: bool,
    /// The debugging flags the client set.
    #[serde(rename = "DebugFlags", skip_serializing_if = "is_none_or_empty")]
    pub debug_flags: Option<Vec<String>>,
    /// An opaque handle the client uses to identify its connection.
    #[serde(
        rename = "ConnectionHandleForTest",
        skip_serializing_if = "String::is_empty"
    )]
    pub connection_handle_for_test: String,
}

/// `tailcfg.MapResponse`: the answer to a map request.
///
/// The zero value of every field means "unchanged". The field order is Go's.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MapResponse {
    /// The handle of this map session, sent in the first response only.
    #[serde(rename = "MapSessionHandle", skip_serializing_if = "String::is_empty")]
    pub map_session_handle: String,
    /// The sequence number of this response in the session.
    #[serde(rename = "Seq", skip_serializing_if = "is_zero_i64")]
    pub seq: i64,
    /// Whether this is only a keep-alive.
    #[serde(rename = "KeepAlive", skip_serializing_if = "is_false")]
    pub keep_alive: bool,
    /// A request for the client to prove it is still there.
    #[serde(rename = "PingRequest", skip_serializing_if = "Option::is_none")]
    pub ping_request: Option<PingRequest>,
    /// A URL the client should open.
    #[serde(rename = "PopBrowserURL", skip_serializing_if = "String::is_empty")]
    pub pop_browser_url: String,
    /// The node that made the request.
    #[serde(rename = "Node", skip_serializing_if = "Option::is_none")]
    pub node: Option<Node>,
    /// The DERP servers that are available.
    #[serde(rename = "DERPMap", skip_serializing_if = "Option::is_none")]
    pub derp_map: Option<DERPMap>,
    /// The complete list of peers.
    #[serde(rename = "Peers", skip_serializing_if = "is_none_or_empty")]
    pub peers: Option<Vec<Node>>,
    /// The peers that changed since the last response.
    #[serde(rename = "PeersChanged", skip_serializing_if = "is_none_or_empty")]
    pub peers_changed: Option<Vec<Node>>,
    /// The peers that are gone.
    #[serde(rename = "PeersRemoved", skip_serializing_if = "is_none_or_empty")]
    pub peers_removed: Option<Vec<NodeID>>,
    /// The peers that changed, in the lighter patch form.
    #[serde(rename = "PeersChangedPatch", skip_serializing_if = "is_none_or_empty")]
    pub peers_changed_patch: Option<Vec<PeerChange>>,
    /// How to update the peers' last seen times.
    #[serde(
        rename = "PeerSeenChange",
        skip_serializing_if = "is_none_or_empty_map"
    )]
    pub peer_seen_change: Option<BTreeMap<String, bool>>,
    /// How to update the peers' online state.
    #[serde(rename = "OnlineChange", skip_serializing_if = "is_none_or_empty_map")]
    pub online_change: Option<BTreeMap<String, bool>>,
    /// The DNS configuration of the node.
    #[serde(rename = "DNSConfig", skip_serializing_if = "Option::is_none")]
    pub dns_config: Option<DNSConfig>,
    /// The name of the tailnet.
    #[serde(rename = "Domain", skip_serializing_if = "String::is_empty")]
    pub domain: String,
    /// Whether the tailnet asked for the services of the peers.
    #[serde(rename = "CollectServices", skip_serializing_if = "Option::is_none")]
    pub collect_services: Option<OptBool>,
    /// The firewall rules.
    #[serde(rename = "PacketFilter", skip_serializing_if = "is_none_or_empty")]
    pub packet_filter: Option<Vec<FilterRule>>,
    /// The firewall rules, by name.
    ///
    /// A `null` value under a key deletes that filter, so the value is an
    /// option: `None` is `null`.
    #[serde(rename = "PacketFilters", skip_serializing_if = "is_none_or_empty_map")]
    pub packet_filters: Option<BTreeMap<String, Option<Vec<FilterRule>>>>,
    /// The user profiles of the nodes in the network map.
    #[serde(rename = "UserProfiles", skip_serializing_if = "is_none_or_empty")]
    pub user_profiles: Option<Vec<UserProfile>>,
    /// The health problems the control server sees.
    #[serde(rename = "Health", skip_serializing_if = "is_none_or_empty")]
    pub health: Option<Vec<String>>,
    /// The health messages the control server sends.
    #[serde(
        rename = "DisplayMessages",
        skip_serializing_if = "is_none_or_empty_map"
    )]
    pub display_messages: Option<BTreeMap<String, Option<DisplayMessage>>>,
    /// The SSH policy for incoming connections.
    ///
    /// This must not be absent: an absent policy means "keep the rules the
    /// client already has".
    #[serde(rename = "SSHPolicy", skip_serializing_if = "Option::is_none")]
    pub ssh_policy: Option<SSHPolicy>,
    /// The control server's clock.
    #[serde(rename = "ControlTime", skip_serializing_if = "Option::is_none")]
    pub control_time: Option<String>,
    /// The control server's view of the tailnet key authority.
    #[serde(rename = "TKAInfo", skip_serializing_if = "Option::is_none")]
    pub tka_info: Option<TKAInfo>,
    /// The per-tailnet data plane audit log ID.
    #[serde(
        rename = "DomainDataPlaneAuditLogID",
        skip_serializing_if = "String::is_empty"
    )]
    pub domain_data_plane_audit_log_id: String,
    /// The debug settings for the node.
    #[serde(rename = "Debug", skip_serializing_if = "Option::is_none")]
    pub debug: Option<Debug>,
    /// How the client should reach the control server.
    #[serde(rename = "ControlDialPlan", skip_serializing_if = "Option::is_none")]
    pub control_dial_plan: Option<ControlDialPlan>,
    /// The latest client version that is available.
    #[serde(rename = "ClientVersion", skip_serializing_if = "Option::is_none")]
    pub client_version: Option<ClientVersion>,
    /// The default auto update setting of the tailnet.
    #[serde(rename = "DefaultAutoUpdate", skip_serializing_if = "Option::is_none")]
    pub default_auto_update: Option<OptBool>,
}

/// `tailcfg.PeerChange`: a change to one peer, in the light patch form.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerChange {
    /// The peer that changed.
    #[serde(rename = "NodeID")]
    pub node_id: NodeID,
    /// The peer's new home DERP region.
    #[serde(rename = "DERPRegion", skip_serializing_if = "DERPRegionID::is_zero")]
    pub derp_region: DERPRegionID,
    /// The peer's new capability version.
    #[serde(rename = "Cap", skip_serializing_if = "CapabilityVersion::is_zero")]
    pub cap: CapabilityVersion,
    /// The peer's new capability map.
    #[serde(rename = "CapMap", skip_serializing_if = "is_none_or_empty_map")]
    pub cap_map: Option<CapMap>,
    /// The peer's new endpoints.
    #[serde(rename = "Endpoints", skip_serializing_if = "is_none_or_empty")]
    pub endpoints: Option<Vec<String>>,
    /// The peer's new WireGuard key.
    #[serde(rename = "Key", skip_serializing_if = "Option::is_none")]
    pub key: Option<NodeKey>,
    /// The peer's new node key signature.
    #[serde(
        rename = "KeySignature",
        skip_serializing_if = "is_none_or_empty_bytes"
    )]
    pub key_signature: Option<Bytes>,
    /// The peer's new disco key.
    #[serde(rename = "DiscoKey", skip_serializing_if = "Option::is_none")]
    pub disco_key: Option<DiscoKey>,
    /// The peer's new online state.
    #[serde(rename = "Online", skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    /// The peer's new last seen time.
    #[serde(rename = "LastSeen", skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
    /// The peer's new key expiry.
    #[serde(rename = "KeyExpiry", skip_serializing_if = "Option::is_none")]
    pub key_expiry: Option<String>,
}

/// `tailcfg.PingRequest`: a request for the client to prove it is there.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PingRequest {
    /// The URL the client must reach.
    #[serde(rename = "URL")]
    pub url: String,
    /// Whether the client must use the Noise transport.
    #[serde(rename = "URLIsNoise", skip_serializing_if = "is_false")]
    pub url_is_noise: bool,
    /// Whether to log about a successful ping.
    #[serde(rename = "Log", skip_serializing_if = "is_false")]
    pub log: bool,
    /// The kinds of ping to run, comma separated.
    #[serde(rename = "Types", skip_serializing_if = "String::is_empty")]
    pub types: String,
    /// The address to ping.
    #[serde(rename = "IP", skip_serializing_if = "String::is_empty")]
    pub ip: String,
    /// The payload of a client-to-node request.
    #[serde(rename = "Payload", skip_serializing_if = "is_none_or_empty_bytes")]
    pub payload: Option<Bytes>,
}

/// `tailcfg.Debug`: the debug settings of a node.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Debug {
    /// How long the client should sleep.
    #[serde(
        rename = "SleepSeconds",
        skip_serializing_if = "is_zero_f64",
        serialize_with = "serialize_f64"
    )]
    pub sleep_seconds: f64,
    /// Whether the client should stop sending logs.
    #[serde(rename = "DisableLogTail", skip_serializing_if = "is_false")]
    pub disable_log_tail: bool,
    /// The exit code the client should exit with.
    #[serde(rename = "Exit", skip_serializing_if = "Option::is_none")]
    pub exit: Option<i64>,
}

/// `tailcfg.ControlDialPlan`: how the client should reach the control server.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ControlDialPlan {
    /// The addresses to try, in order of preference.
    #[serde(rename = "Candidates")]
    pub candidates: Option<Vec<ControlIPCandidate>>,
}

/// `tailcfg.ControlIPCandidate`: one address to reach the control server at.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ControlIPCandidate {
    /// The address to connect to.
    #[serde(rename = "IP", skip_serializing_if = "String::is_empty")]
    pub ip: String,
    /// The host to connect to with an HTTPS `CONNECT` request.
    #[serde(rename = "ACEHost", skip_serializing_if = "String::is_empty")]
    pub ace_host: String,
    /// How long to wait before trying this candidate.
    #[serde(
        rename = "DialStartDelaySec",
        skip_serializing_if = "is_zero_f64",
        serialize_with = "serialize_f64"
    )]
    pub dial_start_delay_sec: f64,
    /// How long to wait for this candidate.
    #[serde(
        rename = "DialTimeoutSec",
        skip_serializing_if = "is_zero_f64",
        serialize_with = "serialize_f64"
    )]
    pub dial_timeout_sec: f64,
    /// Which candidate to prefer, the higher the better.
    #[serde(rename = "Priority", skip_serializing_if = "is_zero_i64")]
    pub priority: i64,
}

/// `tailcfg.ClientVersion`: the latest client version that is available.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientVersion {
    /// Whether the client already runs the latest build.
    #[serde(rename = "RunningLatest", skip_serializing_if = "is_false")]
    pub running_latest: bool,
    /// The latest version available for download.
    #[serde(rename = "LatestVersion", skip_serializing_if = "String::is_empty")]
    pub latest_version: String,
    /// Whether the client is missing an important security update.
    #[serde(rename = "UrgentSecurityUpdate", skip_serializing_if = "is_false")]
    pub urgent_security_update: bool,
    /// Whether to notify the client about a new version.
    #[serde(rename = "Notify", skip_serializing_if = "is_false")]
    pub notify: bool,
    /// The URL to open when the client is notified.
    #[serde(rename = "NotifyURL", skip_serializing_if = "String::is_empty")]
    pub notify_url: String,
    /// The text of the notification.
    #[serde(rename = "NotifyText", skip_serializing_if = "String::is_empty")]
    pub notify_text: String,
}

/// `tailcfg.DisplayMessage`: a health message for the node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DisplayMessage {
    /// The title of the message.
    #[serde(rename = "Title")]
    pub title: String,
    /// The body of the message.
    #[serde(rename = "Text")]
    pub text: String,
    /// How serious the message is.
    #[serde(rename = "Severity")]
    pub severity: String,
    /// Whether the message means the node loses its internet access.
    #[serde(rename = "ImpactsConnectivity", skip_serializing_if = "is_false")]
    pub impacts_connectivity: bool,
    /// The action the user can take.
    #[serde(rename = "PrimaryAction", skip_serializing_if = "Option::is_none")]
    pub primary_action: Option<DisplayMessageAction>,
}

/// `tailcfg.DisplayMessageAction`: the action of a display message.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DisplayMessageAction {
    /// The URL to open.
    #[serde(rename = "URL")]
    pub url: String,
    /// The label of the button.
    #[serde(rename = "Label")]
    pub label: String,
}

/// `tailcfg.TKAInfo`: the control server's view of the tailnet key authority.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TKAInfo {
    /// The hash of the latest AUM applied to the authority.
    #[serde(rename = "Head", skip_serializing_if = "String::is_empty")]
    pub head: String,
    /// Whether the control server believes tailnet lock should be off.
    #[serde(rename = "Disabled", skip_serializing_if = "is_false")]
    pub disabled: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_map_response_is_an_empty_object() {
        assert_eq!(
            serde_json::to_string(&MapResponse::default()).unwrap(),
            "{}"
        );
    }

    #[test]
    fn peers_are_omitted_when_there_are_none() {
        let response = MapResponse {
            peers: Some(Vec::new()),
            ..Default::default()
        };
        // `omitempty` drops an empty list, it never writes [].
        assert_eq!(serde_json::to_string(&response).unwrap(), "{}");
    }

    #[test]
    fn packet_filters_carry_the_base_key() {
        let mut filters = BTreeMap::new();
        filters.insert(
            "base".to_owned(),
            Some(vec![FilterRule {
                src_ips: Some(vec!["100.64.0.0/10".to_owned()]),
                ..Default::default()
            }]),
        );
        let response = MapResponse {
            packet_filters: Some(filters),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&response).unwrap(),
            r#"{"PacketFilters":{"base":[{"SrcIPs":["100.64.0.0/10"]}]}}"#
        );
    }

    #[test]
    fn a_null_packet_filter_deletes_the_filter() {
        let mut filters = BTreeMap::new();
        filters.insert("base".to_owned(), None);
        let response = MapResponse {
            packet_filters: Some(filters),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&response).unwrap(),
            r#"{"PacketFilters":{"base":null}}"#
        );
    }

    #[test]
    fn collect_services_survives_as_false() {
        let response = MapResponse {
            collect_services: Some(OptBool::False),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&response).unwrap(),
            r#"{"CollectServices":false}"#
        );
    }

    #[test]
    fn map_response_keeps_go_s_field_order() {
        let response = MapResponse {
            map_session_handle: "handle".to_owned(),
            seq: 3,
            keep_alive: true,
            node: Some(Node::default()),
            peers: Some(vec![Node::default()]),
            peers_removed: Some(vec![NodeID(4)]),
            dns_config: Some(DNSConfig::default()),
            domain: "example.com".to_owned(),
            control_time: Some("2026-12-04T15:00:06.711511+08:00".to_owned()),
            domain_data_plane_audit_log_id: "log".to_owned(),
            ..Default::default()
        };
        let json = serde_json::to_string(&response).unwrap();
        let order: Vec<usize> = [
            "MapSessionHandle",
            "Seq",
            "KeepAlive",
            "Node",
            "Peers",
            "PeersRemoved",
            "DNSConfig",
            "Domain",
            "ControlTime",
            "DomainDataPlaneAuditLogID",
        ]
        .iter()
        .map(|field| {
            json.find(&format!("\"{field}\""))
                .unwrap_or_else(|| panic!("{field}"))
        })
        .collect();
        assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "{json}");
    }

    #[test]
    fn map_request_always_writes_the_version_and_the_keys() {
        let request = MapRequest::default();
        let json = serde_json::to_string(&request).unwrap();
        assert!(json.contains(r#""Version":0"#));
        assert!(json.contains(r#""NodeKey":"nodekey:0000000000000000000000000000000000000000000000000000000000000000""#));
        assert!(json.contains(r#""DiscoKey":"discokey:0000000000000000000000000000000000000000000000000000000000000000""#));
        assert!(json.contains(r#""Hostinfo":null"#));
        // Everything else is dropped.
        assert!(!json.contains("Compress"));
        assert!(!json.contains("Stream"));
        assert!(!json.contains("OmitPeers"));
    }

    #[test]
    fn peer_change_drops_what_go_drops() {
        let change = PeerChange {
            node_id: NodeID(2),
            online: Some(false),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&change).unwrap(),
            r#"{"NodeID":2,"Online":false}"#
        );
    }

    #[test]
    fn peer_change_keeps_go_s_field_order() {
        let change = PeerChange {
            node_id: NodeID(4),
            derp_region: DERPRegionID(900),
            cap: CapabilityVersion(152),
            endpoints: Some(vec!["192.168.83.250:62131".to_owned()]),
            online: Some(true),
            last_seen: Some("2026-12-04T15:09:51.63911+08:00".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&change).unwrap(),
            concat!(
                r#"{"NodeID":4,"DERPRegion":900,"Cap":152,"#,
                r#""Endpoints":["192.168.83.250:62131"],"Online":true,"#,
                r#""LastSeen":"2026-12-04T15:09:51.63911+08:00"}"#
            )
        );
    }

    #[test]
    fn ping_request_keeps_go_s_field_order() {
        let ping = PingRequest {
            url: "https://controlplane.tailscale.com/ping".to_owned(),
            url_is_noise: true,
            types: "TSMP".to_owned(),
            ip: "100.64.0.1".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&ping).unwrap(),
            concat!(
                r#"{"URL":"https://controlplane.tailscale.com/ping","URLIsNoise":true,"#,
                r#""Types":"TSMP","IP":"100.64.0.1"}"#
            )
        );
    }

    #[test]
    fn debug_keeps_go_s_field_order() {
        let debug = Debug {
            sleep_seconds: 5.5,
            disable_log_tail: true,
            exit: Some(3),
        };
        assert_eq!(
            serde_json::to_string(&debug).unwrap(),
            r#"{"SleepSeconds":5.5,"DisableLogTail":true,"Exit":3}"#
        );
        assert_eq!(serde_json::to_string(&Debug::default()).unwrap(), "{}");
    }

    #[test]
    fn control_dial_plan_keeps_go_s_field_order() {
        let plan = ControlDialPlan {
            candidates: Some(vec![ControlIPCandidate {
                ip: "1.2.3.4".to_owned(),
                ace_host: "controlplane.tailscale.com".to_owned(),
                dial_start_delay_sec: 1.5,
                dial_timeout_sec: 30.0,
                priority: 2,
            }]),
        };
        assert_eq!(
            serde_json::to_string(&plan).unwrap(),
            concat!(
                r#"{"Candidates":[{"IP":"1.2.3.4","ACEHost":"controlplane.tailscale.com","#,
                r#""DialStartDelaySec":1.5,"DialTimeoutSec":30,"Priority":2}]}"#
            )
        );
    }

    #[test]
    fn client_version_keeps_go_s_field_order() {
        let version = ClientVersion {
            running_latest: true,
            latest_version: "1.106.3".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&version).unwrap(),
            r#"{"RunningLatest":true,"LatestVersion":"1.106.3"}"#
        );
    }

    #[test]
    fn display_message_keeps_go_s_field_order() {
        let message = DisplayMessage {
            title: "Session expired".to_owned(),
            text: "Log in again.".to_owned(),
            severity: "high".to_owned(),
            impacts_connectivity: true,
            primary_action: Some(DisplayMessageAction {
                url: "https://login.tailscale.com".to_owned(),
                label: "Log in".to_owned(),
            }),
        };
        assert_eq!(
            serde_json::to_string(&message).unwrap(),
            concat!(
                r#"{"Title":"Session expired","Text":"Log in again.","Severity":"high","#,
                r#""ImpactsConnectivity":true,"#,
                r#""PrimaryAction":{"URL":"https://login.tailscale.com","Label":"Log in"}}"#
            )
        );
    }

    #[test]
    fn tka_info_keeps_go_s_field_order() {
        let tka = TKAInfo {
            head: "head".to_owned(),
            disabled: true,
        };
        assert_eq!(
            serde_json::to_string(&tka).unwrap(),
            r#"{"Head":"head","Disabled":true}"#
        );
        assert_eq!(serde_json::to_string(&TKAInfo::default()).unwrap(), "{}");
    }
}
