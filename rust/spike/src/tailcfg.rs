//! The subset of `tailscale.com/tailcfg` a control *server* must emit.
//!
//! `ts_control_serde` cannot be used for the responses: `MapResponse`,
//! `RegisterResponse`, `DnsConfig`, `UserProfile` and friends are
//! `Deserialize`-only there (see rust/research/tailscale-rs-coverage.md §2.2),
//! and `RegisterRequest` is `Serialize`-only. So these types are written here,
//! with field names, order and `omitempty`/`omitzero` presence copied from the
//! pinned Go source (`tailcfg/tailcfg.go`, `tailcfg/derpmap.go`).
//!
//! Presence rules that matter to a real client:
//!   * `MapResponse.Node` must be non-nil in the *first* non-keep-alive
//!     response (`controlclient/direct.go`: "initial MapResponse lacked node").
//!   * `MapResponse.Peers` is `omitempty`: an empty peer list must be *omitted*,
//!     not sent as `[]` (an empty `PeersChanged` means "no change", an empty
//!     `Peers` is a full replacement — both are fine when omitted).
//!   * `PacketFilters` must carry `{"base": [...]}`; a `null` value *deletes*
//!     the named filter (`controlclient/map.go` `updateStateFromResponse`).
//!   * `Node.AllowedIPs` is `omitzero` (nil is special, empty is not);
//!     `Node.Addresses` has no tag at all and is always emitted.
//!   * `Node.Cap` is `omitzero`; headscale deliberately zeroes it for the self
//!     node (`hscontrol/mapper/builder.go:123`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// capability versions
// ---------------------------------------------------------------------------

/// `hscontrol/capver/capver_generated.go:95`
pub const MIN_SUPPORTED_CAPABILITY_VERSION: i64 = 123;

/// `tailcfg/tailcfg.go:202` at headscale's pin. Only used for logging and for
/// the `/key` floor message; the version actually negotiated is whatever the
/// client puts in its initiation header.
pub const CURRENT_CAPABILITY_VERSION: i64 = 150;

// ---------------------------------------------------------------------------
// key encodings
// ---------------------------------------------------------------------------

pub const MKEY: &str = "mkey";
pub const NODEKEY: &str = "nodekey";
pub const DISCOKEY: &str = "discokey";
pub const CHALPUB: &str = "chalpub";

/// `<prefix>:<64 lowercase hex>` — `tailscale.com/types/key/util.go:53-87`.
pub fn key_string(prefix: &str, bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(prefix.len() + 1 + 64);
    s.push_str(prefix);
    s.push(':');
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// The zero key, as Go's `appendHexKey` writes it for an unset public key.
pub fn zero_key(prefix: &str) -> String {
    key_string(prefix, &[0u8; 32])
}

/// Parse `<prefix>:<64 hex>` (either case, as Go's `parseHex` accepts).
pub fn parse_key(prefix: &str, s: &str) -> Option<[u8; 32]> {
    let want = prefix.len() + 1 + 64;
    if s.len() != want {
        return None;
    }
    let (p, hex) = s.split_once(':')?;
    if p != prefix || hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// GET /key
// ---------------------------------------------------------------------------

/// `tailcfg.OverTLSPublicKeyResponse` (`tailcfg/tailcfg.go:2978-2991`).
/// Both fields are always present; headscale leaves `LegacyPublicKey` zero.
#[derive(Serialize, Debug)]
pub struct OverTlsPublicKeyResponse {
    #[serde(rename = "legacyPublicKey")]
    pub legacy_public_key: String,
    #[serde(rename = "publicKey")]
    pub public_key: String,
}

// ---------------------------------------------------------------------------
// tailcfg.EarlyNoise
// ---------------------------------------------------------------------------

/// `tailcfg/tailcfg.go:3089-3093` — note the camelCase json tag.
#[derive(Serialize, Debug)]
pub struct EarlyNoise {
    #[serde(rename = "nodeKeyChallenge")]
    pub node_key_challenge: String,
}

// ---------------------------------------------------------------------------
// requests (inbound; lenient — unknown fields are ignored, like Go's decoder)
// ---------------------------------------------------------------------------

#[derive(Deserialize, Debug, Default, Clone)]
#[serde(default)]
pub struct Hostinfo {
    #[serde(rename = "Hostname")]
    pub hostname: String,
    #[serde(rename = "OS")]
    pub os: String,
    #[serde(rename = "BackendLogID")]
    pub backend_log_id: String,
    #[serde(rename = "RoutableIPs")]
    pub routable_ips: Option<Vec<String>>,
    #[serde(rename = "RequestTags")]
    pub request_tags: Option<Vec<String>>,
    #[serde(rename = "NetInfo")]
    pub net_info: Option<NetInfo>,
}

#[derive(Deserialize, Debug, Default, Clone)]
#[serde(default)]
pub struct NetInfo {
    #[serde(rename = "PreferredDERP")]
    pub preferred_derp: i64,
}

#[derive(Deserialize, Debug, Default, Clone)]
#[serde(default)]
pub struct RegisterAuth {
    #[serde(rename = "AuthKey")]
    pub auth_key: String,
}

/// `tailcfg.RegisterRequest` — only the fields the spike acts on.
#[derive(Deserialize, Debug, Default)]
#[serde(default)]
pub struct RegisterRequest {
    #[serde(rename = "Version")]
    pub version: i64,
    #[serde(rename = "NodeKey")]
    pub node_key: String,
    #[serde(rename = "OldNodeKey")]
    pub old_node_key: String,
    #[serde(rename = "Hostinfo")]
    pub hostinfo: Option<Hostinfo>,
    #[serde(rename = "Followup")]
    pub followup: String,
    #[serde(rename = "Auth")]
    pub auth: Option<RegisterAuth>,
    #[serde(rename = "Expiry")]
    pub expiry: Option<String>,
    #[serde(rename = "Ephemeral")]
    pub ephemeral: bool,
}

/// `tailcfg.MapRequest` — only the fields the spike acts on.
#[derive(Deserialize, Debug, Default)]
#[serde(default)]
pub struct MapRequest {
    #[serde(rename = "Version")]
    pub version: i64,
    /// `"zstd"` or `""`. Clients set it unconditionally.
    #[serde(rename = "Compress")]
    pub compress: String,
    #[serde(rename = "KeepAlive")]
    pub keep_alive: bool,
    #[serde(rename = "NodeKey")]
    pub node_key: String,
    #[serde(rename = "DiscoKey")]
    pub disco_key: String,
    /// `[]netip.AddrPort` -> `"1.2.3.4:41641"`
    #[serde(rename = "Endpoints")]
    pub endpoints: Vec<String>,
    #[serde(rename = "EndpointTypes")]
    pub endpoint_types: Vec<i64>,
    #[serde(rename = "Stream")]
    pub stream: bool,
    #[serde(rename = "Hostinfo")]
    pub hostinfo: Option<Hostinfo>,
    #[serde(rename = "OmitPeers")]
    pub omit_peers: bool,
    #[serde(rename = "DebugFlags")]
    pub debug_flags: Option<Vec<String>>,
}

// ---------------------------------------------------------------------------
// responses (outbound)
// ---------------------------------------------------------------------------

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

/// `tailcfg.User` (`tailcfg/tailcfg.go:288-293`).
#[derive(Serialize, Debug, Default)]
pub struct User {
    #[serde(rename = "ID")]
    pub id: i64,
    #[serde(rename = "DisplayName")]
    pub display_name: String,
    #[serde(rename = "ProfilePicURL", skip_serializing_if = "String::is_empty")]
    pub profile_pic_url: String,
    #[serde(rename = "Created", skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
}

/// `tailcfg.Login` (`tailcfg/tailcfg.go:297-304`).
#[derive(Serialize, Debug, Default)]
pub struct Login {
    #[serde(rename = "ID")]
    pub id: i64,
    #[serde(rename = "Provider")]
    pub provider: String,
    #[serde(rename = "LoginName")]
    pub login_name: String,
    #[serde(rename = "DisplayName")]
    pub display_name: String,
    #[serde(rename = "ProfilePicURL", skip_serializing_if = "String::is_empty")]
    pub profile_pic_url: String,
}

/// `tailcfg.RegisterResponse` (`tailcfg/tailcfg.go:1374-1388`). No json tags at
/// all in Go, so every field is always present and `NodeKeySignature` (a
/// `[]byte`) is `null` when unset.
#[derive(Serialize, Debug, Default)]
pub struct RegisterResponse {
    #[serde(rename = "User")]
    pub user: User,
    #[serde(rename = "Login")]
    pub login: Login,
    #[serde(rename = "NodeKeyExpired")]
    pub node_key_expired: bool,
    #[serde(rename = "MachineAuthorized")]
    pub machine_authorized: bool,
    #[serde(rename = "AuthURL")]
    pub auth_url: String,
    #[serde(rename = "NodeKeySignature")]
    pub node_key_signature: Option<String>,
    #[serde(rename = "Error")]
    pub error: String,
}

/// `tailcfg.UserProfile` (`tailcfg/tailcfg.go:309-321`).
#[derive(Serialize, Debug, Default, Clone)]
pub struct UserProfile {
    #[serde(rename = "ID")]
    pub id: i64,
    #[serde(rename = "LoginName")]
    pub login_name: String,
    #[serde(rename = "DisplayName")]
    pub display_name: String,
    #[serde(rename = "ProfilePicURL", skip_serializing_if = "String::is_empty")]
    pub profile_pic_url: String,
    #[serde(rename = "Groups", skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<String>>,
}

/// `tailcfg.Node` (`tailcfg/tailcfg.go:372-566`), declaration order preserved.
#[derive(Serialize, Debug, Default)]
pub struct Node {
    #[serde(rename = "ID")]
    pub id: i64,
    #[serde(rename = "StableID")]
    pub stable_id: String,
    /// FQDN with a trailing dot.
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "User")]
    pub user: i64,
    #[serde(rename = "Sharer", skip_serializing_if = "is_zero_i64")]
    pub sharer: i64,
    /// No tag in Go: always emitted.
    #[serde(rename = "Key")]
    pub key: String,
    #[serde(rename = "KeyExpiry", skip_serializing_if = "Option::is_none")]
    pub key_expiry: Option<String>,
    #[serde(rename = "Machine", skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    #[serde(rename = "DiscoKey", skip_serializing_if = "Option::is_none")]
    pub disco_key: Option<String>,
    /// No tag in Go: always emitted (even `null`).
    #[serde(rename = "Addresses")]
    pub addresses: Vec<String>,
    /// `omitzero`: nil means "same as Addresses"; an empty non-nil slice is `[]`.
    #[serde(rename = "AllowedIPs", skip_serializing_if = "Option::is_none")]
    pub allowed_ips: Option<Vec<String>>,
    #[serde(rename = "Endpoints", skip_serializing_if = "Option::is_none")]
    pub endpoints: Option<Vec<String>>,
    #[serde(rename = "DERP", skip_serializing_if = "Option::is_none")]
    pub legacy_derp_string: Option<String>,
    #[serde(rename = "HomeDERP", skip_serializing_if = "is_zero_i64")]
    pub home_derp: i64,
    #[serde(rename = "Hostinfo", skip_serializing_if = "Option::is_none")]
    pub hostinfo: Option<SelfHostinfo>,
    #[serde(rename = "Created", skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    /// `omitzero`. headscale zeroes the self node's Cap (`builder.go:123`).
    #[serde(rename = "Cap", skip_serializing_if = "is_zero_i64")]
    pub cap: i64,
    #[serde(rename = "Tags", skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(rename = "PrimaryRoutes", skip_serializing_if = "Option::is_none")]
    pub primary_routes: Option<Vec<String>>,
    #[serde(rename = "LastSeen", skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
    #[serde(rename = "Online", skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    #[serde(rename = "MachineAuthorized", skip_serializing_if = "is_false")]
    pub machine_authorized: bool,
    #[serde(rename = "Capabilities", skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Vec<String>>,
    #[serde(rename = "CapMap", skip_serializing_if = "Option::is_none")]
    pub cap_map: Option<BTreeMap<String, Vec<serde_json::Value>>>,
    #[serde(rename = "UnsignedPeerAPIOnly", skip_serializing_if = "is_false")]
    pub unsigned_peer_api_only: bool,
    #[serde(rename = "Expired", skip_serializing_if = "is_false")]
    pub expired: bool,
    #[serde(rename = "IsWireGuardOnly", skip_serializing_if = "is_false")]
    pub is_wireguard_only: bool,
    #[serde(rename = "IsJailed", skip_serializing_if = "is_false")]
    pub is_jailed: bool,
    #[serde(rename = "StableTailnetID", skip_serializing_if = "Option::is_none")]
    pub stable_tailnet_id: Option<String>,
}

/// The self-node `Hostinfo` headscale sends: `types.SelfHostinfo`
/// (`hscontrol/types/node.go:1626-1637`) keeps only these four fields.
#[derive(Serialize, Debug, Default)]
pub struct SelfHostinfo {
    #[serde(rename = "Hostname", skip_serializing_if = "String::is_empty")]
    pub hostname: String,
    #[serde(rename = "RoutableIPs", skip_serializing_if = "Option::is_none")]
    pub routable_ips: Option<Vec<String>>,
    #[serde(rename = "RequestTags", skip_serializing_if = "Option::is_none")]
    pub request_tags: Option<Vec<String>>,
    #[serde(rename = "Services", skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<serde_json::Value>>,
}

/// `tailcfg.DERPNode` (`tailcfg/derpmap.go:214-295`).
#[derive(Serialize, Debug, Default, Clone)]
pub struct DerpNode {
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "RegionID")]
    pub region_id: i64,
    #[serde(rename = "HostName")]
    pub host_name: String,
    #[serde(rename = "CertName", skip_serializing_if = "String::is_empty")]
    pub cert_name: String,
    #[serde(rename = "IPv4", skip_serializing_if = "String::is_empty")]
    pub ipv4: String,
    #[serde(rename = "IPv6", skip_serializing_if = "String::is_empty")]
    pub ipv6: String,
    #[serde(rename = "STUNPort", skip_serializing_if = "is_zero_i64")]
    pub stun_port: i64,
    #[serde(rename = "STUNOnly", skip_serializing_if = "is_false")]
    pub stun_only: bool,
    #[serde(rename = "DERPPort", skip_serializing_if = "is_zero_i64")]
    pub derp_port: i64,
    #[serde(rename = "InsecureForTests", skip_serializing_if = "is_false")]
    pub insecure_for_tests: bool,
    #[serde(rename = "STUNTestIP", skip_serializing_if = "String::is_empty")]
    pub stun_test_ip: String,
    #[serde(rename = "CanPort80", skip_serializing_if = "is_false")]
    pub can_port_80: bool,
}

/// `tailcfg.DERPRegion` (`tailcfg/derpmap.go:117-211`).
#[derive(Serialize, Debug, Default, Clone)]
pub struct DerpRegion {
    #[serde(rename = "RegionID")]
    pub region_id: i64,
    #[serde(rename = "RegionCode")]
    pub region_code: String,
    #[serde(rename = "RegionName")]
    pub region_name: String,
    #[serde(rename = "Latitude", skip_serializing_if = "is_zero_f64")]
    pub latitude: f64,
    #[serde(rename = "Longitude", skip_serializing_if = "is_zero_f64")]
    pub longitude: f64,
    #[serde(rename = "Avoid", skip_serializing_if = "is_false")]
    pub avoid: bool,
    #[serde(rename = "NoMeasureNoHome", skip_serializing_if = "is_false")]
    pub no_measure_no_home: bool,
    #[serde(rename = "Nodes")]
    pub nodes: Vec<DerpNode>,
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

/// `tailcfg.DERPMap` (`tailcfg/derpmap.go:19-40`). `Regions` is keyed by the
/// *decimal string* of the region ID; Go sorts map keys by string form, so a
/// `BTreeMap<String, _>` matches.
#[derive(Serialize, Debug, Default, Clone)]
pub struct DerpMap {
    #[serde(rename = "HomeParams", skip_serializing_if = "Option::is_none")]
    pub home_params: Option<serde_json::Value>,
    #[serde(rename = "Regions")]
    pub regions: BTreeMap<String, DerpRegion>,
    #[serde(rename = "omitDefaultRegions", skip_serializing_if = "is_false")]
    pub omit_default_regions: bool,
}

/// `tailcfg.DNSConfig` (`tailcfg/tailcfg.go:1786-1856`). headscale always sends
/// a non-nil pointer; with headscale's default config (`magic_dns: false`, no
/// nameservers) that serialises to `{}`.
#[derive(Serialize, Debug, Default)]
pub struct DnsConfig {
    #[serde(rename = "Resolvers", skip_serializing_if = "Option::is_none")]
    pub resolvers: Option<Vec<serde_json::Value>>,
    #[serde(rename = "Routes", skip_serializing_if = "Option::is_none")]
    pub routes: Option<BTreeMap<String, Vec<serde_json::Value>>>,
    #[serde(rename = "FallbackResolvers", skip_serializing_if = "Option::is_none")]
    pub fallback_resolvers: Option<Vec<serde_json::Value>>,
    #[serde(rename = "Domains", skip_serializing_if = "Option::is_none")]
    pub domains: Option<Vec<String>>,
    #[serde(rename = "Proxied", skip_serializing_if = "is_false")]
    pub proxied: bool,
    #[serde(rename = "Nameservers", skip_serializing_if = "Option::is_none")]
    pub nameservers: Option<Vec<String>>,
    #[serde(rename = "CertDomains", skip_serializing_if = "Option::is_none")]
    pub cert_domains: Option<Vec<String>>,
    #[serde(rename = "ExtraRecords", skip_serializing_if = "Option::is_none")]
    pub extra_records: Option<Vec<serde_json::Value>>,
    #[serde(rename = "ExitNodeFilteredSet", skip_serializing_if = "Option::is_none")]
    pub exit_node_filtered_set: Option<Vec<String>>,
}

/// `tailcfg.PortRange` (`tailcfg/tailcfg.go:1553-1556`).
#[derive(Serialize, Debug, Clone, Copy)]
pub struct PortRange {
    #[serde(rename = "First")]
    pub first: u16,
    #[serde(rename = "Last")]
    pub last: u16,
}

/// `tailcfg.NetPortRange` (`tailcfg/tailcfg.go:1575-1580`).
#[derive(Serialize, Debug, Clone)]
pub struct NetPortRange {
    #[serde(rename = "IP")]
    pub ip: String,
    #[serde(rename = "Ports")]
    pub ports: PortRange,
}

/// `tailcfg.FilterRule` (`tailcfg/tailcfg.go:1721-1777`).
#[derive(Serialize, Debug, Clone)]
pub struct FilterRule {
    /// No tag in Go: always emitted.
    #[serde(rename = "SrcIPs")]
    pub src_ips: Vec<String>,
    #[serde(rename = "DstPorts", skip_serializing_if = "Option::is_none")]
    pub dst_ports: Option<Vec<NetPortRange>>,
    #[serde(rename = "IPProto", skip_serializing_if = "Option::is_none")]
    pub ip_proto: Option<Vec<i64>>,
    #[serde(rename = "CapGrant", skip_serializing_if = "Option::is_none")]
    pub cap_grant: Option<Vec<serde_json::Value>>,
}

/// `tailcfg.MapResponse` (`tailcfg/tailcfg.go:2005-2220`), declaration order.
#[derive(Serialize, Debug, Default)]
pub struct MapResponse {
    #[serde(rename = "MapSessionHandle", skip_serializing_if = "String::is_empty")]
    pub map_session_handle: String,
    #[serde(rename = "Seq", skip_serializing_if = "is_zero_i64")]
    pub seq: i64,
    #[serde(rename = "KeepAlive", skip_serializing_if = "is_false")]
    pub keep_alive: bool,
    #[serde(rename = "PingRequest", skip_serializing_if = "Option::is_none")]
    pub ping_request: Option<serde_json::Value>,
    #[serde(rename = "PopBrowserURL", skip_serializing_if = "String::is_empty")]
    pub pop_browser_url: String,
    #[serde(rename = "Node", skip_serializing_if = "Option::is_none")]
    pub node: Option<Node>,
    #[serde(rename = "DERPMap", skip_serializing_if = "Option::is_none")]
    pub derp_map: Option<DerpMap>,
    #[serde(rename = "Peers", skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<Node>>,
    #[serde(rename = "PeersChanged", skip_serializing_if = "Option::is_none")]
    pub peers_changed: Option<Vec<Node>>,
    #[serde(rename = "PeersRemoved", skip_serializing_if = "Option::is_none")]
    pub peers_removed: Option<Vec<i64>>,
    #[serde(rename = "PeersChangedPatch", skip_serializing_if = "Option::is_none")]
    pub peers_changed_patch: Option<Vec<serde_json::Value>>,
    #[serde(rename = "PeerSeenChange", skip_serializing_if = "Option::is_none")]
    pub peer_seen_change: Option<BTreeMap<String, bool>>,
    #[serde(rename = "OnlineChange", skip_serializing_if = "Option::is_none")]
    pub online_change: Option<BTreeMap<String, bool>>,
    #[serde(rename = "DNSConfig", skip_serializing_if = "Option::is_none")]
    pub dns_config: Option<DnsConfig>,
    #[serde(rename = "Domain", skip_serializing_if = "String::is_empty")]
    pub domain: String,
    /// `opt.Bool` — a string type whose MarshalJSON is `true`/`false`/`null`.
    /// headscale calls `Set(false)`, which survives `omitempty` and marshals as
    /// `false` (`hscontrol/mapper/builder.go:148-150`).
    #[serde(rename = "CollectServices", skip_serializing_if = "Option::is_none")]
    pub collect_services: Option<bool>,
    #[serde(rename = "PacketFilter", skip_serializing_if = "Option::is_none")]
    pub packet_filter: Option<Vec<FilterRule>>,
    /// headscale always sends `{"base": filter}` (`builder.go:255-260`).
    #[serde(rename = "PacketFilters", skip_serializing_if = "Option::is_none")]
    pub packet_filters: Option<BTreeMap<String, Option<Vec<FilterRule>>>>,
    #[serde(rename = "UserProfiles", skip_serializing_if = "Option::is_none")]
    pub user_profiles: Option<Vec<UserProfile>>,
    #[serde(rename = "Health", skip_serializing_if = "Option::is_none")]
    pub health: Option<Vec<String>>,
    #[serde(rename = "SSHPolicy", skip_serializing_if = "Option::is_none")]
    pub ssh_policy: Option<serde_json::Value>,
    #[serde(rename = "ControlTime", skip_serializing_if = "Option::is_none")]
    pub control_time: Option<String>,
    #[serde(rename = "DomainDataPlaneAuditLogID", skip_serializing_if = "String::is_empty")]
    pub domain_data_plane_audit_log_id: String,
    #[serde(rename = "Debug", skip_serializing_if = "Option::is_none")]
    pub debug: Option<serde_json::Value>,
    #[serde(rename = "ControlDialPlan", skip_serializing_if = "Option::is_none")]
    pub control_dial_plan: Option<serde_json::Value>,
    #[serde(rename = "ClientVersion", skip_serializing_if = "Option::is_none")]
    pub client_version: Option<serde_json::Value>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_round_trip() {
        let raw = [0xabu8; 32];
        let s = key_string(NODEKEY, &raw);
        assert_eq!(s.len(), NODEKEY.len() + 1 + 64);
        assert!(s.starts_with("nodekey:abab"));
        assert_eq!(parse_key(NODEKEY, &s), Some(raw));
        assert_eq!(parse_key(MKEY, &s), None);
        assert_eq!(parse_key(NODEKEY, "nodekey:zz"), None);
        // Go's parseHex accepts upper case too.
        let upper = format!("nodekey:{}", "AB".repeat(32));
        assert_eq!(parse_key(NODEKEY, &upper), Some(raw));
    }

    #[test]
    fn zero_key_shape() {
        assert_eq!(
            zero_key(MKEY),
            format!("mkey:{}", "00".repeat(32)),
            "Go marshals an unset MachinePublic as mkey:<64 zeros>"
        );
    }

    #[test]
    fn empty_peer_list_is_omitted_not_null() {
        let resp = MapResponse {
            node: Some(Node::default()),
            peers: None,
            ..Default::default()
        };
        let v = serde_json::to_value(&resp).unwrap();
        assert!(v.get("Peers").is_none(), "Peers must be omitted when empty");
        assert!(v.get("Node").is_some());
    }

    #[test]
    fn node_field_presence() {
        let n = Node {
            id: 1,
            stable_id: "1".into(),
            name: "spike-1.tailnet.internal.".into(),
            user: 1,
            key: key_string(NODEKEY, &[1u8; 32]),
            disco_key: Some(key_string(DISCOKEY, &[2u8; 32])),
            addresses: vec!["100.64.0.1/32".into()],
            allowed_ips: Some(vec!["100.64.0.1/32".into()]),
            machine_authorized: true,
            ..Default::default()
        };
        let v = serde_json::to_value(&n).unwrap();
        // always emitted
        for f in ["ID", "StableID", "Name", "User", "Key", "Addresses"] {
            assert!(v.get(f).is_some(), "{f} must always be emitted");
        }
        // omitzero / omitempty and left at the zero value
        for f in [
            "Sharer",
            "KeyExpiry",
            "Machine",
            "DERP",
            "HomeDERP",
            "Cap",
            "Tags",
            "PrimaryRoutes",
            "LastSeen",
            "Online",
            "Capabilities",
            "CapMap",
            "UnsignedPeerAPIOnly",
            "Expired",
            "IsWireGuardOnly",
            "IsJailed",
            "StableTailnetID",
        ] {
            assert!(v.get(f).is_none(), "{f} must be omitted at its zero value");
        }
        assert_eq!(v["MachineAuthorized"], serde_json::json!(true));
        assert_eq!(v["AllowedIPs"], serde_json::json!(["100.64.0.1/32"]));
    }

    #[test]
    fn packet_filters_base_key_present() {
        let mut pf = BTreeMap::new();
        pf.insert(
            "base".to_string(),
            Some(vec![FilterRule {
                src_ips: vec!["100.64.0.0/10".into()],
                dst_ports: Some(vec![NetPortRange {
                    ip: "*".into(),
                    ports: PortRange {
                        first: 0,
                        last: 65535,
                    },
                }]),
                ip_proto: None,
                cap_grant: None,
            }]),
        );
        let resp = MapResponse {
            packet_filters: Some(pf),
            ..Default::default()
        };
        let s = serde_json::to_string(&resp).unwrap();
        assert!(s.contains("\"PacketFilters\":{\"base\":[{"), "{s}");
        assert!(s.contains("\"Ports\":{\"First\":0,\"Last\":65535}"), "{s}");
    }

    #[test]
    fn derp_map_regions_keyed_by_decimal_string() {
        let mut regions = BTreeMap::new();
        regions.insert(
            "1".to_string(),
            DerpRegion {
                region_id: 1,
                region_code: "spike".into(),
                region_name: "Spike".into(),
                nodes: vec![DerpNode {
                    name: "1".into(),
                    region_id: 1,
                    host_name: "127.0.0.1".into(),
                    derp_port: 8080,
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        let dm = DerpMap {
            home_params: None,
            regions,
            omit_default_regions: false,
        };
        let s = serde_json::to_string(&dm).unwrap();
        assert!(s.starts_with("{\"Regions\":{\"1\":"), "{s}");
        assert!(!s.contains("omitDefaultRegions"), "{s}");
    }
}
