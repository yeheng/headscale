//! The node, and the host information a node reports about itself.
//!
//! `tailcfg.Node` (`tailcfg/tailcfg.go:372-566`), `tailcfg.Hostinfo`
//! (`tailcfg/tailcfg.go:892-985`), `tailcfg.NetInfo`
//! (`tailcfg/tailcfg.go:1095-1162`), `tailcfg.Service`
//! (`tailcfg/tailcfg.go:827-855`), `tailcfg.Location`
//! (`tailcfg/tailcfg.go:861-886`) and `tailcfg.TPMInfo`
//! (`tailcfg/tailcfg.go:990-1020`).
//!
//! The field order of each struct is Go's, so the bytes come out in Go's
//! order.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::ids::{CapabilityVersion, DERPRegionID, NodeID, StableNodeID, StableTailnetID, UserID};
use crate::keys::{DiscoKey, MachineKey, NodeKey};
use crate::serde_util::{
    Bytes, CapMap, OptBool, is_false, is_none_or_empty, is_none_or_empty_map, is_zero_f64,
    is_zero_i64, is_zero_u64, serialize_f64_map,
};

/// `tailcfg.Node`: a device in the tailnet.
///
/// The self node and the peers are the same type; only the fields the server
/// fills in differ. headscale zeroes the self node's `Cap` and leaves its
/// `Online` and `LastSeen` unset (`hscontrol/mapper/builder.go:120-123`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Node {
    /// `tailcfg.NodeID`.
    #[serde(rename = "ID")]
    pub id: NodeID,
    /// `tailcfg.StableNodeID`.
    #[serde(rename = "StableID")]
    pub stable_id: StableNodeID,
    /// The FQDN of the node, with a trailing dot.
    #[serde(rename = "Name")]
    pub name: String,
    /// The user who created the node.
    #[serde(rename = "User")]
    pub user: UserID,
    /// The user who shared the node, if it is not the user's own.
    #[serde(rename = "Sharer", skip_serializing_if = "UserID::is_zero")]
    pub sharer: UserID,
    /// The node's WireGuard key.
    #[serde(rename = "Key")]
    pub key: NodeKey,
    /// When the node's key expires; the Go zero time when it does not.
    #[serde(rename = "KeyExpiry", skip_serializing_if = "Option::is_none")]
    pub key_expiry: Option<String>,
    /// The node key signature, when the tailnet uses tailnet lock.
    #[serde(
        rename = "KeySignature",
        skip_serializing_if = "crate::serde_util::is_none_or_empty_bytes"
    )]
    pub key_signature: Option<Bytes>,
    /// The machine the node runs on.
    #[serde(rename = "Machine", skip_serializing_if = "Option::is_none")]
    pub machine: Option<MachineKey>,
    /// The node's disco key.
    #[serde(rename = "DiscoKey", skip_serializing_if = "Option::is_none")]
    pub disco_key: Option<DiscoKey>,
    /// The addresses of the node itself.
    ///
    /// Go gives this field no tag, so it is always written: `null` for a nil
    /// slice, `[]` for an empty one.
    #[serde(rename = "Addresses")]
    pub addresses: Option<Vec<String>>,
    /// The IP ranges routed to this node.
    ///
    /// `omitzero`, not `omitempty`: a nil list means "the same as
    /// `Addresses`", an empty one does not.
    #[serde(rename = "AllowedIPs", skip_serializing_if = "Option::is_none")]
    pub allowed_ips: Option<Vec<String>>,
    /// The node's UDP endpoints.
    #[serde(rename = "Endpoints", skip_serializing_if = "is_none_or_empty")]
    pub endpoints: Option<Vec<String>>,
    /// The legacy DERP region, as an IP:port string.
    #[serde(rename = "DERP", skip_serializing_if = "String::is_empty")]
    pub legacy_derp_string: String,
    /// The DERP region the node calls home.
    #[serde(rename = "HomeDERP", skip_serializing_if = "DERPRegionID::is_zero")]
    pub home_derp: DERPRegionID,
    /// What the node says about itself.
    ///
    /// `omitzero`: an absent host information is dropped, not written as
    /// `null`.
    #[serde(rename = "Hostinfo", skip_serializing_if = "Option::is_none")]
    pub hostinfo: Option<Hostinfo>,
    /// When the node was created.
    #[serde(rename = "Created", skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    /// The node's capability version.
    ///
    /// `omitzero`, and headscale sets it to zero for the self node on purpose
    /// (`hscontrol/mapper/builder.go:123`).
    #[serde(rename = "Cap", skip_serializing_if = "CapabilityVersion::is_zero")]
    pub cap: CapabilityVersion,
    /// The ACL tags of the node.
    #[serde(rename = "Tags", skip_serializing_if = "is_none_or_empty")]
    pub tags: Option<Vec<String>>,
    /// The routes the node is the primary router for.
    #[serde(rename = "PrimaryRoutes", skip_serializing_if = "is_none_or_empty")]
    pub primary_routes: Option<Vec<String>>,
    /// When the node was last seen.
    #[serde(rename = "LastSeen", skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
    /// Whether the node is connected to the control server.
    #[serde(rename = "Online", skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    /// Whether the node may use the tailnet.
    #[serde(rename = "MachineAuthorized", skip_serializing_if = "is_false")]
    pub machine_authorized: bool,
    /// The capabilities of the node, the older spelling of `cap_map`.
    #[serde(rename = "Capabilities", skip_serializing_if = "is_none_or_empty")]
    pub capabilities: Option<Vec<String>>,
    /// The capabilities of the node, with their values.
    #[serde(rename = "CapMap", skip_serializing_if = "is_none_or_empty_map")]
    pub cap_map: Option<CapMap>,
    /// Whether the node may only reach this node's peer API.
    #[serde(rename = "UnsignedPeerAPIOnly", skip_serializing_if = "is_false")]
    pub unsigned_peer_api_only: bool,
    /// The MagicDNS base name; the client fills this in, not the server.
    #[serde(rename = "ComputedName", skip_serializing_if = "String::is_empty")]
    pub computed_name: String,
    /// The display name of the node; the client fills this in.
    #[serde(
        rename = "ComputedNameWithHost",
        skip_serializing_if = "String::is_empty"
    )]
    pub computed_name_with_host: String,
    /// The per-node data plane audit log ID.
    #[serde(
        rename = "DataPlaneAuditLogID",
        skip_serializing_if = "String::is_empty"
    )]
    pub data_plane_audit_log_id: String,
    /// Whether the node's key has expired.
    #[serde(rename = "Expired", skip_serializing_if = "is_false")]
    pub expired: bool,
    /// The IPv4 the peer knows this node as, for masquerading.
    #[serde(
        rename = "SelfNodeV4MasqAddrForThisPeer",
        skip_serializing_if = "Option::is_none"
    )]
    pub self_node_v4_masq_addr_for_this_peer: Option<String>,
    /// The IPv6 the peer knows this node as, for masquerading.
    #[serde(
        rename = "SelfNodeV6MasqAddrForThisPeer",
        skip_serializing_if = "Option::is_none"
    )]
    pub self_node_v6_masq_addr_for_this_peer: Option<String>,
    /// Whether the node is a plain WireGuard peer.
    #[serde(rename = "IsWireGuardOnly", skip_serializing_if = "is_false")]
    pub is_wireguard_only: bool,
    /// Whether the node is jailed.
    #[serde(rename = "IsJailed", skip_serializing_if = "is_false")]
    pub is_jailed: bool,
    /// The DNS servers the node uses when it is an exit node.
    #[serde(
        rename = "ExitNodeDNSResolvers",
        skip_serializing_if = "is_none_or_empty"
    )]
    pub exit_node_dns_resolvers: Option<Vec<crate::dns::Resolver>>,
    /// The tailnet the node belongs to.
    #[serde(
        rename = "StableTailnetID",
        skip_serializing_if = "StableTailnetID::is_zero"
    )]
    pub stable_tailnet_id: StableTailnetID,
}

/// `tailcfg.Hostinfo`: what a node says about itself.
///
/// Go writes every field with `omitzero`, so a field the client did not fill
/// in is dropped rather than written as a zero value. The self node's entry
/// carries only `Hostname`, `RoutableIPs`, `RequestTags` and `Services`
/// (`hscontrol/types/node.go:1626-1637`), a peer's entry only `Hostname`,
/// `OS`, `Services`, `sshHostKeys` and `AppConnector`
/// (`hscontrol/types/node.go:1643-1665`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Hostinfo {
    /// The version of the client.
    #[serde(rename = "IPNVersion", skip_serializing_if = "String::is_empty")]
    pub ipn_version: String,
    /// The logtail ID of the frontend instance.
    #[serde(rename = "FrontendLogID", skip_serializing_if = "String::is_empty")]
    pub frontend_log_id: String,
    /// The logtail ID of the backend instance.
    #[serde(rename = "BackendLogID", skip_serializing_if = "String::is_empty")]
    pub backend_log_id: String,
    /// The operating system the client runs on.
    #[serde(rename = "OS", skip_serializing_if = "String::is_empty")]
    pub os: String,
    /// The version of the operating system.
    #[serde(rename = "OSVersion", skip_serializing_if = "String::is_empty")]
    pub os_version: String,
    /// Whether the client runs in a container.
    #[serde(rename = "Container", skip_serializing_if = "Option::is_none")]
    pub container: Option<OptBool>,
    /// The environment the client runs in.
    #[serde(rename = "Env", skip_serializing_if = "String::is_empty")]
    pub env: String,
    /// The distribution the client runs on.
    #[serde(rename = "Distro", skip_serializing_if = "String::is_empty")]
    pub distro: String,
    /// The version of the distribution.
    #[serde(rename = "DistroVersion", skip_serializing_if = "String::is_empty")]
    pub distro_version: String,
    /// The code name of the distribution.
    #[serde(rename = "DistroCodeName", skip_serializing_if = "String::is_empty")]
    pub distro_code_name: String,
    /// The application the client is, for tsnet clients.
    #[serde(rename = "App", skip_serializing_if = "String::is_empty")]
    pub app: String,
    /// Whether a desktop was detected.
    #[serde(rename = "Desktop", skip_serializing_if = "Option::is_none")]
    pub desktop: Option<OptBool>,
    /// The package the client came from.
    #[serde(rename = "Package", skip_serializing_if = "String::is_empty")]
    pub package: String,
    /// The model of the device.
    #[serde(rename = "DeviceModel", skip_serializing_if = "String::is_empty")]
    pub device_model: String,
    /// The push notification token of the device.
    #[serde(rename = "PushDeviceToken", skip_serializing_if = "String::is_empty")]
    pub push_device_token: String,
    /// The host name of the device.
    #[serde(rename = "Hostname", skip_serializing_if = "String::is_empty")]
    pub hostname: String,
    /// Whether the host blocks incoming connections.
    #[serde(rename = "ShieldsUp", skip_serializing_if = "is_false")]
    pub shields_up: bool,
    /// Whether the node exists because it was shared to the user.
    #[serde(rename = "ShareeNode", skip_serializing_if = "is_false")]
    pub sharee_node: bool,
    /// Whether the user opted out of logs and support.
    #[serde(rename = "NoLogsNoSupport", skip_serializing_if = "is_false")]
    pub no_logs_no_support: bool,
    /// Whether the node delegates its preferences to the tailnet admin.
    #[serde(rename = "RemoteConfig", skip_serializing_if = "is_false")]
    pub remote_config: bool,
    /// Whether the node wants to be wired up server side.
    #[serde(rename = "WireIngress", skip_serializing_if = "is_false")]
    pub wire_ingress: bool,
    /// Whether the node has a funnel endpoint.
    #[serde(rename = "IngressEnabled", skip_serializing_if = "is_false")]
    pub ingress_enabled: bool,
    /// Whether the node opted in to admin driven updates.
    #[serde(rename = "AllowsUpdate", skip_serializing_if = "is_false")]
    pub allows_update: bool,
    /// The machine type of the host.
    #[serde(rename = "Machine", skip_serializing_if = "String::is_empty")]
    pub machine: String,
    /// The `GOARCH` the client was built for.
    #[serde(rename = "GoArch", skip_serializing_if = "String::is_empty")]
    pub go_arch: String,
    /// The `GOARM`, `GOAMD64` and such of the build.
    #[serde(rename = "GoArchVar", skip_serializing_if = "String::is_empty")]
    pub go_arch_var: String,
    /// The Go version the client was built with.
    #[serde(rename = "GoVersion", skip_serializing_if = "String::is_empty")]
    pub go_version: String,
    /// The IP ranges this client can route.
    #[serde(rename = "RoutableIPs", skip_serializing_if = "is_none_or_empty")]
    pub routable_ips: Option<Vec<String>>,
    /// The ACL tags this node wants to claim.
    #[serde(rename = "RequestTags", skip_serializing_if = "is_none_or_empty")]
    pub request_tags: Option<Vec<String>>,
    /// The Wake-on-LAN MAC addresses of the node.
    #[serde(rename = "WoLMACs", skip_serializing_if = "is_none_or_empty")]
    pub wol_macs: Option<Vec<String>>,
    /// The services the node advertises.
    #[serde(rename = "Services", skip_serializing_if = "is_none_or_empty")]
    pub services: Option<Vec<Service>>,
    /// The network state of the node.
    #[serde(rename = "NetInfo", skip_serializing_if = "Option::is_none")]
    pub net_info: Option<NetInfo>,
    /// The SSH host keys the node advertises.
    #[serde(rename = "sshHostKeys", skip_serializing_if = "is_none_or_empty")]
    pub ssh_host_keys: Option<Vec<String>>,
    /// The cloud the node runs in.
    #[serde(rename = "Cloud", skip_serializing_if = "String::is_empty")]
    pub cloud: String,
    /// Whether the client runs in userspace mode.
    #[serde(rename = "Userspace", skip_serializing_if = "Option::is_none")]
    pub userspace: Option<OptBool>,
    /// Whether the subnet router runs in userspace mode.
    #[serde(rename = "UserspaceRouter", skip_serializing_if = "Option::is_none")]
    pub userspace_router: Option<OptBool>,
    /// Whether the client runs the app connector service.
    #[serde(rename = "AppConnector", skip_serializing_if = "Option::is_none")]
    pub app_connector: Option<OptBool>,
    /// The hash of the last tailnet service list the node saw.
    #[serde(rename = "ServicesHash", skip_serializing_if = "String::is_empty")]
    pub services_hash: String,
    /// Whether the node is willing to relay traffic for other peers.
    #[serde(rename = "PeerRelay", skip_serializing_if = "is_false")]
    pub peer_relay: bool,
    /// The exit node the client selected.
    #[serde(rename = "ExitNodeID", skip_serializing_if = "StableNodeID::is_zero")]
    pub exit_node_id: StableNodeID,
    /// Where the node is.
    #[serde(rename = "Location", skip_serializing_if = "Option::is_none")]
    pub location: Option<Location>,
    /// The TPM of the node, if it has one.
    #[serde(rename = "TPM", skip_serializing_if = "Option::is_none")]
    pub tpm: Option<TPMInfo>,
    /// Whether the node state is stored encrypted on disk.
    #[serde(rename = "StateEncrypted", skip_serializing_if = "Option::is_none")]
    pub state_encrypted: Option<OptBool>,
}

/// `tailcfg.NetInfo`: the network state of a node.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetInfo {
    /// Whether the NAT mapping varies with the destination.
    #[serde(
        rename = "MappingVariesByDestIP",
        skip_serializing_if = "Option::is_none"
    )]
    pub mapping_varies_by_dest_ip: Option<OptBool>,
    /// Whether the host has IPv6 internet connectivity.
    #[serde(rename = "WorkingIPv6", skip_serializing_if = "Option::is_none")]
    pub working_ipv6: Option<OptBool>,
    /// Whether the operating system supports IPv6 at all.
    #[serde(rename = "OSHasIPv6", skip_serializing_if = "Option::is_none")]
    pub os_has_ipv6: Option<OptBool>,
    /// Whether the host has UDP internet connectivity.
    #[serde(rename = "WorkingUDP", skip_serializing_if = "Option::is_none")]
    pub working_udp: Option<OptBool>,
    /// Whether ICMPv4 works.
    #[serde(rename = "WorkingICMPv4", skip_serializing_if = "Option::is_none")]
    pub working_icmpv4: Option<OptBool>,
    /// Whether a port mapping is open.
    #[serde(rename = "HavePortMap", skip_serializing_if = "is_false")]
    pub have_port_map: bool,
    /// Whether UPnP is present on the LAN.
    #[serde(rename = "UPnP", skip_serializing_if = "Option::is_none")]
    pub upnp: Option<OptBool>,
    /// Whether NAT-PMP is present on the LAN.
    #[serde(rename = "PMP", skip_serializing_if = "Option::is_none")]
    pub pmp: Option<OptBool>,
    /// Whether PCP is present on the LAN.
    #[serde(rename = "PCP", skip_serializing_if = "Option::is_none")]
    pub pcp: Option<OptBool>,
    /// The DERP region the node expects to be reached in.
    #[serde(
        rename = "PreferredDERP",
        skip_serializing_if = "DERPRegionID::is_zero"
    )]
    pub preferred_derp: DERPRegionID,
    /// The kind of link the node is on.
    #[serde(rename = "LinkType", skip_serializing_if = "String::is_empty")]
    pub link_type: String,
    /// The measured latency of the DERP STUN servers, in seconds.
    #[serde(
        rename = "DERPLatency",
        skip_serializing_if = "is_none_or_empty_map",
        serialize_with = "serialize_f64_map"
    )]
    pub derp_latency: Option<BTreeMap<String, f64>>,
    /// The host firewall mode.
    #[serde(rename = "FirewallMode", skip_serializing_if = "String::is_empty")]
    pub firewall_mode: String,
}

/// `tailcfg.Service`: a service running on a node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Service {
    /// The kind of service.
    #[serde(rename = "Proto")]
    pub proto: ServiceProto,
    /// The port the service listens on.
    #[serde(rename = "Port")]
    pub port: u16,
    /// What the service is.
    #[serde(rename = "Description", skip_serializing_if = "String::is_empty")]
    pub description: String,
}

/// `tailcfg.ServiceProto`: the kind of a service (`tcp`, `udp`,
/// `peerapi4`, `peerapi6`, `peerapi-dns-proxy`).
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
#[serde(default)]
pub struct ServiceProto(pub String);

impl ServiceProto {
    /// TCP.
    #[must_use]
    pub fn tcp() -> Self {
        Self("tcp".to_owned())
    }

    /// UDP.
    #[must_use]
    pub fn udp() -> Self {
        Self("udp".to_owned())
    }

    /// The IPv4 peer API.
    #[must_use]
    pub fn peerapi4() -> Self {
        Self("peerapi4".to_owned())
    }

    /// The IPv6 peer API.
    #[must_use]
    pub fn peerapi6() -> Self {
        Self("peerapi6".to_owned())
    }

    /// The peer API DNS proxy.
    #[must_use]
    pub fn peerapi_dns() -> Self {
        Self("peerapi-dns-proxy".to_owned())
    }
}

/// `tailcfg.Location`: where a node is.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Location {
    /// The country, with a capital.
    #[serde(rename = "Country", skip_serializing_if = "String::is_empty")]
    pub country: String,
    /// The ISO 3166-1 alpha-2 country code.
    #[serde(rename = "CountryCode", skip_serializing_if = "String::is_empty")]
    pub country_code: String,
    /// The city.
    #[serde(rename = "City", skip_serializing_if = "String::is_empty")]
    pub city: String,
    /// The city code, to tell two cities of the same name apart.
    #[serde(rename = "CityCode", skip_serializing_if = "String::is_empty")]
    pub city_code: String,
    /// The latitude, in degrees.
    #[serde(rename = "Latitude", skip_serializing_if = "is_zero_f64")]
    pub latitude: f64,
    /// The longitude, in degrees.
    #[serde(rename = "Longitude", skip_serializing_if = "is_zero_f64")]
    pub longitude: f64,
    /// Which exit node the client prefers, the higher the better.
    #[serde(rename = "Priority", skip_serializing_if = "is_zero_i64")]
    pub priority: i64,
}

/// `tailcfg.TPMInfo`: the TPM of a node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TPMInfo {
    /// The manufacturer code.
    #[serde(rename = "Manufacturer", skip_serializing_if = "String::is_empty")]
    pub manufacturer: String,
    /// The vendor.
    #[serde(rename = "Vendor", skip_serializing_if = "String::is_empty")]
    pub vendor: String,
    /// The model.
    #[serde(rename = "Model", skip_serializing_if = "is_zero_i64")]
    pub model: i64,
    /// The firmware version.
    #[serde(rename = "FirmwareVersion", skip_serializing_if = "is_zero_u64")]
    pub firmware_version: u64,
    /// The specification revision.
    #[serde(rename = "SpecRevision", skip_serializing_if = "is_zero_i64")]
    pub spec_revision: i64,
    /// The family indicator.
    #[serde(rename = "FamilyIndicator", skip_serializing_if = "String::is_empty")]
    pub family_indicator: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_writes_the_fields_go_always_writes() {
        let node = Node {
            id: NodeID(3),
            stable_id: StableNodeID("3".to_owned()),
            name: "golden-1.tailnet.internal.".to_owned(),
            user: UserID(1),
            key: NodeKey([1u8; 32]),
            addresses: Some(vec!["100.64.0.3/32".to_owned()]),
            machine_authorized: true,
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&node).unwrap(),
            concat!(
                r#"{"ID":3,"StableID":"3","Name":"golden-1.tailnet.internal.","User":1,"#,
                r#""Key":"nodekey:0101010101010101010101010101010101010101010101010101010101010101","#,
                r#""Addresses":["100.64.0.3/32"],"MachineAuthorized":true}"#
            )
        );
    }

    #[test]
    fn node_drops_the_fields_go_drops() {
        let node = Node::default();
        let json = serde_json::to_string(&node).unwrap();
        // Always written.
        assert!(json.contains(r#""ID":0"#));
        assert!(json.contains(r#""StableID":"""#));
        assert!(json.contains(r#""Name":"""#));
        assert!(json.contains(r#""User":0"#));
        assert!(json.contains(
            r#""Key":"nodekey:0000000000000000000000000000000000000000000000000000000000000000""#
        ));
        assert!(json.contains(r#""Addresses":null"#));
        // Dropped.
        for field in [
            "Sharer",
            "KeyExpiry",
            "KeySignature",
            "Machine",
            "DiscoKey",
            "AllowedIPs",
            "Endpoints",
            "DERP",
            "HomeDERP",
            "Hostinfo",
            "Created",
            "Cap",
            "Tags",
            "PrimaryRoutes",
            "LastSeen",
            "Online",
            "Capabilities",
            "CapMap",
            "UnsignedPeerAPIOnly",
            "ComputedName",
            "ComputedNameWithHost",
            "DataPlaneAuditLogID",
            "Expired",
            "IsWireGuardOnly",
            "IsJailed",
            "ExitNodeDNSResolvers",
            "StableTailnetID",
        ] {
            assert!(
                !json.contains(&format!("\"{field}\"")),
                "{field} must be dropped"
            );
        }
    }

    #[test]
    fn allowed_ips_is_omitzero_not_omitempty() {
        // A nil list is dropped, an empty one is written as [].
        let node = Node {
            allowed_ips: None,
            ..Default::default()
        };
        assert!(!serde_json::to_string(&node).unwrap().contains("AllowedIPs"));

        let node = Node {
            allowed_ips: Some(Vec::new()),
            ..Default::default()
        };
        assert!(
            serde_json::to_string(&node)
                .unwrap()
                .contains(r#""AllowedIPs":[]"#)
        );
    }

    #[test]
    fn endpoints_are_omitempty_so_an_empty_list_is_dropped() {
        let node = Node {
            endpoints: Some(Vec::new()),
            ..Default::default()
        };
        assert!(!serde_json::to_string(&node).unwrap().contains("Endpoints"));
    }

    #[test]
    fn hostinfo_keeps_go_s_field_order() {
        let hostinfo = Hostinfo {
            hostname: "golden-1".to_owned(),
            services: Some(vec![Service {
                proto: ServiceProto::peerapi4(),
                port: 34152,
                description: String::new(),
            }]),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&hostinfo).unwrap(),
            r#"{"Hostname":"golden-1","Services":[{"Proto":"peerapi4","Port":34152}]}"#
        );
    }

    #[test]
    fn hostinfo_drops_every_unset_field() {
        assert_eq!(serde_json::to_string(&Hostinfo::default()).unwrap(), "{}");
    }

    #[test]
    fn location_drops_what_go_drops() {
        let location = Location {
            country: "Canada".to_owned(),
            country_code: "CA".to_owned(),
            city: "Squamish".to_owned(),
            city_code: "YSE".to_owned(),
            latitude: 49.7,
            longitude: -123.1,
            priority: 3,
        };
        assert_eq!(
            serde_json::to_string(&location).unwrap(),
            concat!(
                r#"{"Country":"Canada","CountryCode":"CA","City":"Squamish","CityCode":"YSE","#,
                r#""Latitude":49.7,"Longitude":-123.1,"Priority":3}"#
            )
        );
        assert_eq!(serde_json::to_string(&Location::default()).unwrap(), "{}");
    }

    #[test]
    fn tpm_info_drops_what_go_drops() {
        let tpm = TPMInfo {
            manufacturer: "MSFT".to_owned(),
            vendor: "TPM Manufacturer".to_owned(),
            model: 42,
            firmware_version: 7,
            spec_revision: 18,
            family_indicator: "2.0".to_owned(),
        };
        assert_eq!(
            serde_json::to_string(&tpm).unwrap(),
            concat!(
                r#"{"Manufacturer":"MSFT","Vendor":"TPM Manufacturer","Model":42,"#,
                r#""FirmwareVersion":7,"SpecRevision":18,"FamilyIndicator":"2.0"}"#
            )
        );
        assert_eq!(serde_json::to_string(&TPMInfo::default()).unwrap(), "{}");
    }

    #[test]
    fn net_info_keeps_go_s_field_order() {
        let net_info = NetInfo {
            preferred_derp: DERPRegionID(900),
            link_type: "wired".to_owned(),
            derp_latency: Some(BTreeMap::from([("900-v4".to_owned(), 0.5)])),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&net_info).unwrap(),
            r#"{"PreferredDERP":900,"LinkType":"wired","DERPLatency":{"900-v4":0.5}}"#
        );
    }
}
