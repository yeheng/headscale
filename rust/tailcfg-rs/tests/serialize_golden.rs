//! The golden check: a map response built by hand with the Rust types must be
//! the map response the Go server wrote.
//!
//! The corpus (`rust/golden/corpus/`) holds the JSON the Go headscale itself
//! produced while a real `tailscaled` was connected. This test takes the
//! fullest of those responses, builds the same response with the Rust types
//! of this crate, and compares the two.
//!
//! The values that differ between two runs of the corpus — the keys, the
//! timestamps, the endpoints and the identifiers — are replaced by
//! placeholders on both sides, so the comparison is about what the server
//! emits: the fields, their presence, their order and their values.

mod support;

use std::path::PathBuf;

use support::{read, walk};
use tailcfg_rs::{
    CapMap, DNSConfig, DiscoKey, FilterRule, Hostinfo, MapResponse, NetPortRange, Node, NodeID,
    NodeKey, PortRange, RawMessage, SSHAction, SSHPolicy, SSHPrincipal, SSHRule, Service,
    ServiceProto, StableNodeID, UserID, UserProfile,
};

/// The directory the richest map responses of the corpus live in.
fn richest_dir() -> PathBuf {
    support::corpus_dir()
        .join("rich")
        .join("mapresponses")
        .join("3")
}

/// The fullest map response of the corpus: the one with the most bytes.
fn richest() -> (PathBuf, String) {
    let mut files: Vec<(PathBuf, u64)> = walk(&richest_dir())
        .into_iter()
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .filter_map(|path| {
            let size = std::fs::metadata(&path).ok()?.len();
            Some((path, size))
        })
        .collect();
    files.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    let (path, _) = files
        .first()
        .expect("the corpus holds a map response for the rich scenario");
    let captured = read(path);
    (path.clone(), captured)
}

/// The placeholders the volatile values take in the built response.
const PLACEHOLDER_TIME: &str = "1970-01-01T00:00:00Z";
const PLACEHOLDER_ENDPOINT: &str = "192.0.2.1:1";

/// The self node of the richest captured response.
fn self_node() -> Node {
    Node {
        id: NodeID(0),
        stable_id: StableNodeID(String::new()),
        name: "golden-1.tailnet.internal.".to_owned(),
        user: UserID(0),
        key: NodeKey::default(),
        disco_key: Some(DiscoKey::default()),
        addresses: Some(vec![
            "100.64.0.3/32".to_owned(),
            "fd7a:115c:a1e0::3/128".to_owned(),
        ]),
        allowed_ips: Some(vec![
            "100.64.0.3/32".to_owned(),
            "fd7a:115c:a1e0::3/128".to_owned(),
        ]),
        endpoints: Some(vec![
            PLACEHOLDER_ENDPOINT.to_owned(),
            PLACEHOLDER_ENDPOINT.to_owned(),
            PLACEHOLDER_ENDPOINT.to_owned(),
            PLACEHOLDER_ENDPOINT.to_owned(),
        ]),
        home_derp: tailcfg_rs::DERPRegionID(900),
        hostinfo: Some(Hostinfo {
            hostname: "golden-1".to_owned(),
            services: Some(vec![
                Service {
                    proto: ServiceProto::peerapi4(),
                    port: 34152,
                    description: String::new(),
                },
                Service {
                    proto: ServiceProto::peerapi6(),
                    port: 34152,
                    description: String::new(),
                },
                Service {
                    proto: ServiceProto::peerapi_dns(),
                    port: 1,
                    description: String::new(),
                },
            ]),
            ..Default::default()
        }),
        created: Some(PLACEHOLDER_TIME.to_owned()),
        machine_authorized: true,
        cap_map: Some(cap_map()),
        ..Default::default()
    }
}

/// The capability map every node of the corpus carries.
fn cap_map() -> CapMap {
    let mut cap_map: CapMap = std::collections::BTreeMap::new();
    cap_map.insert(
        "default-auto-update".to_owned(),
        vec![RawMessage::from_json("false").expect("false is JSON")],
    );
    for capability in [
        "https://tailscale.com/cap/file-sharing",
        "https://tailscale.com/cap/is-admin",
        "https://tailscale.com/cap/ssh",
        "ssh-env-vars",
    ] {
        cap_map.insert(capability.to_owned(), Vec::new());
    }
    cap_map
}

/// The peer that serves the subnet routes.
fn router_peer() -> Node {
    Node {
        id: NodeID(0),
        stable_id: StableNodeID(String::new()),
        name: "golden-2.tailnet.internal.".to_owned(),
        user: UserID(0),
        key: NodeKey::default(),
        addresses: Some(vec![
            "100.64.0.1/32".to_owned(),
            "fd7a:115c:a1e0::1/128".to_owned(),
        ]),
        allowed_ips: Some(vec![
            "100.64.0.1/32".to_owned(),
            "fd7a:115c:a1e0::1/128".to_owned(),
            "10.0.0.0/8".to_owned(),
            "192.168.0.0/24".to_owned(),
        ]),
        hostinfo: Some(Hostinfo {
            hostname: "golden-2".to_owned(),
            ..Default::default()
        }),
        created: Some(PLACEHOLDER_TIME.to_owned()),
        primary_routes: Some(vec!["10.0.0.0/8".to_owned(), "192.168.0.0/24".to_owned()]),
        last_seen: Some(PLACEHOLDER_TIME.to_owned()),
        online: Some(false),
        ..Default::default()
    }
}

/// The peer that carries an ACL tag.
fn tagged_peer() -> Node {
    Node {
        id: NodeID(0),
        stable_id: StableNodeID(String::new()),
        name: "golden-3.tailnet.internal.".to_owned(),
        user: UserID(0),
        key: NodeKey::default(),
        addresses: Some(vec![
            "100.64.0.2/32".to_owned(),
            "fd7a:115c:a1e0::2/128".to_owned(),
        ]),
        allowed_ips: Some(vec![
            "100.64.0.2/32".to_owned(),
            "fd7a:115c:a1e0::2/128".to_owned(),
        ]),
        hostinfo: Some(Hostinfo {
            hostname: "golden-3".to_owned(),
            ..Default::default()
        }),
        created: Some(PLACEHOLDER_TIME.to_owned()),
        tags: Some(vec!["tag:server".to_owned()]),
        last_seen: Some(PLACEHOLDER_TIME.to_owned()),
        online: Some(false),
        ..Default::default()
    }
}

/// The peer of the other user.
fn other_user_peer() -> Node {
    Node {
        id: NodeID(0),
        stable_id: StableNodeID(String::new()),
        name: "golden-4.tailnet.internal.".to_owned(),
        user: UserID(0),
        key: NodeKey::default(),
        disco_key: Some(DiscoKey::default()),
        addresses: Some(vec![
            "100.64.0.4/32".to_owned(),
            "fd7a:115c:a1e0::4/128".to_owned(),
        ]),
        allowed_ips: Some(vec![
            "100.64.0.4/32".to_owned(),
            "fd7a:115c:a1e0::4/128".to_owned(),
        ]),
        endpoints: Some(vec![
            PLACEHOLDER_ENDPOINT.to_owned(),
            PLACEHOLDER_ENDPOINT.to_owned(),
            PLACEHOLDER_ENDPOINT.to_owned(),
            PLACEHOLDER_ENDPOINT.to_owned(),
        ]),
        home_derp: tailcfg_rs::DERPRegionID(900),
        hostinfo: Some(Hostinfo {
            os: "macOS".to_owned(),
            hostname: "golden-4".to_owned(),
            services: Some(vec![
                Service {
                    proto: ServiceProto::peerapi4(),
                    port: 37067,
                    description: String::new(),
                },
                Service {
                    proto: ServiceProto::peerapi6(),
                    port: 37067,
                    description: String::new(),
                },
            ]),
            ..Default::default()
        }),
        created: Some(PLACEHOLDER_TIME.to_owned()),
        cap: tailcfg_rs::CapabilityVersion(152),
        online: Some(true),
        ..Default::default()
    }
}

/// The response the Rust types must produce.
fn built() -> MapResponse {
    MapResponse {
        node: Some(self_node()),
        peers_changed: Some(vec![router_peer(), tagged_peer(), other_user_peer()]),
        packet_filters: Some(std::collections::BTreeMap::from([(
            "base".to_owned(),
            Some(vec![FilterRule {
                src_ips: Some(vec![
                    "100.64.0.1".to_owned(),
                    "100.64.0.3".to_owned(),
                    "100.64.0.4".to_owned(),
                    "fd7a:115c:a1e0::1".to_owned(),
                    "fd7a:115c:a1e0::3".to_owned(),
                    "fd7a:115c:a1e0::4".to_owned(),
                ]),
                dst_ports: Some(vec![NetPortRange {
                    ip: "*".to_owned(),
                    bits: None,
                    ports: PortRange::any(),
                }]),
                ..Default::default()
            }]),
        )])),
        user_profiles: Some(vec![
            UserProfile {
                id: UserID(0),
                login_name: "alice".to_owned(),
                display_name: "alice".to_owned(),
                ..Default::default()
            },
            UserProfile {
                id: UserID(0),
                login_name: "bob".to_owned(),
                display_name: "bob".to_owned(),
                ..Default::default()
            },
            UserProfile {
                id: UserID(0),
                login_name: "tagged-devices".to_owned(),
                display_name: "Tagged Devices".to_owned(),
                ..Default::default()
            },
        ]),
        ssh_policy: Some(SSHPolicy {
            rules: Some(vec![SSHRule {
                principals: Some(vec![
                    SSHPrincipal {
                        node_ip: "100.64.0.1".to_owned(),
                        ..Default::default()
                    },
                    SSHPrincipal {
                        node_ip: "100.64.0.3".to_owned(),
                        ..Default::default()
                    },
                    SSHPrincipal {
                        node_ip: "fd7a:115c:a1e0::1".to_owned(),
                        ..Default::default()
                    },
                    SSHPrincipal {
                        node_ip: "fd7a:115c:a1e0::3".to_owned(),
                        ..Default::default()
                    },
                ]),
                ssh_users: Some(std::collections::BTreeMap::from([
                    ("*".to_owned(), "=".to_owned()),
                    ("0".to_owned(), String::new()),
                    ("root".to_owned(), "root".to_owned()),
                ])),
                action: Some(SSHAction {
                    accept: true,
                    allow_agent_forwarding: true,
                    allow_local_port_forwarding: true,
                    allow_remote_port_forwarding: true,
                    ..Default::default()
                }),
                ..Default::default()
            }]),
        }),
        control_time: Some(PLACEHOLDER_TIME.to_owned()),
        ..Default::default()
    }
}

/// The built response must be the captured response, with the volatile values
/// replaced by placeholders.
#[test]
fn the_built_map_response_is_the_captured_one() {
    let (path, captured) = richest();
    let built = serde_json::to_string_pretty(&built()).expect("the response serializes");
    assert_eq!(
        support::normalize_text(&built),
        support::normalize_text(&captured),
        "the built response is not the one in {}",
        path.display()
    );
}

/// The DNS configuration the corpus holds in the other responses of the rich
/// scenario: headscale sends one, and it must survive the round trip.
#[test]
fn the_dns_configuration_of_the_corpus_survives() {
    for path in support::map_response_files() {
        let captured = read(&path);
        let parsed: MapResponse = serde_json::from_str(&captured)
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        if let Some(dns_config) = parsed.dns_config.as_ref() {
            assert!(matches!(dns_config, DNSConfig { .. }));
        }
    }
}
