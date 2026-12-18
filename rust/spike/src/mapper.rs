//! The `MapResponse` builder, mirroring `hscontrol/mapper.fullMapResponse`
//! (`hscontrol/mapper/mapper.go:259-278`) and the builder it calls
//! (`hscontrol/mapper/builder.go`).
//!
//! Field presence is the load-bearing part; see the notes on
//! [`crate::tailcfg::MapResponse`].

use std::collections::BTreeMap;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::json;

use crate::state::{Config, Node, V4_PREFIX, V6_PREFIX};
use crate::tailcfg::{
    DerpMap, DerpNode, DerpRegion, DnsConfig, FilterRule, MapResponse, NetPortRange, Node as TNode,
    PortRange, SelfHostinfo, UserProfile,
};

/// `tailcfg/nodecap/nodecap.go`
const CAP_SSH: &str = "https://tailscale.com/cap/ssh";
const CAP_SSH_ENV_VARS: &str = "ssh-env-vars";
const CAP_ADMIN: &str = "https://tailscale.com/cap/is-admin";
const CAP_FILE_SHARING: &str = "https://tailscale.com/cap/file-sharing";
const CAP_DEFAULT_AUTO_UPDATE: &str = "default-auto-update";

/// Go's `time.Time` JSON form: RFC3339 with nanoseconds, `Z` for UTC.
pub fn go_time(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

/// The baseline `Node.CapMap` headscale stamps on every self node
/// (`hscontrol/types/node.go:1550-1579`).
fn baseline_cap_map(cfg: &Config) -> BTreeMap<String, Vec<serde_json::Value>> {
    let mut m = BTreeMap::new();
    m.insert(CAP_SSH.to_string(), vec![]);
    m.insert(CAP_SSH_ENV_VARS.to_string(), vec![]);
    // "Headscale has no user roles, so every user counts as an admin."
    m.insert(CAP_ADMIN.to_string(), vec![]);
    // cfg.Taildrop.Enabled defaults to true (`hscontrol/config/default.go:80`).
    m.insert(CAP_FILE_SHARING.to_string(), vec![]);
    m.insert(CAP_DEFAULT_AUTO_UPDATE.to_string(), vec![json!("false")]);
    let _ = cfg;
    m
}

/// The self node: `NodeView.TailNode` + `MapResponseBuilder::WithSelfNode`
/// (`hscontrol/types/node.go:1487-1622`, `hscontrol/mapper/builder.go:84-130`).
pub fn self_node(node: &Node, cfg: &Config) -> TNode {
    let addresses = node.addresses();
    let hi = node.hostinfo.as_ref();
    let home_derp = hi
        .and_then(|h| h.net_info.as_ref())
        .map(|n| n.preferred_derp)
        .unwrap_or(0);

    TNode {
        id: node.id as i64,
        stable_id: node.id.to_string(),
        name: node.fqdn(&cfg.base_domain),
        user: node.user_id,
        key: node.node_key.clone(),
        disco_key: if node.disco_key.is_empty() {
            None
        } else {
            Some(node.disco_key.clone())
        },
        // Own addresses lead, as on SaaS; there are no routes in the spike.
        allowed_ips: Some(addresses.clone()),
        addresses,
        endpoints: if node.endpoints.is_empty() {
            None
        } else {
            Some(node.endpoints.clone())
        },
        home_derp,
        // `types.SelfHostinfo`: only these four fields survive.
        hostinfo: Some(SelfHostinfo {
            hostname: hi.map(|h| h.hostname.clone()).unwrap_or_default(),
            routable_ips: hi.and_then(|h| h.routable_ips.clone()),
            request_tags: hi.and_then(|h| h.request_tags.clone()),
            services: None,
        }),
        created: Some(go_time(node.created)),
        // `WithSelfNode`: "A client knows its own version and connection."
        cap: 0,
        machine_authorized: true,
        cap_map: Some(baseline_cap_map(cfg)),
        // `WithSelfNode`: "only a node's own entry is authorised".
        expired: false,
        ..Default::default()
    }
}

/// One region pointing at this process. No DERP server runs in the spike; the
/// client will fail to reach it and say so in `tailscale status`, which does
/// not stop the node from coming up. headscale's *default* config also merges
/// `https://controlplane.tailscale.com/derpmap/default` (`derp.urls`,
/// `hscontrol/config/default.go:45`); the spike deliberately does not, so the
/// run has no external network dependency.
pub fn derp_map(cfg: &Config) -> DerpMap {
    let mut regions = BTreeMap::new();
    regions.insert(
        "1".to_string(),
        DerpRegion {
            region_id: 1,
            region_code: "spike".to_string(),
            region_name: "Spike Local".to_string(),
            nodes: vec![DerpNode {
                name: "1".to_string(),
                region_id: 1,
                host_name: cfg.derp_host.clone(),
                derp_port: i64::from(cfg.derp_port),
                insecure_for_tests: true,
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    DerpMap {
        home_params: None,
        regions,
        // headscale's `mergeDERPMaps` starts from `OmitDefaultRegions: false`
        // and `omitempty` drops it.
        omit_default_regions: false,
    }
}

/// headscale's default `dns` config is `magic_dns: true`,
/// `base_domain: tailnet.internal`, `override_local_dns: true`, no nameservers
/// (`hscontrol/config/default.go:65-72`), which
/// `dnsToTailcfgDNS` + `generateDNSConfig` turn into
/// `{"Domains":[base],"Proxied":true,"ExitNodeFilteredSet":[".base"]}`.
pub fn dns_config(cfg: &Config) -> DnsConfig {
    if cfg.base_domain.is_empty() {
        return DnsConfig::default();
    }
    DnsConfig {
        domains: Some(vec![cfg.base_domain.clone()]),
        proxied: true,
        exit_node_filtered_set: Some(vec![format!(".{}", cfg.base_domain.to_lowercase())]),
        ..Default::default()
    }
}

/// `noRulesFilter` (`hscontrol/policy/v2/filter.go:122-137`): a policy without
/// acls or grants means allow-all, but "its sources are the tailnet's ranges
/// and approved routes, not every address".
pub fn packet_filters() -> BTreeMap<String, Option<Vec<FilterRule>>> {
    let mut m = BTreeMap::new();
    m.insert(
        "base".to_string(),
        Some(vec![FilterRule {
            src_ips: vec![V4_PREFIX.to_string(), V6_PREFIX.to_string()],
            dst_ports: Some(vec![NetPortRange {
                ip: "*".to_string(),
                ports: PortRange {
                    first: 0,
                    last: 65535,
                },
            }]),
            ip_proto: None,
            cap_grant: None,
        }]),
    );
    m
}

/// `mapper.fullMapResponse`.
pub fn full_map_response(node: &Node, cfg: &Config, now: DateTime<Utc>) -> MapResponse {
    MapResponse {
        node: Some(self_node(node, cfg)),
        derp_map: Some(derp_map(cfg)),
        dns_config: Some(dns_config(cfg)),
        domain: cfg.domain.clone(),
        // `opt.Bool.Set(false)` -> marshals as `false`
        // (`hscontrol/mapper/builder.go:148-150`).
        collect_services: Some(false),
        packet_filters: Some(packet_filters()),
        user_profiles: Some(vec![UserProfile {
            id: node.user_id,
            login_name: cfg.user_login.clone(),
            display_name: cfg.user_display.clone(),
            profile_pic_url: String::new(),
            groups: None,
        }]),
        // `sshPolicyForNode` (`hscontrol/policy/v2/filter.go:496-502`):
        // "Never nil: clients read a nil SSHPolicy as 'keep the previous
        // rules' ... SaaS sends \"rules\":[]."
        ssh_policy: Some(json!({ "rules": [] })),
        control_time: Some(go_time(now)),
        // `Peers` is left nil: `omitempty` drops it, and an empty peer list
        // must not be sent as `[]` in a *full* map.
        peers: None,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tailcfg::{DISCOKEY, NODEKEY, key_string};
    use std::net::Ipv4Addr;

    fn cfg() -> Config {
        Config {
            auth_key: "k".into(),
            base_domain: "tailnet.internal".into(),
            domain: "127.0.0.1".into(),
            derp_host: "127.0.0.1".into(),
            derp_port: 8080,
            keepalive_secs: 25,
            user_id: 1,
            user_login: "spike@example.com".into(),
            user_display: "spike".into(),
        }
    }

    fn node() -> Node {
        Node {
            id: 1,
            node_key: key_string(NODEKEY, &[3u8; 32]),
            machine_key: key_string(crate::tailcfg::MKEY, &[4u8; 32]),
            disco_key: key_string(DISCOKEY, &[5u8; 32]),
            hostname: "spike-1".into(),
            given_name: "spike-1".into(),
            ipv4: Ipv4Addr::new(100, 64, 0, 1),
            ipv6: "fd7a:115c:a1e0::1".parse().unwrap(),
            created: Utc::now(),
            endpoints: vec!["192.0.2.1:41641".into()],
            hostinfo: Some(crate::tailcfg::Hostinfo {
                hostname: "spike-1".into(),
                net_info: Some(crate::tailcfg::NetInfo { preferred_derp: 1 }),
                ..Default::default()
            }),
            user_id: 1,
        }
    }

    #[test]
    fn full_map_response_shape() {
        let r = full_map_response(&node(), &cfg(), Utc::now());
        let v = serde_json::to_value(&r).unwrap();

        assert!(v.get("Node").is_some());
        assert!(v.get("DERPMap").is_some());
        assert!(v.get("DNSConfig").is_some());
        assert!(v.get("PacketFilters").is_some());
        assert!(v.get("UserProfiles").is_some());
        assert!(v.get("ControlTime").is_some());
        assert_eq!(v["Domain"], json!("127.0.0.1"));
        assert_eq!(v["CollectServices"], json!(false));
        assert_eq!(v["SSHPolicy"], json!({"rules": []}));
        assert!(v.get("Peers").is_none());
        assert!(v.get("KeepAlive").is_none());

        let n = &v["Node"];
        assert_eq!(n["Name"], json!("spike-1.tailnet.internal."));
        assert_eq!(n["StableID"], json!("1"));
        assert_eq!(n["MachineAuthorized"], json!(true));
        assert_eq!(n["HomeDERP"], json!(1));
        assert!(n.get("Cap").is_none(), "self Cap is deliberately zeroed");
        assert!(n.get("Online").is_none());
        assert!(n.get("Expired").is_none());
        assert_eq!(
            n["Addresses"],
            json!(["100.64.0.1/32", "fd7a:115c:a1e0::1/128"])
        );
        assert_eq!(n["AllowedIPs"], n["Addresses"]);
        assert_eq!(n["Hostinfo"], json!({"Hostname": "spike-1"}));
        assert_eq!(
            n["CapMap"]["https://tailscale.com/cap/ssh"],
            json!([]),
            "headscale emits an empty *non-nil* slice for baseline caps"
        );
        assert_eq!(n["CapMap"]["default-auto-update"], json!(["false"]));

        let dm = &v["DERPMap"];
        assert_eq!(dm["Regions"]["1"]["RegionID"], json!(1));
        assert_eq!(dm["Regions"]["1"]["Nodes"][0]["HostName"], json!("127.0.0.1"));
        assert_eq!(dm["Regions"]["1"]["Nodes"][0]["DERPPort"], json!(8080));

        assert_eq!(v["DNSConfig"]["Proxied"], json!(true));
        assert_eq!(v["DNSConfig"]["Domains"], json!(["tailnet.internal"]));
        assert_eq!(
            v["DNSConfig"]["ExitNodeFilteredSet"],
            json!([".tailnet.internal"])
        );

        let base = &v["PacketFilters"]["base"];
        assert_eq!(
            base[0]["SrcIPs"],
            json!(["100.64.0.0/10", "fd7a:115c:a1e0::/48"])
        );
        assert_eq!(base[0]["DstPorts"][0]["IP"], json!("*"));
        assert_eq!(base[0]["DstPorts"][0]["Ports"], json!({"First":0,"Last":65535}));
    }

    #[test]
    fn control_time_is_go_rfc3339() {
        let t: DateTime<Utc> = "2026-11-12T09:15:41.123456789Z".parse().unwrap();
        assert_eq!(go_time(t), "2026-11-12T09:15:41.123456789Z");
    }

    #[test]
    fn derp_map_region_key_matches_region_id() {
        let dm = derp_map(&cfg());
        for (k, v) in &dm.regions {
            assert_eq!(k, &v.region_id.to_string());
        }
    }
}
