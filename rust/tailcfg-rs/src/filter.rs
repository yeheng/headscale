//! The packet filter: the firewall rules of a tailnet.
//!
//! `tailcfg.FilterRule` (`tailcfg/tailcfg.go:1721-1788`),
//! `tailcfg.NetPortRange` (`tailcfg/tailcfg.go:1575-1581`),
//! `tailcfg.PortRange` (`tailcfg/tailcfg.go:1553-1557`) and
//! `tailcfg.CapGrant` (`tailcfg/tailcfg.go:1583-1603`).

use serde::{Deserialize, Serialize};

use crate::serde_util::{PeerCapMap, is_none_or_empty, is_none_or_empty_map};

/// `tailcfg.FilterRule`: one rule of the packet filter.
///
/// A rule matches a set of source addresses and allows them to reach a set of
/// destinations.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FilterRule {
    /// The source addresses the rule matches.
    ///
    /// Go gives this field no tag, so it is always written.
    #[serde(rename = "SrcIPs")]
    pub src_ips: Option<Vec<String>>,
    /// The prefix lengths of the source addresses. Deprecated by Go, kept for
    /// the clients that still use it.
    #[serde(rename = "SrcBits", skip_serializing_if = "is_none_or_empty")]
    pub src_bits: Option<Vec<i64>>,
    /// The destinations the sources may reach.
    #[serde(rename = "DstPorts", skip_serializing_if = "is_none_or_empty")]
    pub dst_ports: Option<Vec<NetPortRange>>,
    /// The IP protocols the rule matches.
    #[serde(rename = "IPProto", skip_serializing_if = "is_none_or_empty")]
    pub ip_proto: Option<Vec<i64>>,
    /// The capabilities the sources are granted.
    #[serde(rename = "CapGrant", skip_serializing_if = "is_none_or_empty")]
    pub cap_grant: Option<Vec<CapGrant>>,
}

/// `tailcfg.NetPortRange`: the ports of one or more addresses.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetPortRange {
    /// The address, a CIDR, a range or `*`.
    #[serde(rename = "IP")]
    pub ip: String,
    /// The prefix length of the address. Deprecated by Go.
    #[serde(rename = "Bits", skip_serializing_if = "Option::is_none")]
    pub bits: Option<i64>,
    /// The ports.
    #[serde(rename = "Ports")]
    pub ports: PortRange,
}

/// `tailcfg.PortRange`: a range of ports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortRange {
    /// The first port of the range.
    #[serde(rename = "First")]
    pub first: u16,
    /// The last port of the range.
    #[serde(rename = "Last")]
    pub last: u16,
}

impl PortRange {
    /// Every port.
    #[must_use]
    pub const fn any() -> Self {
        Self {
            first: 0,
            last: 65535,
        }
    }

    /// Whether the range holds the port.
    #[must_use]
    pub const fn contains(&self, port: u16) -> bool {
        port >= self.first && port <= self.last
    }
}

/// `tailcfg.CapGrant`: the capabilities a filter rule grants.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CapGrant {
    /// The destinations the grant applies to.
    ///
    /// Go gives this field no tag, so it is always written.
    #[serde(rename = "Dsts")]
    pub dsts: Option<Vec<String>>,
    /// The capabilities granted, the older spelling of `cap_map`.
    #[serde(rename = "Caps", skip_serializing_if = "is_none_or_empty")]
    pub caps: Option<Vec<String>>,
    /// The capabilities granted, with their values.
    #[serde(rename = "CapMap", skip_serializing_if = "is_none_or_empty_map")]
    pub cap_map: Option<PeerCapMap>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_rule_always_writes_the_source_addresses() {
        let rule = FilterRule {
            src_ips: Some(vec!["100.64.0.1".to_owned(), "100.64.0.3".to_owned()]),
            dst_ports: Some(vec![NetPortRange {
                ip: "*".to_owned(),
                bits: None,
                ports: PortRange::any(),
            }]),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&rule).unwrap(),
            concat!(
                r#"{"SrcIPs":["100.64.0.1","100.64.0.3"],"#,
                r#""DstPorts":[{"IP":"*","Ports":{"First":0,"Last":65535}}]}"#
            )
        );
    }

    #[test]
    fn a_filter_rule_without_sources_writes_null() {
        assert_eq!(
            serde_json::to_string(&FilterRule::default()).unwrap(),
            r#"{"SrcIPs":null}"#
        );
    }

    #[test]
    fn the_ports_of_a_range_are_always_written() {
        assert_eq!(
            serde_json::to_string(&PortRange {
                first: 22,
                last: 22
            })
            .unwrap(),
            r#"{"First":22,"Last":22}"#
        );
    }

    #[test]
    fn a_cap_grant_always_writes_its_destinations() {
        let grant = CapGrant {
            dsts: Some(vec!["100.64.0.1".to_owned()]),
            caps: Some(vec!["https://tailscale.com/cap/file-send".to_owned()]),
            cap_map: None,
        };
        assert_eq!(
            serde_json::to_string(&grant).unwrap(),
            concat!(
                r#"{"Dsts":["100.64.0.1"],"#,
                r#""Caps":["https://tailscale.com/cap/file-send"]}"#
            )
        );
        assert_eq!(
            serde_json::to_string(&CapGrant::default()).unwrap(),
            r#"{"Dsts":null}"#
        );
    }
}
