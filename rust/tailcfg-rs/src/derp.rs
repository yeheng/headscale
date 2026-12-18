//! The DERP map: the packet relays the server offers.
//!
//! `tailcfg.DERPMap` (`tailcfg/derpmap.go:19-40`),
//! `tailcfg.DERPRegion` (`tailcfg/derpmap.go:117-211`),
//! `tailcfg.DERPNode` (`tailcfg/derpmap.go:214-295`) and
//! `tailcfg.DERPHomeParams` (`tailcfg/derpmap.go:43-56`).
//!
//! Go keys the regions by the region ID and writes the key in its decimal
//! form, sorting the keys by that form. The regions are therefore keyed by
//! the decimal string here too.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::ids::DERPRegionID;
use crate::serde_util::{
    is_false, is_none_or_empty_map, is_zero_f64, is_zero_i64, serialize_f64, serialize_f64_map,
};

/// `tailcfg.DERPMap`: the DERP servers that are available.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DERPMap {
    /// The home region parameters, when they changed.
    #[serde(rename = "HomeParams", skip_serializing_if = "Option::is_none")]
    pub home_params: Option<DERPHomeParams>,
    /// The regions, keyed by the decimal form of the region ID.
    ///
    /// Go gives this field no tag, so it is always written: `null` for a nil
    /// map. A region entry is a pointer, so a `null` value is a present key
    /// with no region: policy validation skips it.
    #[serde(rename = "Regions")]
    pub regions: Option<BTreeMap<String, Option<DERPRegion>>>,
    /// Whether the default Tailscale DERP servers must not be used.
    #[serde(rename = "omitDefaultRegions", skip_serializing_if = "is_false")]
    pub omit_default_regions: bool,
}

/// `tailcfg.DERPHomeParams`: how the client picks its home region.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DERPHomeParams {
    /// The score of each region, keyed by the decimal form of the region ID.
    #[serde(
        rename = "RegionScore",
        skip_serializing_if = "is_none_or_empty_map",
        serialize_with = "serialize_f64_map"
    )]
    pub region_score: Option<BTreeMap<String, f64>>,
}

/// `tailcfg.DERPRegion`: a geographic region running DERP relays.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DERPRegion {
    /// The region ID.
    #[serde(rename = "RegionID")]
    pub region_id: DERPRegionID,
    /// The short name of the region, `nyc`, `sf`, `sin` and so on.
    #[serde(rename = "RegionCode")]
    pub region_code: String,
    /// The long name of the region.
    #[serde(rename = "RegionName")]
    pub region_name: String,
    /// The latitude of the region, in degrees.
    #[serde(
        rename = "Latitude",
        skip_serializing_if = "is_zero_f64",
        serialize_with = "serialize_f64"
    )]
    pub latitude: f64,
    /// The longitude of the region, in degrees.
    #[serde(
        rename = "Longitude",
        skip_serializing_if = "is_zero_f64",
        serialize_with = "serialize_f64"
    )]
    pub longitude: f64,
    /// Whether the client should avoid this region. Deprecated by Go.
    #[serde(rename = "Avoid", skip_serializing_if = "is_false")]
    pub avoid: bool,
    /// Whether the region must not be measured nor chosen as home.
    #[serde(rename = "NoMeasureNoHome", skip_serializing_if = "is_false")]
    pub no_measure_no_home: bool,
    /// The relays of the region, in the order the client should try them.
    ///
    /// Go gives this field no tag, so it is always written. A node entry is a
    /// pointer, so a `null` value is a present entry with no node: policy
    /// validation refuses it.
    #[serde(rename = "Nodes")]
    pub nodes: Option<Vec<Option<DERPNode>>>,
}

/// `tailcfg.DERPNode`: one DERP relay.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DERPNode {
    /// The name of the relay, `1b`, `2a` and so on.
    #[serde(rename = "Name")]
    pub name: String,
    /// The region the relay runs in.
    #[serde(rename = "RegionID")]
    pub region_id: DERPRegionID,
    /// The host name of the relay.
    #[serde(rename = "HostName")]
    pub host_name: String,
    /// The TLS certificate name to expect.
    #[serde(rename = "CertName", skip_serializing_if = "String::is_empty")]
    pub cert_name: String,
    /// The IPv4 address of the relay, when it must not be resolved.
    #[serde(rename = "IPv4", skip_serializing_if = "String::is_empty")]
    pub ipv4: String,
    /// The IPv6 address of the relay, when it must not be resolved.
    #[serde(rename = "IPv6", skip_serializing_if = "String::is_empty")]
    pub ipv6: String,
    /// The STUN port of the relay. Zero means 3478, minus one disables it.
    #[serde(rename = "STUNPort", skip_serializing_if = "is_zero_i64")]
    pub stun_port: i64,
    /// Whether the relay is a STUN server only.
    #[serde(rename = "STUNOnly", skip_serializing_if = "is_false")]
    pub stun_only: bool,
    /// The HTTPS port of the relay. Zero means 443.
    #[serde(rename = "DERPPort", skip_serializing_if = "is_zero_i64")]
    pub derp_port: i64,
    /// Whether the TLS verification is skipped. For tests only.
    #[serde(rename = "InsecureForTests", skip_serializing_if = "is_false")]
    pub insecure_for_tests: bool,
    /// The STUN address to use instead of the relay's own.
    #[serde(rename = "STUNTestIP", skip_serializing_if = "String::is_empty")]
    pub stun_test_ip: String,
    /// Whether the relay answers on port 80.
    #[serde(rename = "CanPort80", skip_serializing_if = "is_false")]
    pub can_port_80: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_regions_are_keyed_by_the_decimal_form_of_the_region_id() {
        let map = DERPMap {
            regions: Some(BTreeMap::from([(
                "900".to_owned(),
                Some(DERPRegion {
                    region_id: DERPRegionID(900),
                    region_code: "custom".to_owned(),
                    region_name: "Custom".to_owned(),
                    nodes: Some(vec![Some(DERPNode {
                        name: "900a".to_owned(),
                        region_id: DERPRegionID(900),
                        host_name: "127.0.0.1".to_owned(),
                        derp_port: 8080,
                        ..Default::default()
                    })]),
                    ..Default::default()
                }),
            )])),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&map).unwrap(),
            concat!(
                r#"{"Regions":{"900":{"RegionID":900,"RegionCode":"custom","RegionName":"Custom","#,
                r#""Nodes":[{"Name":"900a","RegionID":900,"HostName":"127.0.0.1","DERPPort":8080}]}}}"#
            )
        );
    }

    #[test]
    fn an_empty_derp_map_writes_a_null_regions_map() {
        assert_eq!(
            serde_json::to_string(&DERPMap::default()).unwrap(),
            r#"{"Regions":null}"#
        );
    }

    #[test]
    fn the_derp_node_drops_what_go_drops() {
        assert_eq!(
            serde_json::to_string(&DERPNode::default()).unwrap(),
            r#"{"Name":"","RegionID":0,"HostName":""}"#
        );
    }

    #[test]
    fn the_home_params_drop_what_go_drops() {
        assert_eq!(
            serde_json::to_string(&DERPHomeParams::default()).unwrap(),
            "{}"
        );
        let params = DERPHomeParams {
            region_score: Some(BTreeMap::from([("900".to_owned(), 0.5)])),
        };
        assert_eq!(
            serde_json::to_string(&params).unwrap(),
            r#"{"RegionScore":{"900":0.5}}"#
        );
    }
}
