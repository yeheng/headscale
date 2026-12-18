//! The cross-check against Go's `encoding/json`.
//!
//! The expected text below is what Go's `encoding/json` writes for a
//! `tailcfg.MapResponse` with the same values, with the same field tags. It
//! was produced by the Go standard library, not by the golden corpus, so the
//! corpus stays an independent check.
//!
//! The case is picked to catch the differences that matter:
//!
//! * a float that is a whole number (`30`, not `30.0`),
//! * a float below `1e-6` and one above `1e21`, where Go switches to the
//!   exponent notation,
//! * a map keyed by an integer, which Go sorts by the decimal form of the
//!   key,
//! * `omitzero` on a pointer, a string, a slice and a time,
//! * `omitempty` on a slice,
//! * a field with no tag at all, which is always written.

use std::collections::BTreeMap;

use tailcfg_rs::{
    DERPHomeParams, DERPMap, DERPNode, DERPRegion, DERPRegionID, Debug, Hostinfo, MapResponse,
    Node, NodeID, NodeKey, Service, ServiceProto, StableNodeID, UserID,
};

/// The response the Go program wrote.
const GO_OUTPUT: &str = r#"{
  "Seq": 3,
  "Node": {
    "ID": 3,
    "StableID": "3",
    "Name": "golden-1.tailnet.internal.",
    "User": 1,
    "Key": "nodekey:2b4ae8664f1f155572fd64a6c7dbd5bd88aca93aad5f51104e48da1889a00157",
    "Addresses": [
      "100.64.0.3/32",
      "fd7a:115c:a1e0::3/128"
    ],
    "AllowedIPs": [
      "100.64.0.3/32"
    ],
    "Hostinfo": {
      "OS": "macOS",
      "Hostname": "golden-1",
      "Services": [
        {
          "Proto": "peerapi4",
          "Port": 34152
        }
      ]
    },
    "Created": "2026-12-04T07:00:06.711511Z"
  },
  "DERPMap": {
    "HomeParams": {
      "RegionScore": {
        "900": 0.5,
        "901": 1
      }
    },
    "Regions": {
      "900": {
        "RegionID": 900,
        "RegionCode": "test",
        "RegionName": "Test Region",
        "Latitude": 37.5,
        "Longitude": -122.25,
        "Nodes": [
          {
            "Name": "900a",
            "RegionID": 900,
            "HostName": "derp.test.invalid",
            "IPv4": "192.0.2.1",
            "STUNPort": 3478,
            "DERPPort": 443
          }
        ]
      },
      "901": {
        "RegionID": 901,
        "RegionCode": "int",
        "RegionName": "Integral",
        "Latitude": 30,
        "Nodes": null
      },
      "902": {
        "RegionID": 902,
        "RegionCode": "tiny",
        "RegionName": "Tiny",
        "Latitude": 5e-324,
        "Longitude": 1e+21,
        "Nodes": null
      }
    }
  },
  "ControlTime": "2026-12-04T15:00:06.711511+08:00"
}"#;

/// The same response, built with the Rust types.
fn response() -> MapResponse {
    MapResponse {
        seq: 3,
        node: Some(Node {
            id: NodeID(3),
            stable_id: StableNodeID("3".to_owned()),
            name: "golden-1.tailnet.internal.".to_owned(),
            user: UserID(1),
            key: NodeKey::parse(
                "nodekey:2b4ae8664f1f155572fd64a6c7dbd5bd88aca93aad5f51104e48da1889a00157",
            )
            .expect("the key is a node key"),
            addresses: Some(vec![
                "100.64.0.3/32".to_owned(),
                "fd7a:115c:a1e0::3/128".to_owned(),
            ]),
            allowed_ips: Some(vec!["100.64.0.3/32".to_owned()]),
            hostinfo: Some(Hostinfo {
                os: "macOS".to_owned(),
                hostname: "golden-1".to_owned(),
                services: Some(vec![Service {
                    proto: ServiceProto::peerapi4(),
                    port: 34152,
                    description: String::new(),
                }]),
                ..Default::default()
            }),
            created: Some("2026-12-04T07:00:06.711511Z".to_owned()),
            ..Default::default()
        }),
        derp_map: Some(DERPMap {
            home_params: Some(DERPHomeParams {
                region_score: Some(BTreeMap::from([
                    ("900".to_owned(), 0.5),
                    ("901".to_owned(), 1.0),
                ])),
            }),
            regions: Some(BTreeMap::from([
                (
                    "900".to_owned(),
                    Some(DERPRegion {
                        region_id: DERPRegionID(900),
                        region_code: "test".to_owned(),
                        region_name: "Test Region".to_owned(),
                        latitude: 37.5,
                        longitude: -122.25,
                        nodes: Some(vec![Some(DERPNode {
                            name: "900a".to_owned(),
                            region_id: DERPRegionID(900),
                            host_name: "derp.test.invalid".to_owned(),
                            ipv4: "192.0.2.1".to_owned(),
                            stun_port: 3478,
                            derp_port: 443,
                            ..Default::default()
                        })]),
                        ..Default::default()
                    }),
                ),
                (
                    "901".to_owned(),
                    Some(DERPRegion {
                        region_id: DERPRegionID(901),
                        region_code: "int".to_owned(),
                        region_name: "Integral".to_owned(),
                        latitude: 30.0,
                        ..Default::default()
                    }),
                ),
                (
                    "902".to_owned(),
                    Some(DERPRegion {
                        region_id: DERPRegionID(902),
                        region_code: "tiny".to_owned(),
                        region_name: "Tiny".to_owned(),
                        latitude: f64::from_bits(1),
                        longitude: 1e21,
                        ..Default::default()
                    }),
                ),
            ])),
            omit_default_regions: false,
        }),
        control_time: Some("2026-12-04T15:00:06.711511+08:00".to_owned()),
        ..Default::default()
    }
}

/// The Rust types must write what Go writes.
#[test]
fn the_rust_types_write_what_go_writes() {
    let written = serde_json::to_string_pretty(&response()).expect("the response serializes");
    assert_eq!(written, GO_OUTPUT);
}

/// A float that Go cannot write must be an error, not a `null`.
#[test]
fn a_float_go_cannot_write_is_an_error() {
    let mut response = response();
    if let Some(map) = response.derp_map.as_mut()
        && let Some(regions) = map.regions.as_mut()
        && let Some(Some(region)) = regions.get_mut("900")
    {
        region.latitude = f64::NAN;
    }
    assert!(serde_json::to_string_pretty(&response).is_err());
}

/// The debug settings are a float too, and Go writes them the same way.
#[test]
fn the_debug_settings_are_written_the_way_go_writes_them() {
    let debug = Debug {
        sleep_seconds: 30.0,
        disable_log_tail: true,
        exit: None,
    };
    assert_eq!(
        serde_json::to_string(&debug).unwrap(),
        r#"{"SleepSeconds":30,"DisableLogTail":true}"#
    );
}
