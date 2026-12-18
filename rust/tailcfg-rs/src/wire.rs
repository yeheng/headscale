//! The small messages that do not belong to a map response: the answer to
//! `GET /key`, the early noise payload and the endpoints of a map request.

use serde::{Deserialize, Serialize};

use crate::keys::{ChallengeKey, MachineKey};

/// `tailcfg.OverTLSPublicKeyResponse`: the answer to `GET /key?v=<n>`.
///
/// Both fields are always written. `LegacyPublicKey` is the old NaCl
/// crypto_box machine key; it is the zero key for a client new enough to
/// use Noise.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OverTLSPublicKeyResponse {
    /// The control plane's original machine key.
    #[serde(rename = "legacyPublicKey")]
    pub legacy_public_key: MachineKey,
    /// The control plane's Noise key.
    #[serde(rename = "publicKey")]
    pub public_key: MachineKey,
}

/// `tailcfg.EarlyNoise`: the payload the server sends inside the Noise
/// session, before the HTTP/2 handshake.
///
/// The json tag is camel case here, unlike everywhere else
/// (`tailcfg/tailcfg.go:3089-3093`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EarlyNoise {
    /// A random per-connection public key the client uses to prove it holds
    /// the node's private key.
    #[serde(rename = "nodeKeyChallenge")]
    pub node_key_challenge: ChallengeKey,
}

/// `tailcfg.EndpointType`: where an endpoint came from.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
#[serde(default)]
pub struct EndpointType(pub i64);

impl EndpointType {
    /// The endpoint's source is unknown.
    pub const UNKNOWN: Self = Self(0);
    /// A local address.
    pub const LOCAL: Self = Self(1);
    /// An address found by STUN.
    pub const STUN: Self = Self(2);
    /// An address found by a port mapper.
    pub const PORT_MAPPED: Self = Self(3);
    /// A STUN address with a local fixed port.
    pub const STUN4_LOCAL_PORT: Self = Self(4);
    /// An address the operator configured.
    pub const EXPLICIT_CONF: Self = Self(5);
}

/// `tailcfg.Endpoint`: an address and where it came from.
///
/// Go does not put this type on the wire: a map request carries the
/// addresses and their kinds in two parallel lists.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Endpoint {
    /// The address and port.
    #[serde(rename = "Addr")]
    pub addr: String,
    /// Where the address came from.
    #[serde(rename = "Type")]
    pub endpoint_type: EndpointType,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_response_always_writes_both_keys() {
        let response = OverTLSPublicKeyResponse {
            legacy_public_key: MachineKey::default(),
            public_key: MachineKey([1u8; 32]),
        };
        assert_eq!(
            serde_json::to_string(&response).unwrap(),
            concat!(
                r#"{"legacyPublicKey":"mkey:0000000000000000000000000000000000000000000000000000000000000000","#,
                r#""publicKey":"mkey:0101010101010101010101010101010101010101010101010101010101010101"}"#
            )
        );
    }

    #[test]
    fn the_early_noise_payload_is_camel_case() {
        let payload = EarlyNoise {
            node_key_challenge: ChallengeKey([2u8; 32]),
        };
        assert_eq!(
            serde_json::to_string(&payload).unwrap(),
            r#"{"nodeKeyChallenge":"chalpub:0202020202020202020202020202020202020202020202020202020202020202"}"#
        );
    }

    #[test]
    fn an_endpoint_is_an_address_and_a_kind() {
        let endpoint = Endpoint {
            addr: "192.168.83.250:62131".to_owned(),
            endpoint_type: EndpointType::STUN,
        };
        assert_eq!(
            serde_json::to_string(&endpoint).unwrap(),
            r#"{"Addr":"192.168.83.250:62131","Type":2}"#
        );
    }

    #[test]
    fn the_endpoint_kinds_are_go_s_numbers() {
        assert_eq!(EndpointType::UNKNOWN.0, 0);
        assert_eq!(EndpointType::LOCAL.0, 1);
        assert_eq!(EndpointType::STUN.0, 2);
        assert_eq!(EndpointType::PORT_MAPPED.0, 3);
        assert_eq!(EndpointType::STUN4_LOCAL_PORT.0, 4);
        assert_eq!(EndpointType::EXPLICIT_CONF.0, 5);
    }
}
