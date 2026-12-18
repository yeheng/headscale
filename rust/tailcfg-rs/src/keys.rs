//! The typed public keys of the control protocol.
//!
//! Go's `tailscale.com/types/key` writes every public key as a typed hex
//! string: a prefix, a colon and 64 hex digits (`types/key/util.go:53`).
//! The prefixes are part of the wire and cannot change:
//!
//! | prefix        | Go type                          |
//! | ------------- | -------------------------------- |
//! | `mkey:`       | `key.MachinePublic`              |
//! | `nodekey:`    | `key.NodePublic`                 |
//! | `discokey:`   | `key.DiscoPublic`                |
//! | `chalpub:`    | `key.ChallengePublic`            |
//! | `nlpub:`      | `key.TLPublic`                   |
//! | `hwattestpub:`| `key.HardwareAttestationPublic`  |
//!
//! The zero key is written like any other key (`nodekey:` followed by 64
//! zeros), so a key type's zero value is a valid wire value.

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The prefix of a machine (server) key.
pub const MKEY: &str = "mkey:";
/// The prefix of a node key.
pub const NODEKEY: &str = "nodekey:";
/// The prefix of a disco key.
pub const DISCOKEY: &str = "discokey:";
/// The prefix of a node key challenge key.
pub const CHALPUB: &str = "chalpub:";
/// The prefix of a tailnet lock key.
pub const NLPUB: &str = "nlpub:";
/// The prefix of a hardware attestation key.
pub const HWATTESTPUB: &str = "hwattestpub:";

/// Writes a key as `<prefix><64 lowercase hex digits>`.
///
/// This is Go's `appendHexKey` (`types/key/util.go:53`).
#[must_use]
pub fn encode_key(prefix: &str, bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(prefix.len() + 64);
    out.push_str(prefix);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Parses `<prefix><64 hex digits>` into the raw bytes.
///
/// Go's `parseHex` (`types/key/util.go:66`) insists on the prefix and on
/// exactly 64 hex digits; it accepts either case. `None` here is Go's error.
#[must_use]
pub fn parse_key(prefix: &str, text: &str) -> Option<[u8; 32]> {
    let hex = text.strip_prefix(prefix)?;
    if hex.len() != 64 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_value(pair[0])?;
        let lo = hex_value(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Declares one key type: a 32 byte key with a fixed wire prefix.
macro_rules! key_type {
    ($(#[$meta:meta])* $name:ident, $prefix:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
        pub struct $name(pub [u8; 32]);

        impl $name {
            #[doc = "The wire prefix of this key type."]
            pub const PREFIX: &'static str = $prefix;

            #[doc = "The raw 32 bytes of the key."]
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }

            #[doc = "Whether this is the zero key."]
            #[must_use]
            pub fn is_zero(&self) -> bool {
                self.0 == [0u8; 32]
            }

            #[doc = "The key as it goes on the wire."]
            #[must_use]
            pub fn to_wire(self) -> String {
                encode_key($prefix, &self.0)
            }

            #[doc = "Parses the wire form of this key type."]
            #[must_use]
            pub fn parse(text: &str) -> Option<Self> {
                parse_key($prefix, text).map(Self)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&encode_key($prefix, &self.0))
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct KeyVisitor;

                impl<'de> Visitor<'de> for KeyVisitor {
                    type Value = $name;

                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        write!(f, "a {} key", $prefix)
                    }

                    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                        parse_key($prefix, value)
                            .map($name)
                            .ok_or_else(|| E::custom(format!("not a {} key", $prefix)))
                    }
                }

                deserializer.deserialize_str(KeyVisitor)
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&encode_key($prefix, &self.0))
            }
        }
    };
}

key_type!(
    /// `key.MachinePublic` (`types/key/machine.go`): the server's machine key
    /// and, in a `Node`, the machine the node runs on.
    MachineKey,
    MKEY
);

key_type!(
    /// `key.NodePublic` (`types/key/node.go`): a node's WireGuard key.
    NodeKey,
    NODEKEY
);

key_type!(
    /// `key.DiscoPublic` (`types/key/disco.go`): a node's disco key.
    DiscoKey,
    DISCOKEY
);

key_type!(
    /// `key.ChallengePublic` (`types/key/chal.go`): the per-connection key the
    /// early-noise payload carries.
    ChallengeKey,
    CHALPUB
);

key_type!(
    /// `key.TLPublic` (`types/key/tl.go`): a tailnet lock public key.
    TLKey,
    NLPUB
);

key_type!(
    /// `key.HardwareAttestationPublic` (`types/key/hardware_attestation.go`).
    HardwareAttestationKey,
    HWATTESTPUB
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_key_wire_form() {
        let key = NodeKey([0xab; 32]);
        assert_eq!(key.to_wire(), format!("nodekey:{}", "ab".repeat(32)));
        assert_eq!(
            serde_json::to_string(&key).unwrap(),
            format!("\"nodekey:{}\"", "ab".repeat(32))
        );
    }

    #[test]
    fn machine_key_wire_form() {
        let key = MachineKey([0x01; 32]);
        assert_eq!(key.to_wire(), format!("mkey:{}", "01".repeat(32)));
    }

    #[test]
    fn disco_challenge_and_tailnet_lock_prefixes() {
        assert_eq!(
            DiscoKey([0u8; 32]).to_wire(),
            format!("discokey:{}", "00".repeat(32))
        );
        assert_eq!(
            ChallengeKey([0u8; 32]).to_wire(),
            format!("chalpub:{}", "00".repeat(32))
        );
        assert_eq!(
            TLKey([0u8; 32]).to_wire(),
            format!("nlpub:{}", "00".repeat(32))
        );
    }

    #[test]
    fn the_zero_key_is_written_out() {
        // Go writes the zero key like any other key; it is not null.
        assert_eq!(
            NodeKey::default().to_wire(),
            format!("nodekey:{}", "00".repeat(32))
        );
        assert!(NodeKey::default().is_zero());
    }

    #[test]
    fn parsing_insists_on_the_prefix() {
        let text = format!("nodekey:{}", "ab".repeat(32));
        assert_eq!(NodeKey::parse(&text), Some(NodeKey([0xab; 32])));
        assert_eq!(MachineKey::parse(&text), None);
        assert_eq!(NodeKey::parse("nodekey:zz"), None);
        assert_eq!(
            NodeKey::parse(&format!("nodekey:{}", "ab".repeat(31))),
            None
        );
    }

    #[test]
    fn parsing_accepts_upper_case_hex_like_go() {
        let upper = format!("nodekey:{}", "AB".repeat(32));
        assert_eq!(NodeKey::parse(&upper), Some(NodeKey([0xab; 32])));
    }

    #[test]
    fn a_key_of_the_wrong_type_fails_to_deserialize() {
        let wrong = format!("\"mkey:{}\"", "00".repeat(32));
        let err = serde_json::from_str::<NodeKey>(&wrong).unwrap_err();
        assert!(err.to_string().contains("nodekey"), "{err}");
    }
}
