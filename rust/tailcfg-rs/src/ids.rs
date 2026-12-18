//! The integer and string identifiers of the control plane.
//!
//! Go declares these as distinct named types over `int64` and `string`
//! (`tailcfg/tailcfg.go:214-273`, `tailcfg/derpmap.go:80`). They are kept
//! apart here so a node ID cannot be passed where a user ID belongs.

use serde::{Deserialize, Serialize};

/// `tailcfg.CapabilityVersion` (`tailcfg/tailcfg.go:49`).
///
/// The client's capability version, the "map version" of old. The server
/// refuses anything below [`crate::MIN_SUPPORTED_CAPABILITY_VERSION`] and
/// emits at most [`crate::CURRENT_CAPABILITY_VERSION`].
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
#[serde(default)]
pub struct CapabilityVersion(pub i64);

impl CapabilityVersion {
    /// The version as a plain integer.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self.0
    }

    /// Whether this is Go's zero value, which `omitzero` drops.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.0 == 0
    }
}

impl std::fmt::Display for CapabilityVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// `tailcfg.UserID` (`tailcfg/tailcfg.go:217`).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
#[serde(default)]
pub struct UserID(pub i64);

impl UserID {
    /// The ID as a plain integer.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self.0
    }

    /// Whether this is Go's zero value, which `omitzero` drops.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.0 == 0
    }
}

impl std::fmt::Display for UserID {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "userid:{}", self.0)
    }
}

/// `tailcfg.LoginID` (`tailcfg/tailcfg.go:226`).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
#[serde(default)]
pub struct LoginID(pub i64);

impl LoginID {
    /// The ID as a plain integer.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self.0
    }
}

impl std::fmt::Display for LoginID {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "loginid:{}", self.0)
    }
}

/// `tailcfg.NodeID` (`tailcfg/tailcfg.go:245`).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
#[serde(default)]
pub struct NodeID(pub i64);

impl NodeID {
    /// The ID as a plain integer.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self.0
    }

    /// Whether this is Go's zero value.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.0 == 0
    }

    /// The ID as the key of a JSON object keyed by node ID
    /// (`MapResponse.PeerSeenChange`, `MapResponse.OnlineChange`).
    ///
    /// Go writes an integer-keyed map with the decimal form of the key.
    #[must_use]
    pub fn as_map_key(self) -> String {
        self.0.to_string()
    }

    /// The node ID a JSON object key names, if it is one.
    #[must_use]
    pub fn from_map_key(key: &str) -> Option<Self> {
        key.parse::<i64>().ok().map(Self)
    }
}

impl std::fmt::Display for NodeID {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "nodeid:{}", self.0)
    }
}

/// `tailcfg.StableNodeID` (`tailcfg/tailcfg.go:261`).
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
#[serde(default)]
pub struct StableNodeID(pub String);

impl StableNodeID {
    /// The stable ID as a plain string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is Go's zero value, which `omitzero` drops.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Display for StableNodeID {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// `tailcfg.StableTailnetID` (`tailcfg/tailcfg.go:271`).
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
#[serde(default)]
pub struct StableTailnetID(pub String);

impl StableTailnetID {
    /// The tailnet ID as a plain string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is Go's zero value, which `omitzero` drops.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Display for StableTailnetID {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// `tailcfg.DERPRegionID` (`tailcfg/derpmap.go:80`).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
#[serde(default)]
pub struct DERPRegionID(pub i64);

impl DERPRegionID {
    /// The region ID as a plain integer.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self.0
    }

    /// Whether this is Go's zero value, which `omitzero` drops.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.0 == 0
    }

    /// Whether the ID is one Go accepts: non-zero, positive and inside
    /// JavaScript's safe integer range (`derpmap.go:88`).
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 > 0 && self.0 < (1i64 << 53)
    }

    /// The region ID as the key of a JSON object keyed by region ID
    /// (`DERPMap.Regions`).
    ///
    /// Go writes an integer-keyed map with the decimal form of the key, and
    /// sorts the keys by that form.
    #[must_use]
    pub fn as_map_key(self) -> String {
        self.0.to_string()
    }

    /// The region ID a JSON object key names, if it is one.
    #[must_use]
    pub fn from_map_key(key: &str) -> Option<Self> {
        key.parse::<i64>().ok().map(Self)
    }
}

impl std::fmt::Display for DERPRegionID {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_serialize_as_their_go_wire_form() {
        assert_eq!(serde_json::to_string(&NodeID(7)).unwrap(), "7");
        assert_eq!(serde_json::to_string(&UserID(3)).unwrap(), "3");
        assert_eq!(serde_json::to_string(&LoginID(2)).unwrap(), "2");
        assert_eq!(
            serde_json::to_string(&CapabilityVersion(150)).unwrap(),
            "150"
        );
        assert_eq!(
            serde_json::to_string(&StableNodeID("42".into())).unwrap(),
            "\"42\""
        );
        assert_eq!(serde_json::to_string(&DERPRegionID(900)).unwrap(), "900");
    }

    #[test]
    fn node_id_map_keys_are_decimal() {
        assert_eq!(NodeID(12).as_map_key(), "12");
        assert_eq!(NodeID::from_map_key("12"), Some(NodeID(12)));
        assert_eq!(NodeID::from_map_key("x"), None);
    }

    #[test]
    fn derp_region_id_validity_matches_go() {
        assert!(DERPRegionID(900).is_valid());
        assert!(!DERPRegionID(0).is_valid());
        assert!(!DERPRegionID(-1).is_valid());
        assert!(!DERPRegionID(1 << 53).is_valid());
    }
}
