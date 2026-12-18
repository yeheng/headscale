//! The server-side half of `tailscale.com/tailcfg`.
//!
//! This crate holds the wire types a Tailscale control **server** emits: the
//! `MapResponse` the client reads, the `RegisterResponse` it reads after
//! registering, the `Hostinfo` it reports, the `DERPMap`, the SSH policy, the
//! packet filter and the rest.
//!
//! `ts_control_serde` (tailscale-rs) cannot be used for this: there,
//! `MapResponse`, `RegisterResponse`, `DnsConfig`, `UserProfile` and the
//! filter rules are `Deserialize`-only, `RegisterRequest` is `Serialize`-only,
//! `Node.addresses` is a fixed `(v4, v6)` tuple that cannot express an
//! IPv6-only node, and there is no `SSHPolicy`, `EarlyNoise` or `NetPortRange`
//! at all (see `rust/research/tailscale-rs-coverage.md` §2.2). ADR-009 and
//! ADR-018 therefore write this half by hand.
//!
//! # The rules the wire obeys
//!
//! Every field's *presence* is part of the contract, so the Go field tags are
//! copied one for one and the fields are declared in Go's order (serde keeps
//! the declaration order, so the bytes come out in Go's order too):
//!
//! * **no tag** — always emitted. A nil Go slice is `null`, an empty one `[]`.
//! * **`omitempty`** — dropped when the Go value is empty: `""`, `0`, `false`,
//!   a nil pointer, an empty slice *or an empty map*. Note that an empty
//!   non-nil slice is dropped as well, so `omitempty` can never produce `[]`.
//! * **`omitzero`** — dropped when the Go value is the *zero value*: `""`,
//!   `0`, `false`, a nil pointer, a nil slice or a nil map. An empty non-nil
//!   slice is **not** zero, so `omitzero` can and does produce `[]`.
//!
//! The difference matters to a real client: `MapResponse.Peers` must be
//! omitted when there is no peer list (never `[]`), `Node.AllowedIPs` is
//! `omitzero` (nil means "the same as `Addresses`", empty does not), and a
//! `null` value under `MapResponse.PacketFilters` *deletes* the named filter
//! (`controlclient/map.go`, `updateStateFromResponse`).
//!
//! # Times
//!
//! Go's `time.Time` is an RFC 3339 string with nanosecond precision and
//! trailing zeros trimmed (`2026-12-04T06:59:56.793958Z`). The times here are
//! kept as the strings Go puts on the wire, so a value that comes off the
//! wire goes back on it unchanged. `None` is Go's zero time (`omitzero`) or a
//! nil pointer (`omitempty`), depending on the field.
//!
//! # Keys
//!
//! The public keys are the typed hex strings Go uses (`nodekey:`, `mkey:`,
//! `discokey:`, `chalpub:`, `nlpub:`), see [`keys`].

#![forbid(unsafe_code)]
#![allow(clippy::upper_case_acronyms)]

pub mod derp;
pub mod dns;
pub mod filter;
pub mod go_json;
pub mod ids;
pub mod keys;
pub mod map;
pub mod node;
pub mod register;
pub mod serde_util;
pub mod ssh;
pub mod user;
pub mod wire;

pub use derp::{DERPHomeParams, DERPMap, DERPNode, DERPRegion};
pub use dns::{DNSConfig, DNSRecord, Resolver};
pub use filter::{CapGrant, FilterRule, NetPortRange, PortRange};
pub use ids::{
    CapabilityVersion, DERPRegionID, LoginID, NodeID, StableNodeID, StableTailnetID, UserID,
};
pub use keys::{ChallengeKey, DiscoKey, HardwareAttestationKey, MachineKey, NodeKey, TLKey};
pub use map::{
    ClientVersion, ControlDialPlan, ControlIPCandidate, Debug, DisplayMessage,
    DisplayMessageAction, MapRequest, MapResponse, PeerChange, PingRequest, TKAInfo,
};
pub use node::{Hostinfo, Location, NetInfo, Node, Service, ServiceProto, TPMInfo};
pub use register::{
    Oauth2Token, RegisterRequest, RegisterResponse, RegisterResponseAuth, SignatureType,
};
pub use serde_util::{Bytes, CapMap, OptBool, PeerCapMap, RawMessage};
pub use ssh::{SSHAction, SSHPolicy, SSHPrincipal, SSHRecorderFailureAction, SSHRule};
pub use user::{Login, User, UserProfile};
pub use wire::{EarlyNoise, Endpoint, EndpointType, OverTLSPublicKeyResponse};

/// The lowest capability version this server accepts.
///
/// `hscontrol/capver/capver_generated.go:95` (`MinSupportedCapabilityVersion`)
/// — the same floor the Go original enforces at `/key`, in the early-noise
/// payload and on register and map.
pub const MIN_SUPPORTED_CAPABILITY_VERSION: CapabilityVersion = CapabilityVersion(123);

/// The highest capability version this server knows about.
///
/// `tailcfg/tailcfg.go:202` (`CurrentCapabilityVersion`) at headscale's pin of
/// `tailscale.com` v1.105.0-pre. The version actually negotiated is whatever
/// the client puts in its initiation header; this is the ceiling of the table
/// the server uses to decide what it may emit.
pub const CURRENT_CAPABILITY_VERSION: CapabilityVersion = CapabilityVersion(150);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_capability_version_floor_is_go_s_floor() {
        // hscontrol/capver/capver_generated.go:95, MinSupportedCapabilityVersion.
        assert_eq!(MIN_SUPPORTED_CAPABILITY_VERSION, CapabilityVersion(123));
        assert_eq!(MIN_SUPPORTED_CAPABILITY_VERSION.as_i64(), 123);
    }

    #[test]
    fn the_capability_version_ceiling_is_go_s_ceiling() {
        // tailcfg/tailcfg.go:202, CurrentCapabilityVersion, at the pin of
        // headscale (tailscale.com v1.105.0-pre).
        assert_eq!(CURRENT_CAPABILITY_VERSION, CapabilityVersion(150));
        assert_eq!(CURRENT_CAPABILITY_VERSION.as_i64(), 150);
    }

    #[test]
    fn the_floor_is_below_the_ceiling() {
        assert!(MIN_SUPPORTED_CAPABILITY_VERSION < CURRENT_CAPABILITY_VERSION);
    }
}
