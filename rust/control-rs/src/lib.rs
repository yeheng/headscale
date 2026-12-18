//! The Tailscale control-protocol **server**: the three layers a `tailscaled`
//! goes through to join a tailnet.
//!
//! ```text
//!   GET /key?v=<capver>          the control plane's public key        (outer)
//!   POST /ts2021                 the upgrade to a Noise tunnel         (outer)
//!     ├─ Noise IK handshake      the initiation, the response          (noise)
//!     ├─ the early payload       the node key challenge               (noise)
//!     └─ HTTP/2, in the tunnel                                        (tunnel)
//!          POST /machine/register   the registration                   (routes)
//!          POST /machine/map        the netmap stream                  (tunnel + mapper)
//!          HEAD /machine/ping-response                                 (routes)
//!          POST /machine/set-dns    the ACME DNS-01 challenge          (routes)
//! ```
//!
//! The server owns no state. It asks for everything through the
//! [`ControlState`] trait — the node, its peers, the packet filter, the SSH
//! policy, the DNS configuration, the DERP map, the user profiles and the
//! capability map — and renders the answers on the wire. [`MemoryState`] is
//! an in-memory implementation the tests and the demo server run against;
//! the application provides the one backed by the database.
//!
//! The wire types come from `tailcfg-rs`. The Noise layer reuses the
//! tailscale-rs crates (ADR-009, ADR-018); the parts they have no server-side
//! API for are written here.
//!
//! # Provenance
//!
//! * `outer` is Go's `KeyHandler` (`hscontrol/handlers.go`), `NoiseUpgradeHandler`
//!   and `NoiseUpgradeHandler`'s use of `controlhttpserver.AcceptHTTP`
//!   (`hscontrol/noise.go`).
//! * `noise` is `control/controlbase` and `hscontrol/noise.go`'s `earlyNoise`.
//! * `tunnel` and `routes` are the router `hscontrol/noise.go` serves over the
//!   hijacked connection; the netmap stream is `hscontrol/poll.go`.
//! * `mapper` is `hscontrol/mapper/builder.go` and `mapper.go`.
//!
//! The golden corpus (`rust/golden/`) is the oracle for what goes on the wire.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod compat;
pub mod error;
pub mod key_file;
pub mod mapper;
pub mod memory;
pub mod noise;
pub mod outer;
pub mod routes;
pub mod state;
pub mod time;
pub mod tunnel;
pub mod zstdframe;

pub use crate::error::{Error, Result};
pub use crate::memory::{MemoryConfig, MemoryState};
pub use crate::outer::ControlServer;
pub use crate::state::{
    Change, ChangeFeed, ControlState, NodeId, NodeView, RegisterError, RegisteredNode, UserId,
};

pub use crate::noise::{
    EARLY_PAYLOAD_MAGIC, INITIATION_HEADER_LEN, INITIATION_LEN, INITIATION_PAYLOAD_LEN,
    MSG_TYPE_ERROR, MSG_TYPE_INITIATION, MSG_TYPE_RECORD, MSG_TYPE_RESPONSE, RESPONSE_LEN,
};
pub use crate::outer::{HANDSHAKE_HEADER_NAME, TS2021_UPGRADE_PATH, UPGRADE_HEADER_VALUE};
pub use crate::zstdframe::{LENGTH_PREFIX_LEN, ZSTD_COMPRESSION};
