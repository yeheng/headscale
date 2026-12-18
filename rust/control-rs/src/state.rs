//! The state the control protocol needs, and the trait it asks for it through.
//!
//! The control server owns no state of its own: it asks for what it needs
//! through the [`ControlState`] trait and renders the answers on the wire.
//! That is the split ADR-016 buys: the protocol can be built and proved
//! against an in-memory implementation (see [`crate::memory`]) before the
//! database exists, and the database can be proved against the protocol
//! without the protocol knowing anything about it.
//!
//! The trait is the one declared in `rust/research/core-design.md`. The
//! methods it declares are here unchanged, except for the two registrations,
//! which take the Noise session's machine key as an argument: the machine key
//! comes from the Noise session and never from the request body
//! (`hscontrol/noise.go:1119-1136`, `getAndValidateNode`), so the state has
//! to be given it.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tailcfg_rs::{
    CapMap, CapabilityVersion, DERPMap, DERPRegionID, DNSConfig, DiscoKey, FilterRule, Hostinfo,
    Login, MachineKey, NodeKey, SSHRule, User, UserProfile,
};
use tokio::sync::broadcast;

/// `types.NodeID` (`hscontrol/types/node.go`): the identifier of a node.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct NodeId(pub i64);

impl NodeId {
    /// The ID as a plain integer.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<tailcfg_rs::NodeID> for NodeId {
    fn from(id: tailcfg_rs::NodeID) -> Self {
        Self(id.as_i64())
    }
}

impl From<NodeId> for tailcfg_rs::NodeID {
    fn from(id: NodeId) -> Self {
        Self(id.as_i64())
    }
}

/// `types.UserID` (`hscontrol/types/user.go`): the identifier of a user.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct UserId(pub i64);

impl UserId {
    /// The ID as a plain integer.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self.0
    }
}

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<tailcfg_rs::UserID> for UserId {
    fn from(id: tailcfg_rs::UserID) -> Self {
        Self(id.as_i64())
    }
}

impl From<UserId> for tailcfg_rs::UserID {
    fn from(id: UserId) -> Self {
        Self(id.as_i64())
    }
}

/// The user every tagged device belongs to.
///
/// `types.TaggedDevicesUserID` (`hscontrol/types/user.go`).
pub const TAGGED_DEVICES_USER_ID: UserId = UserId(2_147_455_555);

/// A node, as the control protocol sees it.
///
/// This is the view the mapper builds the wire's `tailcfg.Node` from. It
/// carries the fields the wire needs and nothing else: the state owns the
/// database, this crate owns the wire.
#[derive(Clone, Debug, PartialEq)]
pub struct NodeView {
    /// The node's identifier.
    pub id: NodeId,
    /// The node's stable identifier, the decimal form of the id.
    pub stable_id: String,
    /// The node's name without the tailnet domain.
    pub given_name: String,
    /// The node's fully qualified name, with the trailing dot.
    pub name: String,
    /// The user the node belongs to.
    pub user: UserId,
    /// The node's `WireGuard` key.
    pub key: NodeKey,
    /// The machine key of the Noise session the node registered with.
    pub machine_key: MachineKey,
    /// The node's disco key.
    pub disco_key: Option<DiscoKey>,
    /// The node's own addresses, as prefixes.
    pub addresses: Vec<String>,
    /// The routes the node is approved to serve, as prefixes.
    pub approved_routes: Vec<String>,
    /// The routes the node is the primary router for, as prefixes.
    pub primary_routes: Vec<String>,
    /// The node's UDP endpoints.
    pub endpoints: Vec<String>,
    /// What the node says about itself.
    pub hostinfo: Option<Hostinfo>,
    /// When the node was created, as Go writes a `time.Time`.
    pub created: String,
    /// When the node was last seen, as Go writes a `time.Time`.
    pub last_seen: Option<String>,
    /// Whether the node is connected to the control server.
    pub online: Option<bool>,
    /// The node's capability version.
    pub cap: CapabilityVersion,
    /// The DERP region the node calls home.
    pub home_derp: DERPRegionID,
    /// The ACL tags of the node.
    pub tags: Vec<String>,
    /// Whether the node's key has expired.
    pub expired: bool,
}

impl NodeView {
    /// A node with everything empty.
    ///
    /// The state fills in what it knows; the tests use it as a base.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            id: NodeId(0),
            stable_id: String::new(),
            given_name: String::new(),
            name: String::new(),
            user: UserId(0),
            key: NodeKey::default(),
            machine_key: MachineKey::default(),
            disco_key: None,
            addresses: Vec::new(),
            approved_routes: Vec::new(),
            primary_routes: Vec::new(),
            endpoints: Vec::new(),
            hostinfo: None,
            created: String::new(),
            last_seen: None,
            online: None,
            cap: CapabilityVersion::default(),
            home_derp: DERPRegionID::default(),
            tags: Vec::new(),
            expired: false,
        }
    }

    /// Whether ACL tags define the node's identity.
    ///
    /// Go's `Node.IsTagged` (`hscontrol/types/node.go`): the tags, when
    /// there are any, and not the user, own the node.
    #[must_use]
    pub fn is_tagged(&self) -> bool {
        !self.tags.is_empty()
    }

    /// The node's addresses followed by the routes it serves.
    ///
    /// Go's `TailNode` puts the node's own addresses first, as on Tailscale
    /// `SaaS`: `tailscale whois` prints `AllowedIPs[2:]` as the peer's routes
    /// (`hscontrol/types/node.go:1536-1539`).
    #[must_use]
    pub fn allowed_ips(&self) -> Vec<String> {
        let mut ips = self.addresses.clone();
        ips.extend(self.approved_routes.iter().cloned());
        ips
    }
}

/// Why a registration did not succeed.
///
/// Both variants are an *answer*, never a panic. Go's `RegistrationHandler`
/// (`hscontrol/noise.go:1006-1113`) sends an `HTTPError` back as an HTTP 200
/// whose `RegisterResponse.Error` carries the message, so the client shows
/// the text to the user; only the 503 of a busy server is a real status, and
/// it carries `Retry-After: 10`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegisterError {
    /// The server is busy: HTTP 503 with `Retry-After: 10`.
    ///
    /// `authAdmissionError` (`hscontrol/auth.go:33-43`).
    Unavailable(String),

    /// The registration is refused: HTTP 200 with `Error` set.
    ///
    /// Go's `HTTPError` (`hscontrol/handlers.go:120`), whatever its code: an
    /// unknown pre-auth key, a machine key that does not match, an expiry
    /// that cannot be set.
    Refused(String),
}

impl RegisterError {
    /// The message the client is told.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Unavailable(message) | Self::Refused(message) => message.clone(),
        }
    }
}

impl fmt::Display for RegisterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for RegisterError {}

/// A node that is registered, and the user it registered for.
#[derive(Clone, Debug, PartialEq)]
pub struct RegisteredNode {
    /// The node that was registered.
    pub node: NodeView,
    /// The user the node belongs to, when it has one.
    ///
    /// A tagged node belongs to the shared tagged-devices user, which the
    /// state reports here (`nodeToRegisterResponse`).
    pub user: Option<User>,
    /// The login the node registered with, when there is one.
    pub login: Option<Login>,
}

/// What became of a registration.
///
/// Each variant is one of the `RegisterResponse` shapes Go's `handleRegister`
/// (`hscontrol/auth.go:51-139`) answers with.
#[derive(Clone, Debug, PartialEq)]
pub enum Registration {
    /// The node is known: the answer is built from it.
    ///
    /// `nodeToRegisterResponse` (`hscontrol/auth.go:303-317`): authorized,
    /// expired when the node is, and the owner's user and login.
    Known(Box<RegisteredNode>),

    /// The node's key expired and it has to authenticate again.
    ///
    /// `{NodeKeyExpired: true, MachineAuthorized: true}` (`handleLogout` on an
    /// expired node, and `ErrNodeKeyExpired` from a pre-auth registration).
    Expired,

    /// A logout for a node the server does not know: `{NodeKeyExpired: true}`.
    LoggedOut,

    /// The registration waits for an administrator.
    ///
    /// `{AuthURL: ...}` (`handleRegisterInteractive`, `hscontrol/auth.go:558-593`).
    NeedsAuth {
        /// The URL the user has to visit.
        auth_url: String,
    },
}

/// What changed in the tailnet.
///
/// The map sessions watch the feed and answer a change with the map response
/// the change calls for (`hscontrol/mapper/batcher.go`).
#[derive(Clone, Debug, PartialEq)]
pub enum Change {
    /// A node appeared, disappeared or changed.
    Node(NodeId),
    /// The policy changed: the packet filter and the SSH policy are stale.
    Policy,
    /// A response the state wants one node's session to write as it is: a
    /// ping or a c2n request the debug API asked for.
    ///
    /// Go's batcher takes a ready-made `*tailcfg.MapResponse` for a node
    /// (`hscontrol/mapper/batcher.go`), and every other path builds one.
    Push {
        /// The node the response is for; the other sessions drop it.
        node: NodeId,
        /// The response.
        response: Box<tailcfg_rs::MapResponse>,
    },
}

/// The kind of a map response, as the Go original names the files it dumps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapKind {
    /// The first response of a stream.
    Full,
    /// The node's own entry.
    SelfUpdate,
    /// The policy changed.
    Policy,
    /// Peers changed, were removed, or reported a patch.
    Change,
    /// A keep-alive.
    KeepAlive,
    /// A response the state built itself and pushed into the session.
    Push,
}

impl MapKind {
    /// The name the Go original gives the dumped file.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::SelfUpdate => "self",
            Self::Policy => "policy",
            Self::Change => "change",
            Self::KeepAlive => "keepalive",
            Self::Push => "push",
        }
    }
}

/// A feed of the changes in the tailnet.
///
/// The state owns the sender; every map session takes a receiver.
#[derive(Debug)]
pub struct ChangeFeed {
    rx: broadcast::Receiver<Change>,
}

impl ChangeFeed {
    /// A feed over an existing receiver.
    #[must_use]
    pub fn new(rx: broadcast::Receiver<Change>) -> Self {
        Self { rx }
    }

    /// Waits for the next change.
    ///
    /// `None` when the state is gone. A change that arrived while the caller
    /// was busy is not lost: the feed reports the next one.
    pub async fn recv(&mut self) -> Option<Change> {
        loop {
            match self.rx.recv().await {
                Ok(change) => return Some(change),
                Err(broadcast::error::RecvError::Closed) => return None,
                // A receiver that lagged missed changes; the next one is still waiting.
                Err(broadcast::error::RecvError::Lagged(_)) => {}
            }
        }
    }
}

/// `hscontrol/poll.go:27`: how long a map session lets pass without a keep-alive.
pub const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(50);

/// The state the control protocol asks for what it needs.
///
/// Everything the server sends comes from here: the nodes, the peers a node
/// may see, the packet filter, the SSH policy, the DNS configuration, the
/// DERP map, the user profiles and the capability map. The control server
/// itself keeps no state, so the same implementation serves the tests, the
/// demo server and the real one.
pub trait ControlState: Send + Sync {
    /// The node that owns this machine key, if any.
    fn node_by_machine_key(&self, machine_key: &[u8; 32]) -> Option<NodeView>;

    /// The node with this ID, if any.
    fn node_by_id(&self, id: NodeId) -> Option<NodeView>;

    /// The node with this node key, if any.
    ///
    /// Go's `State.GetNodeByNodeKey`: the first thing a registration asks,
    /// because a node that is already known may re-register without an auth
    /// key — every `tailscaled` restart does.
    fn node_by_node_key(&self, key: &NodeKey) -> Option<NodeView>;

    /// Register a node with a pre-auth key; the state allocates the address
    /// and the keys.
    ///
    /// Go's `State.HandleNodeFromPreAuthKey`. The machine key comes from the
    /// Noise session, never from the body. An expired node key is
    /// [`Registration::Expired`], an unknown key is `Refused("invalid pre auth key")`.
    fn register_with_key(
        &self,
        request: &tailcfg_rs::RegisterRequest,
        machine_key: &MachineKey,
    ) -> Result<Registration, RegisterError>;

    /// Register a node for a user that a pending auth request waits for.
    ///
    /// Not a route of the control protocol: it is what the application calls
    /// when an administrator approves a registration, after which the
    /// client's next [`ControlState::followup`] succeeds.
    fn register_with_user(
        &self,
        request: &tailcfg_rs::RegisterRequest,
        machine_key: &MachineKey,
        user: UserId,
    ) -> Result<RegisteredNode, RegisterError>;

    /// Start an interactive registration: the client is told to visit a URL.
    ///
    /// Go's `handleRegisterInteractive` (`hscontrol/auth.go:558-593`): the
    /// state keeps the request under a fresh auth id and the answer is the
    /// URL of the registration page. The URL is the state's to build, since
    /// it carries the server's own address.
    fn register_interactive(
        &self,
        request: &tailcfg_rs::RegisterRequest,
        machine_key: &MachineKey,
    ) -> Result<String, RegisterError>;

    /// A registration that waits on a URL comes back to ask whether it was
    /// approved.
    ///
    /// Go's `waitForFollowup` (`hscontrol/auth.go:321-370`): a request opened
    /// by another machine key is refused; an approved one is the node; and
    /// anything else is asked to wait again, under a fresh URL.
    fn followup(
        &self,
        request: &tailcfg_rs::RegisterRequest,
        machine_key: &MachineKey,
    ) -> Result<Registration, RegisterError>;

    /// Expires a node's key at a time, the effect of a logout.
    ///
    /// Go's `State.ExpireNodeAt`, from `handleLogout` (`hscontrol/auth.go:141-220`).
    fn expire_node(&self, id: NodeId, at: &str) -> Result<NodeView, RegisterError>;

    /// The user and the login a node's registration answer carries.
    ///
    /// Go's `node.Owner().TailscaleUser()` and `TailscaleLogin()`
    /// (`nodeToRegisterResponse`): `None` for a node without an owner. A
    /// tagged node belongs to the shared tagged-devices user.
    fn owner_of(&self, node: &NodeView) -> (Option<User>, Option<Login>);

    /// The peers this node may see, already reduced by the policy.
    fn peers_for(&self, node: &NodeView) -> Vec<NodeView>;

    /// The packet filter for this node, already reduced by the policy.
    fn filter_for(&self, node: &NodeView) -> Vec<FilterRule>;

    /// The SSH policy for this node.
    fn ssh_policy_for(&self, node: &NodeView) -> Vec<SSHRule>;

    /// The DNS configuration for this node.
    fn dns_config_for(&self, node: &NodeView) -> DNSConfig;

    /// The DERP map.
    fn derp_map(&self) -> DERPMap;

    /// The user profiles this node may see.
    fn user_profiles_for(&self, node: &NodeView, peers: &[NodeView]) -> Vec<UserProfile>;

    /// The capability map of this node.
    ///
    /// The complete map: the baseline every node receives (the SSH
    /// capability, the SSH environment variables, the admin capability, the
    /// file sharing capability and the default auto update setting) plus the
    /// policy's node attributes.
    fn cap_map_for(&self, node: &NodeView) -> CapMap;

    /// Updates the node with what a map request reported: its endpoints, its
    /// disco key and its host information.
    ///
    /// Go's `State.UpdateNodeFromMapRequest`
    /// (`hscontrol/state/state.go`).
    fn update_from_map_request(
        &self,
        node: &NodeView,
        request: &tailcfg_rs::MapRequest,
    ) -> Option<NodeView> {
        let _ = request;
        Some(node.clone())
    }

    /// The tailnet's domain, the `MapResponse.Domain` field.
    ///
    /// Go's `Config.Domain` is the host name of the server URL
    /// (`hscontrol/types/config.go:1024-1031`).
    fn domain(&self) -> &str;

    /// The tailnet's base domain, the one the node names are built from.
    fn base_domain(&self) -> &str;

    /// The debug settings the map response carries.
    ///
    /// Go's `Config.TailcfgDebug` returns `{"DisableLogTail": true}` when the
    /// log tail is off (`hscontrol/types/config.go:1292-1298`).
    fn debug(&self) -> Option<tailcfg_rs::Debug> {
        None
    }

    /// How long a map session lets pass without a keep-alive.
    ///
    /// Go's `keepAliveInterval` (`hscontrol/poll.go:27`); a session adds a
    /// jitter of up to nine seconds and starts the clock again after every
    /// response it writes (`resetKeepAlive`).
    fn keep_alive(&self) -> Duration {
        KEEP_ALIVE_INTERVAL
    }

    /// A map response was built for a node.
    ///
    /// The state may look at it. The Go original writes it to a directory
    /// when `HEADSCALE_DEBUG_DUMP_MAPRESPONSE_PATH` is set
    /// (`hscontrol/mapper/mapper.go:512`); the demo server does the same, and
    /// the golden corpus was made that way.
    fn map_response_built(
        &self,
        _node: NodeId,
        _kind: MapKind,
        _response: &tailcfg_rs::MapResponse,
    ) {
    }

    /// The feed of the changes in the tailnet.
    fn changes(&self) -> ChangeFeed;

    /// Whether the ACME DNS-01 challenge endpoint is available.
    ///
    /// Go answers `501` when the server has no certificate support
    /// (`hscontrol/noise.go:690-696`).
    fn set_dns_enabled(&self) -> bool {
        false
    }

    /// Publishes the TXT record of an ACME DNS-01 challenge.
    fn present_dns_challenge(
        &self,
        node: NodeId,
        name: &str,
        value: &str,
    ) -> Result<(), RegisterError> {
        let _ = (node, name, value);
        Err(RegisterError::Refused(
            "HTTPS certificates are not enabled on this headscale server".to_owned(),
        ))
    }

    /// The node a c2n request was sent to, when the request is still open.
    ///
    /// Go's `State.C2NTarget` (`hscontrol/noise.go`, `C2NResponseHandler`).
    fn c2n_target(&self, _c2n_id: &str) -> Option<NodeId> {
        None
    }

    /// Records the answer a node gave to a c2n request.
    ///
    /// Go's `State.CompleteC2N`: `false` when no such request is open.
    fn complete_c2n(&self, _c2n_id: &str, _body: &[u8]) -> bool {
        false
    }

    /// Whether a ping the server asked for has been answered.
    ///
    /// The ping ID is the authentication: it is unguessable
    /// (`hscontrol/noise.go:379-397`).
    fn complete_ping(&self, ping_id: &str) -> bool {
        let _ = ping_id;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_node_ids_survive_the_round_trip() {
        assert_eq!(NodeId::from(tailcfg_rs::NodeID(7)), NodeId(7));
        assert_eq!(tailcfg_rs::NodeID::from(NodeId(7)), tailcfg_rs::NodeID(7));
        assert_eq!(UserId::from(tailcfg_rs::UserID(3)), UserId(3));
    }

    #[test]
    fn the_allowed_ips_lead_with_the_node_s_own_addresses() {
        let node = NodeView {
            addresses: vec!["100.64.0.3/32".to_owned()],
            approved_routes: vec!["10.0.0.0/8".to_owned()],
            ..NodeView::empty()
        };
        assert_eq!(
            node.allowed_ips(),
            vec!["100.64.0.3/32".to_owned(), "10.0.0.0/8".to_owned()]
        );
    }
}
