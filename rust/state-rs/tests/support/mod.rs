//! A state double for the connection-layer tests.
//!
//! **This is not a state implementation.** The real one arrives with the
//! `NodeStore` slice (`hscontrol/state`); this double only answers what the
//! connection layer asks, so the change-driven mapper and the batcher can be
//! tested before the database exists. Nothing here is proved against the
//! policy engine: the peers a node sees are the ones a test puts into the
//! double, not the ones a policy would allow, and the packet filter, the SSH
//! policy and the DNS configuration are the ones a test configures.
//!
//! The shape is the one `control_rs::MemoryState` has
//! (`rust/control-rs/src/memory.rs`): the state owns a mutex, answers the
//! `ControlState` trait, and never panics — a poisoned lock is taken over,
//! not a crash.

// The support module is shared by the test files and each of them uses only
// part of it, so an item nothing uses yet is not a finding here.
#![allow(dead_code)]

pub mod seed;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use control_rs::state::{
    Change, ChangeFeed, ControlState, MapKind, NodeId, NodeView, RegisterError, RegisteredNode,
    Registration, TAGGED_DEVICES_USER_ID, UserId,
};
use tailcfg_rs::{
    CapMap, DERPMap, DNSConfig, Debug, FilterRule, Login, MachineKey, MapRequest, MapResponse,
    NodeKey, RegisterRequest, SSHRule, User, UserProfile,
};
use tokio::sync::broadcast;

/// The message every registration method of the double refuses with.
///
/// The registration paths are the state database's business
/// (`hscontrol/auth.go:51-182`), not the connection layer's: the double
/// refuses them instead of pretending.
pub const REGISTRATION_REFUSED: &str = "the test state double does not register nodes";

/// The knobs of the double: the parts of the tailnet a test configures.
#[derive(Clone, Debug)]
pub struct TestStateConfig {
    /// The packet filter every node gets.
    pub filter: Vec<FilterRule>,
    /// The SSH policy every node gets.
    pub ssh_rules: Vec<SSHRule>,
    /// The DNS configuration every node gets.
    pub dns_config: DNSConfig,
    /// The DERP map the server offers.
    pub derp_map: DERPMap,
    /// The user profiles of the tailnet.
    pub user_profiles: Vec<UserProfile>,
    /// The capability map every node gets.
    pub cap_map: CapMap,
    /// The tailnet's domain, the `MapResponse.Domain` field.
    pub domain: String,
    /// The tailnet's base domain, the one the node names are built from.
    pub base_domain: String,
    /// The debug settings the map response carries.
    pub debug: Option<Debug>,
    /// How long a map session lets pass without a keep-alive.
    pub keep_alive: Duration,
}

impl Default for TestStateConfig {
    fn default() -> Self {
        Self {
            // Go's `noRulesFilter` (`hscontrol/policy/v2/filter.go:135-137`),
            // the filter of a tailnet without a policy.
            filter: control_rs::memory::default_filter(),
            ssh_rules: Vec::new(),
            dns_config: DNSConfig::default(),
            derp_map: DERPMap::default(),
            user_profiles: vec![UserProfile {
                id: tailcfg_rs::UserID(1),
                login_name: "alice".to_owned(),
                display_name: "alice".to_owned(),
                profile_pic_url: String::new(),
                groups: None,
            }],
            // Go stamps the baseline capability map on every node
            // (`hscontrol/types/node.go:1550-1579`).
            cap_map: control_rs::mapper::baseline_cap_map(false),
            domain: "example.test".to_owned(),
            base_domain: "example.test".to_owned(),
            debug: None,
            keep_alive: control_rs::state::KEEP_ALIVE_INTERVAL,
        }
    }
}

/// A map response the double was told about.
#[derive(Clone, Debug)]
pub struct BuiltResponse {
    /// The node the response was built for.
    pub node: NodeId,
    /// The kind of the response.
    pub kind: MapKind,
    /// The response itself.
    pub response: MapResponse,
}

/// What the double holds behind its lock.
#[derive(Debug)]
struct Inner {
    nodes: Vec<NodeView>,
    config: TestStateConfig,
    /// The peers a node may see, when a test says so.
    visible: Option<BTreeSet<NodeId>>,
    built: Vec<BuiltResponse>,
}

/// The state double.
///
/// It answers the `ControlState` trait the connection layer asks through, and
/// it is `Send + Sync`, so it can be shared as an `Arc<dyn ControlState>`.
#[derive(Debug)]
pub struct TestState {
    /// The domain and the base domain are handed out as `&str`, so they are
    /// fixed when the double is built; every other knob can be changed later.
    domain: String,
    base_domain: String,
    inner: Mutex<Inner>,
    changes: broadcast::Sender<Change>,
}

impl TestState {
    /// A double with the given nodes and the default settings.
    #[must_use]
    pub fn new(nodes: Vec<NodeView>) -> Self {
        Self::with_config(nodes, TestStateConfig::default())
    }

    /// A double with the given nodes and settings.
    #[must_use]
    pub fn with_config(nodes: Vec<NodeView>, config: TestStateConfig) -> Self {
        let (changes, _) = broadcast::channel(256);
        Self {
            domain: config.domain.clone(),
            base_domain: config.base_domain.clone(),
            inner: Mutex::new(Inner {
                nodes,
                config,
                visible: None,
                built: Vec::new(),
            }),
            changes,
        }
    }

    /// The nodes the double holds.
    #[must_use]
    pub fn nodes(&self) -> Vec<NodeView> {
        self.lock().nodes.clone()
    }

    /// The map responses the double was told about, in the order they came.
    #[must_use]
    pub fn built_responses(&self) -> Vec<BuiltResponse> {
        self.lock().built.clone()
    }

    /// Lets a node see only the peers in `ids`.
    ///
    /// Without this the double lets every node see every other node, which is
    /// what a tailnet without a policy does.
    pub fn set_visible_peers(&self, ids: impl IntoIterator<Item = NodeId>) {
        self.lock().visible = Some(ids.into_iter().collect());
    }

    /// Lets every node see every other node again.
    pub fn clear_visible_peers(&self) {
        self.lock().visible = None;
    }

    /// Sets the packet filter every node gets.
    pub fn set_filter(&self, filter: Vec<FilterRule>) {
        self.lock().config.filter = filter;
    }

    /// Sets the SSH policy every node gets.
    pub fn set_ssh_rules(&self, ssh_rules: Vec<SSHRule>) {
        self.lock().config.ssh_rules = ssh_rules;
    }

    /// Sets the DNS configuration every node gets.
    pub fn set_dns_config(&self, dns_config: DNSConfig) {
        self.lock().config.dns_config = dns_config;
    }

    /// Sets the DERP map the server offers.
    pub fn set_derp_map(&self, derp_map: DERPMap) {
        self.lock().config.derp_map = derp_map;
    }

    /// Sets the user profiles of the tailnet.
    pub fn set_user_profiles(&self, user_profiles: Vec<UserProfile>) {
        self.lock().config.user_profiles = user_profiles;
    }

    /// Sets the capability map every node gets.
    pub fn set_cap_map(&self, cap_map: CapMap) {
        self.lock().config.cap_map = cap_map;
    }

    /// Sets the debug settings the map response carries.
    pub fn set_debug(&self, debug: Option<Debug>) {
        self.lock().config.debug = debug;
    }

    /// Sets how long a map session lets pass without a keep-alive.
    pub fn set_keep_alive(&self, keep_alive: Duration) {
        self.lock().config.keep_alive = keep_alive;
    }

    /// Sends a change to the sessions watching the feed.
    pub fn notify(&self, change: Change) {
        let _ = self.changes.send(change);
    }

    /// Tells the sessions that a node changed.
    pub fn notify_node_change(&self, node: NodeId) {
        self.notify(Change::Node(node));
    }

    /// The lock, taken over when it is poisoned: a test that panicked must
    /// not take the whole double down with it.
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The profile of a user, or a bare one when the double knows no such user.
///
/// Go's `generateUserProfiles` (`hscontrol/mapper/mapper.go:69`) builds one
/// profile per user it names.
fn profile_of(profiles: &[UserProfile], user: UserId) -> UserProfile {
    profiles
        .iter()
        .find(|profile| profile.id.as_i64() == user.as_i64())
        .cloned()
        .unwrap_or_else(|| UserProfile {
            id: user.into(),
            ..Default::default()
        })
}

impl ControlState for TestState {
    fn node_by_machine_key(&self, machine_key: &[u8; 32]) -> Option<NodeView> {
        let key = MachineKey(*machine_key);
        self.lock()
            .nodes
            .iter()
            .find(|node| node.machine_key == key)
            .cloned()
    }

    fn node_by_id(&self, id: NodeId) -> Option<NodeView> {
        self.lock().nodes.iter().find(|node| node.id == id).cloned()
    }

    fn node_by_node_key(&self, key: &NodeKey) -> Option<NodeView> {
        self.lock()
            .nodes
            .iter()
            .find(|node| node.key == *key)
            .cloned()
    }

    fn register_with_key(
        &self,
        _request: &RegisterRequest,
        _machine_key: &MachineKey,
    ) -> Result<Registration, RegisterError> {
        Err(RegisterError::Refused(REGISTRATION_REFUSED.to_owned()))
    }

    fn register_with_user(
        &self,
        _request: &RegisterRequest,
        _machine_key: &MachineKey,
        _user: UserId,
    ) -> Result<RegisteredNode, RegisterError> {
        Err(RegisterError::Refused(REGISTRATION_REFUSED.to_owned()))
    }

    fn register_interactive(
        &self,
        _request: &RegisterRequest,
        _machine_key: &MachineKey,
    ) -> Result<String, RegisterError> {
        Err(RegisterError::Refused(REGISTRATION_REFUSED.to_owned()))
    }

    fn followup(
        &self,
        _request: &RegisterRequest,
        _machine_key: &MachineKey,
    ) -> Result<Registration, RegisterError> {
        Err(RegisterError::Refused(REGISTRATION_REFUSED.to_owned()))
    }

    fn expire_node(&self, _id: NodeId, _at: &str) -> Result<NodeView, RegisterError> {
        Err(RegisterError::Refused(REGISTRATION_REFUSED.to_owned()))
    }

    fn owner_of(&self, node: &NodeView) -> (Option<User>, Option<Login>) {
        // Go's `NodeView.Owner` (`hscontrol/types/node.go:1011-1025`): a tagged
        // node belongs to the shared tagged-devices user, a node with a user
        // belongs to that user, and a node with neither has no owner.
        if node.is_tagged() {
            return (
                Some(User {
                    id: tailcfg_rs::UserID(TAGGED_DEVICES_USER_ID.as_i64()),
                    display_name: "Tagged Devices".to_owned(),
                    ..Default::default()
                }),
                Some(Login {
                    id: tailcfg_rs::LoginID(TAGGED_DEVICES_USER_ID.as_i64()),
                    login_name: "tagged-devices".to_owned(),
                    display_name: "Tagged Devices".to_owned(),
                    ..Default::default()
                }),
            );
        }

        // Go's `UserID().Valid()` (`hscontrol/types/node.go:1382`): the zero
        // user id is no user, and such a node is orphaned.
        if node.user.as_i64() == 0 {
            return (None, None);
        }

        let inner = self.lock();
        let profile = profile_of(&inner.config.user_profiles, node.user);
        (
            Some(User {
                id: profile.id,
                display_name: profile.display_name.clone(),
                profile_pic_url: profile.profile_pic_url.clone(),
                ..Default::default()
            }),
            Some(Login {
                id: tailcfg_rs::LoginID(profile.id.as_i64()),
                login_name: profile.login_name.clone(),
                display_name: profile.display_name.clone(),
                profile_pic_url: profile.profile_pic_url.clone(),
                ..Default::default()
            }),
        )
    }

    fn peers_for(&self, node: &NodeView) -> Vec<NodeView> {
        let inner = self.lock();
        let mut peers: Vec<NodeView> = inner
            .nodes
            .iter()
            .filter(|peer| peer.id != node.id)
            .filter(|peer| {
                inner
                    .visible
                    .as_ref()
                    .is_none_or(|visible| visible.contains(&peer.id))
            })
            .cloned()
            .collect();
        // Go sorts the peers by their node id
        // (`hscontrol/mapper/builder.go:381-384`).
        peers.sort_by_key(|peer| peer.id);
        peers
    }

    fn filter_for(&self, _node: &NodeView) -> Vec<FilterRule> {
        self.lock().config.filter.clone()
    }

    fn ssh_policy_for(&self, _node: &NodeView) -> Vec<SSHRule> {
        self.lock().config.ssh_rules.clone()
    }

    fn dns_config_for(&self, _node: &NodeView) -> DNSConfig {
        self.lock().config.dns_config.clone()
    }

    fn derp_map(&self) -> DERPMap {
        self.lock().config.derp_map.clone()
    }

    fn user_profiles_for(&self, node: &NodeView, peers: &[NodeView]) -> Vec<UserProfile> {
        // Go's `generateUserProfiles` (`hscontrol/mapper/mapper.go:69`): the
        // node's owner and the peers' owners, once each, sorted by user id.
        let inner = self.lock();
        let mut users: BTreeMap<i64, UserProfile> = BTreeMap::new();
        users.insert(
            node.user.as_i64(),
            profile_of(&inner.config.user_profiles, node.user),
        );
        for peer in peers {
            users
                .entry(peer.user.as_i64())
                .or_insert_with(|| profile_of(&inner.config.user_profiles, peer.user));
        }
        users.into_values().collect()
    }

    fn cap_map_for(&self, _node: &NodeView) -> CapMap {
        self.lock().config.cap_map.clone()
    }

    fn update_from_map_request(&self, node: &NodeView, _request: &MapRequest) -> Option<NodeView> {
        Some(node.clone())
    }

    fn domain(&self) -> &str {
        &self.domain
    }

    fn base_domain(&self) -> &str {
        &self.base_domain
    }

    fn debug(&self) -> Option<Debug> {
        self.lock().config.debug.clone()
    }

    fn keep_alive(&self) -> Duration {
        self.lock().config.keep_alive
    }

    fn map_response_built(&self, node: NodeId, kind: MapKind, response: &MapResponse) {
        self.lock().built.push(BuiltResponse {
            node,
            kind,
            response: response.clone(),
        });
    }

    fn changes(&self) -> ChangeFeed {
        ChangeFeed::new(self.changes.subscribe())
    }
}

/// A node for the tests: the given id, a name and the keys that go with them.
#[must_use]
pub fn test_node(id: i64, given_name: &str) -> NodeView {
    let mut node_key = [0u8; 32];
    node_key[0..8].copy_from_slice(&id.to_be_bytes());
    let mut machine_key = [0u8; 32];
    machine_key[0..8].copy_from_slice(&(id + 1_000).to_be_bytes());

    NodeView {
        id: NodeId(id),
        stable_id: id.to_string(),
        given_name: given_name.to_owned(),
        name: format!("{given_name}.example.test."),
        user: UserId(1),
        key: NodeKey(node_key),
        machine_key: MachineKey(machine_key),
        disco_key: None,
        addresses: vec![format!("100.64.0.{id}/32")],
        approved_routes: Vec::new(),
        primary_routes: Vec::new(),
        endpoints: Vec::new(),
        hostinfo: None,
        created: "2026-01-01T00:00:00Z".to_owned(),
        last_seen: None,
        online: Some(true),
        cap: tailcfg_rs::CapabilityVersion(150),
        home_derp: tailcfg_rs::DERPRegionID(1),
        tags: Vec::new(),
        expired: false,
    }
}
