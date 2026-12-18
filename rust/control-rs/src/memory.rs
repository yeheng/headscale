//! An in-memory implementation of the [`ControlState`] trait.
//!
//! It is what the tests and the demo server run against: a node registry, an
//! address allocator, a pre-auth key list and the tailnet's DNS, DERP and
//! policy settings. Nothing is persisted, so a restart forgets every node.
//!
//! It is also the shape the real state has to have: the control server asks
//! for what it needs and gets an answer, and never touches a database
//! itself.

use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use chrono::{Local, Utc};
use tailcfg_rs::{
    CapMap, DERPMap, DNSConfig, Debug, FilterRule, Hostinfo, Login, MachineKey, MapRequest,
    MapResponse, NetPortRange, NodeKey, PortRange, RegisterRequest, SSHRule, User, UserProfile,
};
use tokio::sync::broadcast;

use crate::mapper::baseline_cap_map;
use crate::state::{
    Change, ChangeFeed, ControlState, MapKind, NodeId, NodeView, RegisterError, RegisteredNode,
    Registration, TAGGED_DEVICES_USER_ID, UserId,
};
use crate::time::{go_local, go_utc};

/// The tailnet's IPv4 prefix, `100.64.0.0/10`.
///
/// headscale's default (`hscontrol/db/ip.go`).
pub const V4_PREFIX: &str = "100.64.0.0/10";
/// The tailnet's IPv6 prefix, `fd7a:115c:a1e0::/48`.
pub const V6_PREFIX: &str = "fd7a:115c:a1e0::/48";

/// The settings of the in-memory state.
#[derive(Clone, Debug)]
pub struct MemoryConfig {
    /// The tailnet's base domain, the one the node names are built from.
    pub base_domain: String,
    /// The tailnet's domain, the `MapResponse.Domain` field.
    pub domain: String,
    /// The DERP map the server offers.
    pub derp_map: DERPMap,
    /// The DNS configuration the nodes get.
    pub dns_config: DNSConfig,
    /// The user a pre-auth key registers a node for.
    pub user: User,
    /// The login the nodes register with.
    pub login: Login,
    /// The tailnet's users, the profiles the map responses carry.
    ///
    /// A node's owner is looked up here by its id.
    pub profiles: Vec<UserProfile>,
    /// The URL the server is reachable at, the base of a registration URL.
    pub server_url: String,
    /// The pre-auth keys a node may register with.
    pub pre_auth_keys: Vec<String>,
    /// Whether the tailnet updates itself.
    pub auto_update: bool,
    /// The debug settings the map response carries.
    pub debug: Option<Debug>,
    /// The packet filter the nodes get.
    pub filter: Vec<FilterRule>,
    /// The SSH policy the nodes get.
    pub ssh_rules: Vec<SSHRule>,
    /// How long a map session lets pass without a keep-alive; a session adds
    /// a jitter of up to nine seconds.
    pub keep_alive: Duration,
    /// Where the map responses are written, one file per response, as the
    /// Go original does behind `HEADSCALE_DEBUG_DUMP_MAPRESPONSE_PATH`.
    pub dump_dir: Option<std::path::PathBuf>,
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self {
            base_domain: "tailnet.internal".to_owned(),
            domain: "127.0.0.1".to_owned(),
            derp_map: DERPMap::default(),
            dns_config: DNSConfig {
                domains: Some(vec!["tailnet.internal".to_owned()]),
                proxied: true,
                exit_node_filtered_set: Some(vec![".tailnet.internal".to_owned()]),
                ..Default::default()
            },
            user: User {
                id: tailcfg_rs::UserID(1),
                display_name: "alice".to_owned(),
                ..Default::default()
            },
            login: Login {
                id: tailcfg_rs::LoginID(1),
                provider: String::new(),
                login_name: "alice".to_owned(),
                display_name: "alice".to_owned(),
                ..Default::default()
            },
            server_url: "http://127.0.0.1:18080".to_owned(),
            profiles: vec![UserProfile {
                id: tailcfg_rs::UserID(1),
                login_name: "alice".to_owned(),
                display_name: "alice".to_owned(),
                profile_pic_url: String::new(),
                groups: None,
            }],
            pre_auth_keys: Vec::new(),
            auto_update: false,
            debug: None,
            filter: default_filter(),
            ssh_rules: Vec::new(),
            keep_alive: crate::state::KEEP_ALIVE_INTERVAL,
            dump_dir: None,
        }
    }
}

/// The filter of a tailnet without a policy: everything may reach everything,
/// but only from the tailnet's own ranges.
///
/// Go's `noRulesFilter` (`hscontrol/policy/v2/filter.go:122-137`).
#[must_use]
pub fn default_filter() -> Vec<FilterRule> {
    vec![FilterRule {
        src_ips: Some(vec![V4_PREFIX.to_owned(), V6_PREFIX.to_owned()]),
        src_bits: None,
        dst_ports: Some(vec![NetPortRange {
            ip: "*".to_owned(),
            bits: None,
            ports: PortRange::any(),
        }]),
        ip_proto: None,
        cap_grant: None,
    }]
}

/// The in-memory state.
pub struct MemoryState {
    config: MemoryConfig,
    inner: Mutex<Inner>,
    /// The interactive registrations waiting for an administrator, by auth id.
    pending: Mutex<HashMap<String, (NodeKey, MachineKey)>>,
    changes: broadcast::Sender<Change>,
}

#[derive(Default)]
struct Inner {
    next_id: i64,
    nodes: HashMap<NodeKey, NodeView>,
    by_machine: HashMap<MachineKey, NodeKey>,
}

impl MemoryState {
    /// A state with the given settings.
    #[must_use]
    pub fn new(config: MemoryConfig) -> Self {
        let (changes, _) = broadcast::channel(256);
        Self {
            config,
            inner: Mutex::new(Inner {
                next_id: 1,
                ..Default::default()
            }),
            pending: Mutex::new(HashMap::new()),
            changes,
        }
    }

    /// The settings of the state.
    #[must_use]
    pub fn config(&self) -> &MemoryConfig {
        &self.config
    }

    /// Puts a node into the state, as the database would hold it.
    ///
    /// The tests use it to build a node the golden corpus describes.
    pub fn insert_node(&self, node: NodeView) {
        let mut inner = self.lock();
        if inner.next_id <= node.id.as_i64() {
            inner.next_id = node.id.as_i64() + 1;
        }
        inner.by_machine.insert(node.machine_key, node.key);
        inner.nodes.insert(node.key, node);
    }

    /// The nodes the state knows, sorted by their id.
    #[must_use]
    pub fn nodes(&self) -> Vec<NodeView> {
        let mut nodes: Vec<NodeView> = self.lock().nodes.values().cloned().collect();
        nodes.sort_by_key(|node| node.id);
        nodes
    }

    /// The number of nodes the state knows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().nodes.len()
    }

    /// Whether the state knows no node at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Sends a response the state built itself to the node's session.
    ///
    /// What the Go original's batcher does for a ping or a c2n request
    /// (`hscontrol/mapper/batcher.go`): the session writes it as it is.
    pub fn push(&self, node: NodeId, response: MapResponse) {
        let _ = self.changes.send(Change::Push {
            node,
            response: Box::new(response),
        });
    }

    /// Tells every session that the policy changed.
    pub fn policy_changed(&self) {
        let _ = self.changes.send(Change::Policy);
    }

    /// Tells the map sessions that something changed.
    fn notify(&self, change: Change) {
        let _ = self.changes.send(change);
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The address the node with this id gets.
    fn addresses(id: i64) -> (Ipv4Addr, Ipv6Addr) {
        let v4 = Ipv4Addr::new(100, 64, ((id >> 8) & 0xff) as u8, (id & 0xff) as u8);
        let mut octets = [0u16; 8];
        octets[0] = 0xfd7a;
        octets[1] = 0x115c;
        octets[2] = 0xa1e0;
        octets[7] = id as u16;
        (v4, Ipv6Addr::from(octets))
    }
}

/// `types.NewAuthID` (`hscontrol/types/common.go:49`): the identifier of an
/// interactive registration: `hskey-authreq-` and 24 hex digits from 12 bytes
/// of the operating system's randomness.
#[must_use]
pub fn new_auth_id() -> String {
    use std::fmt::Write as _;
    let random = ts_keys::X25519KeyPair::random();
    let bytes = random.private.to_bytes();
    let mut hex = String::with_capacity(24);
    for byte in &bytes[..12] {
        let _ = write!(hex, "{byte:02x}");
    }
    format!("hskey-authreq-{hex}")
}

impl ControlState for MemoryState {
    fn node_by_machine_key(&self, machine_key: &[u8; 32]) -> Option<NodeView> {
        let key = MachineKey(*machine_key);
        let inner = self.lock();
        let node_key = inner.by_machine.get(&key)?;
        inner.nodes.get(node_key).cloned()
    }

    fn node_by_id(&self, id: NodeId) -> Option<NodeView> {
        self.lock()
            .nodes
            .values()
            .find(|node| node.id == id)
            .cloned()
    }

    fn node_by_node_key(&self, key: &NodeKey) -> Option<NodeView> {
        self.lock().nodes.get(key).cloned()
    }

    fn register_with_key(
        &self,
        request: &RegisterRequest,
        machine_key: &MachineKey,
    ) -> Result<Registration, RegisterError> {
        let auth_key = request
            .auth
            .as_ref()
            .map(|auth| auth.auth_key.as_str())
            .unwrap_or_default();
        if !self.config.pre_auth_keys.iter().any(|key| key == auth_key) {
            return Err(RegisterError::Refused("invalid pre auth key".to_owned()));
        }
        // A pre-auth key never revives an expired node: the client has to
        // log in again (`ErrNodeKeyExpired`, `hscontrol/auth.go:517-519`).
        let registered = self.register(request, machine_key, self.config.user.id.into())?;
        if registered.node.expired {
            return Ok(Registration::Expired);
        }
        Ok(Registration::Known(Box::new(registered)))
    }

    fn register_with_user(
        &self,
        request: &RegisterRequest,
        machine_key: &MachineKey,
        user: UserId,
    ) -> Result<RegisteredNode, RegisterError> {
        self.register(request, machine_key, user)
    }

    fn register_interactive(
        &self,
        request: &RegisterRequest,
        machine_key: &MachineKey,
    ) -> Result<String, RegisterError> {
        // Go's `types.NewAuthID`: `hskey-authreq-` and 24 hex digits from
        // 12 random bytes (`hscontrol/types/common.go:41-51`). The bytes come
        // from the operating system through the curve library's generator.
        let auth_id = new_auth_id();
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pending.insert(auth_id.clone(), (request.node_key, *machine_key));
        Ok(format!("{}/register/{}", self.config.server_url, auth_id))
    }

    fn followup(
        &self,
        request: &RegisterRequest,
        machine_key: &MachineKey,
    ) -> Result<Registration, RegisterError> {
        // The follow-up URL ends with the auth id.
        let auth_id = request
            .followup
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_owned();
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some((_node_key, opened_by)) = pending.get(&auth_id) else {
            // Not known: wait again under a fresh URL, as Go does.
            drop(pending);
            let auth_url = self.register_interactive(request, machine_key)?;
            return Ok(Registration::NeedsAuth { auth_url });
        };
        if *opened_by != *machine_key {
            return Err(RegisterError::Refused(
                "registration was opened by a different machine key".to_owned(),
            ));
        }
        drop(pending);
        // Approved once the node exists under this machine key.
        if let Some(node) = self.node_by_machine_key(machine_key.as_bytes()) {
            return Ok(Registration::Known(Box::new(self.registered(node))));
        }
        let auth_url = self.register_interactive(request, machine_key)?;
        Ok(Registration::NeedsAuth { auth_url })
    }

    fn expire_node(&self, id: NodeId, at: &str) -> Result<NodeView, RegisterError> {
        let mut inner = self.lock();
        let node = inner
            .nodes
            .values_mut()
            .find(|node| node.id == id)
            .ok_or_else(|| RegisterError::Refused("node not found".to_owned()))?;
        // The in-memory state keeps no expiry time: a time in the past
        // expires the node, a time in the future does not.
        if chrono::DateTime::parse_from_rfc3339(at)
            .map_or(true, |time| time < chrono::Utc::now().fixed_offset())
        {
            node.expired = true;
        }
        Ok(node.clone())
    }

    fn owner_of(&self, node: &NodeView) -> (Option<User>, Option<Login>) {
        // A tagged node belongs to the shared tagged-devices user
        // (`types.TaggedDevices`).
        if node.is_tagged() || node.user == TAGGED_DEVICES_USER_ID {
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
        let profile = self.profile_of(node.user);
        if profile.id.as_i64() == self.config.user.id.as_i64() {
            return (
                Some(self.config.user.clone()),
                Some(self.config.login.clone()),
            );
        }
        (
            Some(User {
                id: profile.id,
                display_name: profile.display_name.clone(),
                ..Default::default()
            }),
            Some(Login {
                id: tailcfg_rs::LoginID(profile.id.as_i64()),
                login_name: profile.login_name,
                display_name: profile.display_name,
                ..Default::default()
            }),
        )
    }

    fn peers_for(&self, node: &NodeView) -> Vec<NodeView> {
        let mut peers: Vec<NodeView> = self
            .lock()
            .nodes
            .values()
            .filter(|peer| peer.id != node.id)
            .cloned()
            .collect();
        peers.sort_by_key(|peer| peer.id);
        peers
    }

    fn filter_for(&self, _node: &NodeView) -> Vec<FilterRule> {
        self.config.filter.clone()
    }

    fn ssh_policy_for(&self, _node: &NodeView) -> Vec<SSHRule> {
        self.config.ssh_rules.clone()
    }

    fn dns_config_for(&self, _node: &NodeView) -> DNSConfig {
        self.config.dns_config.clone()
    }

    fn derp_map(&self) -> DERPMap {
        self.config.derp_map.clone()
    }

    fn user_profiles_for(&self, node: &NodeView, peers: &[NodeView]) -> Vec<UserProfile> {
        // Go's `generateUserProfiles` (`hscontrol/mapper/mapper.go:69`): the
        // node's owner and the peers' owners, once each, sorted by user id.
        let mut users: BTreeMap<i64, UserProfile> = BTreeMap::new();
        users.insert(node.user.as_i64(), self.profile_of(node.user));
        for peer in peers {
            users
                .entry(peer.user.as_i64())
                .or_insert_with(|| self.profile_of(peer.user));
        }
        users.into_values().collect()
    }

    fn cap_map_for(&self, _node: &NodeView) -> CapMap {
        baseline_cap_map(self.config.auto_update)
    }

    fn keep_alive(&self) -> Duration {
        self.config.keep_alive
    }

    fn map_response_built(&self, node: NodeId, kind: MapKind, response: &MapResponse) {
        let Some(dir) = &self.config.dump_dir else {
            return;
        };
        if let Err(error) = dump_map_response(dir, node, kind, response) {
            tracing::warn!(%error, "the map response could not be dumped");
        }
    }

    fn domain(&self) -> &str {
        &self.config.domain
    }

    fn base_domain(&self) -> &str {
        &self.config.base_domain
    }

    fn debug(&self) -> Option<Debug> {
        self.config.debug.clone()
    }

    fn changes(&self) -> ChangeFeed {
        ChangeFeed::new(self.changes.subscribe())
    }

    fn update_from_map_request(&self, node: &NodeView, request: &MapRequest) -> Option<NodeView> {
        let mut inner = self.lock();
        let stored = inner.nodes.get_mut(&node.key)?;
        if !request.disco_key.is_zero() {
            stored.disco_key = Some(request.disco_key);
        }
        if let Some(endpoints) = request.endpoints.as_ref().filter(|list| !list.is_empty()) {
            stored.endpoints.clone_from(endpoints);
        }
        if let Some(hostinfo) = request.hostinfo.clone() {
            stored.hostinfo = Some(hostinfo);
        }
        if let Some(net_info) = stored.hostinfo.as_ref().and_then(|hi| hi.net_info.as_ref()) {
            stored.home_derp = net_info.preferred_derp;
        }
        let updated = stored.clone();
        drop(inner);
        self.notify(Change::Node(updated.id));
        Some(updated)
    }
}

impl MemoryState {
    /// Registers a node, or refreshes the one the node key names.
    fn register(
        &self,
        request: &RegisterRequest,
        machine_key: &MachineKey,
        user: UserId,
    ) -> Result<RegisteredNode, RegisterError> {
        if request.node_key.is_zero() {
            return Err(RegisterError::Refused("invalid node key".to_owned()));
        }
        let hostname = request
            .hostinfo
            .as_ref()
            .map(|hostinfo| hostinfo.hostname.clone())
            .unwrap_or_default();

        let mut inner = self.lock();
        if let Some(existing) = inner.nodes.get(&request.node_key) {
            if existing.machine_key != *machine_key {
                return Err(RegisterError::Refused(
                    "node exists with a different machine key".to_owned(),
                ));
            }
            let mut node = existing.clone();
            if !hostname.is_empty() {
                node.given_name = sanitize_hostname(&hostname, node.id.as_i64());
                node.name = self.fqdn(&node.given_name);
            }
            if let Some(hostinfo) = request.hostinfo.clone() {
                node.hostinfo = Some(hostinfo);
            }
            inner.nodes.insert(request.node_key, node.clone());
            drop(inner);
            self.notify(Change::Node(node.id));
            return Ok(self.registered(node));
        }

        let id = inner.next_id;
        inner.next_id += 1;
        let (v4, v6) = MemoryState::addresses(id);
        let given_name = sanitize_hostname(&hostname, id);
        let node = NodeView {
            id: NodeId(id),
            stable_id: id.to_string(),
            given_name: given_name.clone(),
            name: self.fqdn(&given_name),
            user,
            key: request.node_key,
            machine_key: *machine_key,
            disco_key: None,
            addresses: vec![format!("{v4}/32"), format!("{v6}/128")],
            approved_routes: Vec::new(),
            primary_routes: Vec::new(),
            endpoints: Vec::new(),
            hostinfo: request.hostinfo.clone(),
            created: go_utc(Utc::now()),
            last_seen: None,
            online: Some(true),
            cap: request.version,
            home_derp: tailcfg_rs::DERPRegionID(0),
            tags: Vec::new(),
            expired: false,
        };
        inner.by_machine.insert(*machine_key, request.node_key);
        inner.nodes.insert(request.node_key, node.clone());
        drop(inner);
        self.notify(Change::Node(node.id));
        Ok(self.registered(node))
    }

    /// The name of a node in the tailnet.
    fn fqdn(&self, given_name: &str) -> String {
        if self.config.base_domain.is_empty() {
            return given_name.to_owned();
        }
        format!("{given_name}.{}.", self.config.base_domain)
    }

    /// The profile of a user of the tailnet.
    fn profile_of(&self, id: UserId) -> UserProfile {
        self.config
            .profiles
            .iter()
            .find(|profile| profile.id.as_i64() == id.as_i64())
            .cloned()
            .unwrap_or_else(|| UserProfile {
                id: id.into(),
                ..Default::default()
            })
    }

    /// The registration answer of a node, with its owner.
    fn registered(&self, node: NodeView) -> RegisteredNode {
        let (user, login) = self.owner_of(&node);
        RegisteredNode {
            node,
            // Go's register answer carries the owner with the time it was
            // created, in the server's zone (`TailscaleUser`).
            user: user.map(|user| User {
                created: Some(go_local(Local::now().fixed_offset())),
                ..user
            }),
            login,
        }
    }
}

/// Writes a map response where the Go original writes its debug dumps:
/// `<dir>/<node id>/<time>-<kind>.json`, indented
/// (`hscontrol/mapper/mapper.go:512-535`).
pub fn dump_map_response(
    dir: &std::path::Path,
    node: NodeId,
    kind: MapKind,
    response: &MapResponse,
) -> std::io::Result<std::path::PathBuf> {
    let dir = dir.join(node.to_string());
    std::fs::create_dir_all(&dir)?;
    // Go's `time.Now().Format("2006-01-02T15-04-05.999999999")`.
    let now = Local::now().format("%Y-%m-%dT%H-%M-%S%.f").to_string();
    let path = dir.join(format!("{now}-{}.json", kind.as_str()));
    let body = tailcfg_rs::go_json::to_string_pretty(response)
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    std::fs::write(&path, body)?;
    Ok(path)
}

/// A stand-in for `util/dnsname.SanitizeHostname`
/// (`tailscale.com/util/dnsname`): lower case, only `[a-z0-9-]`, no run of
/// dashes, no leading or trailing dash, at most 63 octets.
#[must_use]
pub fn sanitize_hostname(hostname: &str, fallback_id: i64) -> String {
    let mut out = String::with_capacity(hostname.len());
    let mut last_dash = false;
    for character in hostname.chars() {
        let character = character.to_ascii_lowercase();
        let keep = character.is_ascii_alphanumeric() || character == '-';
        if !keep {
            continue;
        }
        if character == '-' {
            if last_dash || out.is_empty() {
                continue;
            }
            last_dash = true;
        } else {
            last_dash = false;
        }
        out.push(character);
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        return format!("node-{fallback_id}");
    }
    if out.len() > 63 {
        out.truncate(63);
        while out.ends_with('-') {
            out.pop();
        }
    }
    out
}

/// The host information of a node, for the tests.
#[must_use]
pub fn hostinfo(hostname: &str) -> Hostinfo {
    Hostinfo {
        hostname: hostname.to_owned(),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> MemoryState {
        let config = MemoryConfig {
            pre_auth_keys: vec!["hskey-auth-test".to_owned()],
            ..Default::default()
        };
        MemoryState::new(config)
    }

    fn request(node_key: NodeKey, auth: Option<&str>) -> RegisterRequest {
        RegisterRequest {
            version: tailcfg_rs::CapabilityVersion(152),
            node_key,
            auth: auth.map(|key| tailcfg_rs::RegisterResponseAuth {
                auth_key: key.to_owned(),
                ..Default::default()
            }),
            hostinfo: Some(hostinfo("golden-1")),
            ..Default::default()
        }
    }

    /// The node of a registration that succeeded.
    fn registered(outcome: Registration) -> RegisteredNode {
        match outcome {
            Registration::Known(registered) => *registered,
            other => panic!("the registration did not produce a node: {other:?}"),
        }
    }

    #[test]
    fn a_node_registers_with_a_pre_auth_key() {
        let state = state();
        let node_key = NodeKey([7u8; 32]);
        let machine_key = MachineKey([8u8; 32]);
        let registered = registered(
            state
                .register_with_key(&request(node_key, Some("hskey-auth-test")), &machine_key)
                .expect("the registration succeeds"),
        );
        assert_eq!(registered.node.id, NodeId(1));
        assert_eq!(
            registered.node.addresses,
            vec![
                "100.64.0.1/32".to_owned(),
                "fd7a:115c:a1e0::1/128".to_owned()
            ]
        );
        assert_eq!(registered.node.name, "golden-1.tailnet.internal.");
        // The answer carries the owner (`nodeToRegisterResponse`).
        assert_eq!(
            registered.user.as_ref().map(|user| user.id),
            Some(tailcfg_rs::UserID(1))
        );
        assert_eq!(
            registered
                .login
                .as_ref()
                .map(|login| login.login_name.as_str()),
            Some("alice")
        );
        assert_eq!(state.len(), 1);
    }

    #[test]
    fn a_wrong_pre_auth_key_is_refused() {
        let state = state();
        let error = state
            .register_with_key(
                &request(NodeKey([7u8; 32]), Some("wrong")),
                &MachineKey([8u8; 32]),
            )
            .expect_err("the registration is refused");
        assert_eq!(
            error,
            RegisterError::Refused("invalid pre auth key".to_owned())
        );
        assert!(state.is_empty());
    }

    #[test]
    fn a_node_registers_only_once_per_machine_key() {
        let state = state();
        let node_key = NodeKey([7u8; 32]);
        let machine_key = MachineKey([8u8; 32]);
        state
            .register_with_key(&request(node_key, Some("hskey-auth-test")), &machine_key)
            .expect("the registration succeeds");
        let again = registered(
            state
                .register_with_key(&request(node_key, Some("hskey-auth-test")), &machine_key)
                .expect("the second registration succeeds"),
        );
        assert_eq!(again.node.id, NodeId(1));
        assert_eq!(state.len(), 1);

        let error = state
            .register_with_key(
                &request(node_key, Some("hskey-auth-test")),
                &MachineKey([9u8; 32]),
            )
            .expect_err("another machine key is refused");
        assert!(matches!(error, RegisterError::Refused(_)));
    }

    /// The node key, not the auth key, is what a re-registration is matched
    /// on, and the owner of a tagged node is the tagged-devices user.
    #[test]
    fn a_tagged_node_belongs_to_the_tagged_devices_user() {
        let state = state();
        let machine_key = MachineKey([8u8; 32]);
        let registered = state
            .register_with_user(
                &request(NodeKey([7u8; 32]), None),
                &machine_key,
                TAGGED_DEVICES_USER_ID,
            )
            .expect("the registration succeeds");
        assert_eq!(
            registered
                .user
                .as_ref()
                .map(|user| user.display_name.as_str()),
            Some("Tagged Devices")
        );
        assert_eq!(
            registered
                .login
                .as_ref()
                .map(|login| login.login_name.as_str()),
            Some("tagged-devices")
        );
    }

    #[test]
    fn an_interactive_registration_waits_under_an_auth_id() {
        let state = state();
        let machine_key = MachineKey([8u8; 32]);
        let request = request(NodeKey([7u8; 32]), None);
        let auth_url = state
            .register_interactive(&request, &machine_key)
            .expect("the registration is parked");
        assert_eq!(auth_url.matches("hskey-authreq-").count(), 1, "{auth_url}");
        let id = auth_url.rsplit('/').next().unwrap_or_default();
        assert_eq!(id.len(), 38, "14 for the prefix and 24 hex digits");

        // Not approved yet: the follow-up is told to wait again.
        let followup = RegisterRequest {
            followup: auth_url.clone(),
            node_key: request.node_key,
            ..Default::default()
        };
        let again = state
            .followup(&followup, &machine_key)
            .expect("the follow-up is answered");
        assert!(matches!(again, Registration::NeedsAuth { .. }));

        // Opened by another machine: refused.
        let error = state
            .followup(&followup, &MachineKey([9u8; 32]))
            .expect_err("another machine key is refused");
        assert_eq!(
            error,
            RegisterError::Refused("registration was opened by a different machine key".to_owned())
        );
    }

    #[test]
    fn an_auth_id_has_go_s_shape() {
        let id = new_auth_id();
        assert!(id.starts_with("hskey-authreq-"), "{id}");
        assert_eq!(id.len(), 38, "{id}");
        assert!(
            id["hskey-authreq-".len()..]
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit()),
            "{id}"
        );
        assert_ne!(id, new_auth_id(), "two ids differ");
    }

    #[test]
    fn the_machine_key_finds_the_node() {
        let state = state();
        let node_key = NodeKey([7u8; 32]);
        let machine_key = MachineKey([8u8; 32]);
        state
            .register_with_key(&request(node_key, Some("hskey-auth-test")), &machine_key)
            .expect("the registration succeeds");
        let found = state
            .node_by_machine_key(machine_key.as_bytes())
            .expect("the node is found");
        assert_eq!(found.key, node_key);
        assert!(state.node_by_machine_key(&[0u8; 32]).is_none());
    }

    #[test]
    fn the_hostname_is_sanitised() {
        assert_eq!(sanitize_hostname("golden-1", 1), "golden-1");
        assert_eq!(sanitize_hostname("Golden_1.local", 1), "golden1local");
        assert_eq!(sanitize_hostname("--x--", 1), "x");
        assert_eq!(sanitize_hostname("", 7), "node-7");
        assert_eq!(sanitize_hostname("a b", 1), "ab");
    }
}
