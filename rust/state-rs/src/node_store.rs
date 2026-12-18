//! `NodeStore` (`hscontrol/state/node_store.go`): the in-memory, copy-on-write
//! store of nodes, optimised for reads.
//!
//! Every write publishes a new [`Snapshot`]; reads take the current one and
//! never wait for a write. A write blocks until it is published, so a caller
//! that reads after a write sees it. The store keeps no database: persisting
//! is its caller's, as it is in the original.
//!
//! # What a write does
//!
//! The writes of one batch land on a copy of the nodes, then one snapshot is
//! built from the copy: the peer adjacency is recomputed when a write moved a
//! peer-visibility input ([`Node::has_policy_change`]) and reused otherwise,
//! and the primary routes are re-elected when a write moved an election input
//! (online, expiry, health, session start) and kept otherwise. This port
//! applies each write as its own batch under one lock, which is what the
//! original's writer does with a queue whose callers wait one write at a time;
//! the grouping of concurrent writes into one batch is a performance property
//! it does not reproduce.
//!
//! # The names
//!
//! A node's `given_name` is a DNS label unique among the nodes, without regard
//! to case. A write that names a node resolves the label as it lands: the
//! label itself, then `label-1`, `label-2`, …, the base cut so the result
//! stays a label, as Tailscale does. An empty label is `node`. The admin rename
//! ([`NodeStore::set_given_name`]) refuses a taken label instead of bumping it.
//!
//! # The guarded writes
//!
//! [`NodeStore::update_node_if`] and [`NodeStore::begin_delete_if`] run their
//! check inside the writer, so no other write comes between what the check
//! reads and what it stores; a revision refuses a write when the node changed
//! since it was read. A claimed node is every guarded and admin write's
//! not-found until it is deleted or given back.
//!
//! # The oracle
//!
//! `rust/harness/goread/cmd/huskan -nodestore` runs each fixture of
//! `tests/fixtures/node-store/` through the original's `NewNodeStore` and
//! prints each step's answer; `tests/node_store.rs` runs the same steps here
//! and compares the two dumps byte for byte.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, RwLock};

use sha2::{Digest, Sha256};

use crate::codec::GoPrefix;
use crate::time::GoTime;
use crate::types::Node;

/// `fallbackGivenName`: the label of a node written with an empty one.
const FALLBACK_GIVEN_NAME: &str = "node";

/// `util.LabelHostnameLength`: the maximum length of a DNS label.
const LABEL_HOSTNAME_LENGTH: usize = 63;

/// An error of [`NodeStore::set_given_name`], guarded write or delete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeStoreError {
    /// `ErrNodeNotFound` (`state.go:64`): no node has the ID, a delete has
    /// claimed it, or a delete later in the same batch removed it.
    NotFound,
    /// `ErrGivenNameTaken`.
    GivenNameTaken,
    /// `ErrGivenNameInvalid`.
    GivenNameInvalid,
    /// `ErrNodeRevisionChanged`.
    RevisionChanged,
    /// `ErrNodeStoreStopped`: a guarded write the stopped store did not take.
    Stopped,
    /// The error a caller's check returned, as its text.
    Check(String),
}

impl fmt::Display for NodeStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotFound => "node not found",
            Self::GivenNameTaken => "given name already in use by another node",
            Self::GivenNameInvalid => "given name is not a valid DNS label",
            Self::RevisionChanged => "node changed since its revision was read",
            Self::Stopped => "node store is stopped",
            Self::Check(message) => message,
        })
    }
}

impl std::error::Error for NodeStoreError {}

/// `PeersFunc`: the adjacency of a list of nodes, as IDs, typically from the
/// policy's peer map.
pub type PeersFunc = Arc<dyn Fn(&[Node]) -> BTreeMap<i64, Vec<i64>> + Send + Sync>;

/// An update run inside the writer on a copy of the node. Referenced data is
/// replaced, not mutated in place: a published snapshot shares it.
pub type UpdateNodeFunc = Box<dyn FnOnce(&mut Node) + Send>;

/// A check run inside the writer; an error stores nothing and is returned.
pub type CheckFunc = Box<dyn FnOnce(&mut Node) -> Result<(), String> + Send>;

/// `Snapshot`: the state of one moment, immutable once published.
#[derive(Default)]
pub struct Snapshot {
    pub(crate) nodes_by_id: BTreeMap<i64, Node>,
    pub(crate) peers_by_node: BTreeMap<i64, Vec<i64>>,
    pub(crate) nodes_by_user: BTreeMap<i64, Vec<i64>>,
    pub(crate) nodes_by_node_key: HashMap<[u8; 32], i64>,
    /// Machine key to user ID to node ID; the tagged slot is user 0.
    pub(crate) nodes_by_machine_key: HashMap<[u8; 32], BTreeMap<i64, i64>>,
    /// Every tagged node of a machine that holds several, by ID.
    pub(crate) tagged_by_machine_key: HashMap<[u8; 32], Vec<i64>>,
    /// Each prefix to its primary advertiser, sorted by prefix.
    pub(crate) routes: Vec<(GoPrefix, i64)>,
    pub(crate) is_primary_route: HashSet<i64>,
}

/// A prefix as a map key, ordered as `netip.Prefix.Compare` orders one: the
/// address (by family, then bytes), then the width.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RouteKey {
    family: u8,
    bytes: [u8; 16],
    bits: u8,
}

impl RouteKey {
    fn new(prefix: &GoPrefix) -> Self {
        let addr = prefix.addr().addr();
        let (family, bytes) = match addr {
            std::net::IpAddr::V4(v4) => (0_u8, v4.to_ipv6_mapped().octets()),
            std::net::IpAddr::V6(v6) => (1_u8, v6.octets()),
        };

        Self {
            family,
            bytes,
            bits: prefix.bits(),
        }
    }
}

/// Compares two prefixes as `netip.Prefix.Compare` does.
pub fn prefix_compare(a: &GoPrefix, b: &GoPrefix) -> std::cmp::Ordering {
    RouteKey::new(a).cmp(&RouteKey::new(b))
}

/// The position of `prefix` in the sorted routes: its index, or where it goes.
fn route_position(routes: &[(GoPrefix, i64)], prefix: &GoPrefix) -> Result<usize, usize> {
    routes.binary_search_by(|(route, _)| prefix_compare(route, prefix))
}

/// Whether the prefix is an exit route: `0.0.0.0/0` or `::/0`.
pub(crate) fn is_exit_route(prefix: &GoPrefix) -> bool {
    prefix.bits() == 0
        && match prefix.addr().addr() {
            std::net::IpAddr::V4(v4) => v4.is_unspecified(),
            std::net::IpAddr::V6(v6) => v6.is_unspecified(),
        }
}

impl Node {
    /// `Node.Online`: the last known connectivity; unknown is offline.
    #[must_use]
    pub fn online(&self) -> bool {
        self.is_online == Some(true)
    }

    /// `Node.IsExpiredAt`: whether the registration expired at `now`. No
    /// expiry, or a disabled one, never expires.
    #[must_use]
    pub fn is_expired_at(&self, now: GoTime) -> bool {
        if self.key_expiry_disabled {
            return false;
        }

        match &self.expiry {
            None => false,
            Some(expiry) => !expiry.is_zero() && now.utc() > expiry.utc(),
        }
    }

    /// `Node.IsExpired`.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.is_expired_at(GoTime::now_utc())
    }

    /// `Node.TypedUserID`: the owner's ID, 0 for a tagged node.
    #[must_use]
    pub fn typed_user_id(&self) -> i64 {
        self.user_id.unwrap_or(0)
    }

    /// `Node.HasTag`.
    #[must_use]
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.as_ref().is_some_and(|tags| tags.iter().any(|t| t == tag))
    }

    /// `Node.IPs`: the addresses the node answers on.
    #[must_use]
    pub fn ips(&self) -> Vec<std::net::IpAddr> {
        [self.ipv4.as_ref(), self.ipv6.as_ref()]
            .into_iter()
            .flatten()
            .map(|addr| addr.addr())
            .collect()
    }

    /// `Node.approvedRoutes` (`node.go:719`): the approved routes of one
    /// kind that the node announces, in the order it announces them.
    fn approved_routes(&self, exit: bool) -> Vec<GoPrefix> {
        let mut approved: Vec<GoPrefix> = Vec::new();

        if let Some(routes) = &self.approved_routes {
            for route in routes {
                if is_exit_route(route) == exit && !approved.contains(route) {
                    approved.push(route.clone());
                }
            }
        }

        let mut served = Vec::new();

        for route in &self.announced_routes {
            if let Some(index) = approved.iter().position(|r| r == route) {
                served.push(route.clone());
                approved.remove(index);
            }
        }

        served
    }

    /// `Node.SubnetRoutes`: the approved non-exit routes the node announces.
    #[must_use]
    pub fn subnet_routes(&self) -> Vec<GoPrefix> {
        self.approved_routes(false)
    }

    /// `Node.ExitRoutes`: the approved exit routes the node announces.
    #[must_use]
    pub fn exit_routes(&self) -> Vec<GoPrefix> {
        self.approved_routes(true)
    }

    /// `Node.IsExitNode`.
    #[must_use]
    pub fn is_exit_node(&self) -> bool {
        !self.exit_routes().is_empty()
    }

    /// `NodeView.HasPolicyChange` (`node.go:1494`): whether a change moves
    /// what the policy reads. The loaded user is this port's `user_id`.
    #[must_use]
    pub fn has_policy_change(&self, other: &Node) -> bool {
        if self.approved != other.approved || self.typed_user_id() != other.typed_user_id() {
            return true;
        }

        if self.tags != other.tags || self.ips() != other.ips() {
            return true;
        }

        if self.announced_routes == other.announced_routes
            && self.approved_routes == other.approved_routes
        {
            return false;
        }

        !equal_unordered(&self.subnet_routes(), &other.subnet_routes())
            || !equal_unordered(&self.exit_routes(), &other.exit_routes())
    }

    /// `NodeView.Revision` (`node.go:1261`): a short opaque text that changes
    /// when what an admin decides about the node changes, computed, never
    /// stored.
    #[must_use]
    pub fn revision(&self) -> String {
        let mut hash = Sha256::new();

        let mut field = |text: &str| {
            hash.update((text.len() as u64).to_be_bytes());
            hash.update(text.as_bytes());
        };

        if self.user_id.is_some() && !self.is_tagged() {
            field(&self.user_id.unwrap_or(0).to_string());
        } else {
            field("");
        }

        let mut tags: Vec<&str> = self.tags.iter().flatten().map(String::as_str).collect();
        tags.sort_unstable();
        field(&tags.join(","));

        let mut routes: Vec<&GoPrefix> = self.approved_routes.iter().flatten().collect();
        routes.sort_by(|a, b| prefix_compare(a, b));
        let rendered: Vec<String> = routes.iter().map(|route| route.to_string()).collect();
        field(&rendered.join(","));
        field(&self.given_name);

        // PostgreSQL keeps microseconds; a finer time would not survive a
        // restart, and the revision with it.
        let key_expiry = if self.key_expiry_disabled {
            None
        } else {
            self.expiry.clone()
        };

        match key_expiry {
            Some(expiry) => {
                let micros = expiry.utc().timestamp_micros();
                let seconds = micros.div_euclid(1_000_000);
                let nanos = micros.rem_euclid(1_000_000) * 1_000;
                field(&format!("{seconds}.{nanos}"));
            }
            None => field(""),
        }

        // The switch is shown even with no time stored.
        field(&self.key_expiry_disabled.to_string());
        field(&self.approved.to_string());

        let sum = hash.finalize();

        sum[..8].iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

/// `equalUnordered`: the same elements, order-independent.
fn equal_unordered(a: &[GoPrefix], b: &[GoPrefix]) -> bool {
    if a.len() != b.len() {
        return false;
    }

    let mut a: Vec<&GoPrefix> = a.iter().collect();
    let mut b: Vec<&GoPrefix> = b.iter().collect();
    a.sort_by(|x, y| prefix_compare(x, y));
    b.sort_by(|x, y| prefix_compare(x, y));

    a == b
}

/// `dnsname.ValidLabel`: 1 to 63 bytes, a letter or digit first and last,
/// letters, digits and `-` between.
#[must_use]
pub fn valid_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    let alphanum = |byte: u8| byte.is_ascii_alphanumeric();
    let dnschar = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-';

    !bytes.is_empty()
        && bytes.len() <= LABEL_HOSTNAME_LENGTH
        && alphanum(bytes[0])
        && alphanum(bytes[bytes.len() - 1])
        && (bytes.len() <= 2 || bytes[1..bytes.len() - 1].iter().all(|byte| dnschar(*byte)))
}

/// `bumpedLabel`: `base-n`, the base cut so the result stays a label.
fn bumped_label(base: &str, n: usize) -> String {
    let suffix = format!("-{n}");
    let keep = base.len().min(LABEL_HOSTNAME_LENGTH - suffix.len());
    let cut = match base.is_char_boundary(keep) {
        true => keep,
        false => 0,
    };

    format!("{}{suffix}", base[..cut].trim_end_matches('-'))
}

/// `resolveGivenName` (`node_store.go:1067`): a label of the node `self`
/// that no other node holds, bumping the base on a collision.
fn resolve_given_name(
    nodes: &BTreeMap<i64, Node>,
    self_id: i64,
    base: &str,
    reserved_label: Option<&(dyn Fn(&str) -> bool + Send + Sync)>,
) -> String {
    let base = if base.is_empty() {
        FALLBACK_GIVEN_NAME
    } else {
        base
    };

    // DNS is case-insensitive: a legacy "Laptop" already holds "laptop".
    let taken: HashSet<String> = nodes
        .iter()
        .filter(|(id, _)| **id != self_id)
        .map(|(_, node)| node.given_name.to_lowercase())
        .collect();

    let available = |candidate: &str| {
        !taken.contains(&candidate.to_lowercase())
            && reserved_label.is_none_or(|reserved| !reserved(candidate))
    };

    let mut candidate = base.to_owned();
    let mut n = 1;

    while !available(&candidate) {
        candidate = bumped_label(base, n);
        n += 1;
    }

    candidate
}

/// `uniqueGivenNames` (`node_store.go:187`): bumps duplicate names as nodes
/// load; the lowest ID keeps a shared name.
pub(crate) fn unique_given_names(all_nodes: Vec<Node>) -> BTreeMap<i64, Node> {
    let mut ordered = all_nodes;
    ordered.sort_by_key(|node| node.id);

    let mut nodes = BTreeMap::new();
    let mut taken: HashSet<String> = HashSet::new();
    let mut duplicates = Vec::new();

    // Distinct stored labels come first, so a label with a suffix already has
    // its holder when the duplicate chooses a new name.
    for node in ordered {
        let name = node.given_name.to_lowercase();

        if !name.is_empty() && taken.contains(&name) {
            duplicates.push(node);

            continue;
        }

        if !name.is_empty() {
            taken.insert(name);
        }

        nodes.insert(node.id, node);
    }

    for mut duplicate in duplicates {
        duplicate.given_name =
            resolve_given_name(&nodes, duplicate.id, &duplicate.given_name, None);
        nodes.insert(duplicate.id, duplicate);
    }

    nodes
}

/// `updateChanges` (`node_store.go:313`): whether an update moved a
/// peer-visibility input (which also re-elects routes), or only an election one.
fn update_changes(pre: &Node, post: &Node) -> (bool, bool) {
    if post.has_policy_change(pre) {
        return (true, true);
    }

    let expiry_moved = match (&pre.expiry, &post.expiry) {
        (None, None) => false,
        (Some(a), Some(b)) => a.utc() != b.utc(),
        _ => true,
    };

    let session_moved = match (&pre.session_start, &post.session_start) {
        (None, None) => false,
        (Some(a), Some(b)) => a.utc() != b.utc(),
        _ => true,
    };

    (
        false,
        pre.online() != post.online()
            || pre.key_expiry_disabled != post.key_expiry_disabled
            || expiry_moved
            || pre.unhealthy != post.unhealthy
            || session_moved,
    )
}

/// `servesRoutes` (`node_store.go:1234`): whether the node can carry its
/// routes. Expiry is tested apart from Online because an expired node keeps
/// its control session.
fn serves_routes(node: &Node) -> bool {
    node.approved && node.online() && !node.is_expired()
}

/// `advertisers` (`node_store.go:1241`): each non-exit prefix to the IDs of
/// nodes that approve it and pass `keep`, in ID order.
fn advertisers(
    nodes: &BTreeMap<i64, Node>,
    keep: impl Fn(&Node) -> bool,
) -> Vec<(GoPrefix, Vec<i64>)> {
    let mut out: BTreeMap<RouteKey, (GoPrefix, Vec<i64>)> = BTreeMap::new();

    for (id, node) in nodes {
        if !keep(node) {
            continue;
        }

        for prefix in node.subnet_routes() {
            if is_exit_route(&prefix) {
                continue;
            }

            out.entry(RouteKey::new(&prefix))
                .or_insert_with(|| (prefix.clone(), Vec::new()))
                .1.push(*id);
        }
    }

    out.into_values().collect()
}

/// `electPrimaryRoutes` (`node_store.go:1278`): the primary router of each
/// non-exit prefix any approved node announces. The available router with the
/// oldest control session wins, the lower ID on a tie. With no router
/// available the prefix stays mapped: the previous primary keeps it while it
/// still serves the prefix, else the lowest-ID healthy advertiser does.
fn elect_primary_routes(
    nodes: &BTreeMap<i64, Node>,
    prev: &[(GoPrefix, i64)],
) -> (Vec<(GoPrefix, i64)>, HashSet<i64>) {
    let approvers = advertisers(nodes, |node| node.approved);

    let available = |id: i64| {
        nodes
            .get(&id)
            .is_some_and(|node| serves_routes(node) && !node.unhealthy)
    };

    let zero = GoTime::zero().utc();
    let session_start = |id: i64| {
        nodes
            .get(&id)
            .and_then(|node| node.session_start.as_ref())
            .map_or(zero, |started| started.utc())
    };

    let mut routes: Vec<(GoPrefix, i64)> = Vec::new();

    for (prefix, ids) in approvers {
        // IDs ascend, so a tie keeps the lower ID.
        let mut oldest = ids.iter().copied().fold(0_i64, |oldest, id| {
            let older = oldest == 0 || session_start(id) < session_start(oldest);

            if available(id) && older {
                id
            } else {
                oldest
            }
        });

        if oldest == 0 {
            // With no router available the prefix stays mapped: the previous
            // primary keeps it while it still serves it.
            if let Ok(index) = route_position(prev, &prefix)
                && ids.contains(&prev[index].1)
            {
                oldest = prev[index].1;
            } else {
                // That fallback never picks a router the prober declared unreachable.
                oldest = ids
                    .iter()
                    .find(|id| nodes.get(id).is_some_and(|n| !n.unhealthy))
                    .copied()
                    .unwrap_or(0);
            }
        }

        if oldest != 0 {
            routes.push((prefix, oldest));
        }
    }

    let is_primary_route = routes.iter().map(|(_, id)| *id).collect();

    (routes, is_primary_route)
}

/// `snapshotFromNodes` (`node_store.go:1120`). With `reuse_peers` the
/// previous adjacency is carried over unchanged; with `reuse_routes` the
/// previous election is.
fn snapshot_from_nodes(
    nodes: BTreeMap<i64, Node>,
    peers_func: &PeersFunc,
    prev: Option<&Snapshot>,
    reuse_peers: bool,
    reuse_routes: bool,
) -> Snapshot {
    let (routes, is_primary_route) = match (reuse_routes, prev) {
        (true, Some(prev)) => (prev.routes.clone(), prev.is_primary_route.clone()),
        (_, prev) => elect_primary_routes(&nodes, prev.map_or(&[], |p| &p.routes)),
    };

    let peers_by_node = if reuse_peers {
        prev.map_or_else(BTreeMap::new, |p| p.peers_by_node.clone())
    } else {
        let all: Vec<Node> = nodes.values().cloned().collect();
        peers_func(&all)
    };

    let mut snap = Snapshot {
        nodes_by_id: nodes,
        peers_by_node,
        nodes_by_user: BTreeMap::new(),
        nodes_by_node_key: HashMap::new(),
        nodes_by_machine_key: HashMap::new(),
        tagged_by_machine_key: HashMap::new(),
        routes,
        is_primary_route,
    };

    // The tagged slot holds the lowest ID, not whichever node the walk met
    // last, so the walk is by ID and the slot is settled here.
    for (id, node) in &snap.nodes_by_id {
        let uid = node.typed_user_id();

        // Tagged nodes are owned by their tags, not a user, so no user indexes
        // them.
        if !node.is_tagged() {
            snap.nodes_by_user.entry(uid).or_default().push(*id);
        }

        snap.nodes_by_node_key.insert(node.node_key.0, *id);

        let by_user = snap.nodes_by_machine_key.entry(node.machine_key.0).or_default();

        if let Some(previous) = by_user.get(&uid).copied()
            && snap.nodes_by_id[&previous].is_tagged()
            && node.is_tagged()
        {
            // A second tagged node on a machine starts its list.
            let tagged = snap
                .tagged_by_machine_key
                .entry(node.machine_key.0)
                .or_default();

            if tagged.is_empty() {
                tagged.push(previous);
            }

            tagged.push(*id);
        }

        by_user.insert(uid, *id);
    }

    for (machine_key, tagged) in &mut snap.tagged_by_machine_key {
        tagged.sort_unstable();

        if let Some(by_user) = snap.nodes_by_machine_key.get_mut(machine_key) {
            by_user.insert(0, tagged[0]);
        }
    }

    snap
}

/// The writer's own state: the nodes a guarded delete has claimed.
#[derive(Default)]
struct Writer {
    deleting: HashSet<i64>,
    stopped: bool,
}

/// `NodeStore`.
pub struct NodeStore {
    data: RwLock<Arc<Snapshot>>,
    peers_func: PeersFunc,
    reserved_label: Option<Arc<dyn Fn(&str) -> bool + Send + Sync>>,
    writer: Mutex<Writer>,
}

impl NodeStore {
    /// `NewNodeStore` (`node_store.go:160`): the store over the nodes as
    /// loaded, their duplicate names bumped in memory. `batch_size` and
    /// `batch_timeout` are the original's queue parameters; this port takes
    /// them for its signature and applies each write on its own.
    #[must_use]
    pub fn new(all_nodes: Vec<Node>, peers_func: PeersFunc, _batch_size: usize, _batch_timeout: std::time::Duration) -> Self {
        let nodes = unique_given_names(all_nodes);
        let snap = snapshot_from_nodes(nodes, &peers_func, None, false, false);

        Self {
            data: RwLock::new(Arc::new(snap)),
            peers_func,
            reserved_label: None,
            writer: Mutex::new(Writer::default()),
        }
    }

    /// The label reservation the original sets before `Start`: labels held
    /// outside the store that no node may take.
    pub fn set_reserved_label(&mut self, reserved: Option<Arc<dyn Fn(&str) -> bool + Send + Sync>>) {
        self.reserved_label = reserved;
    }

    /// `Start`: this port has no writer goroutine; a store answers writes
    /// from its construction.
    pub fn start(&self) {}

    /// `Stop`: writes in flight land; later writes are refused.
    pub fn stop(&self) {
        self.writer.lock().unwrap_or_else(std::sync::PoisonError::into_inner).stopped = true;
    }

    /// `isStopped`.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.writer.lock().unwrap_or_else(std::sync::PoisonError::into_inner).stopped
    }

    fn current(&self) -> Arc<Snapshot> {
        self.data.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    /// Applies one batch under the writer's lock and publishes its snapshot.
    fn apply(&self, batch: impl FnOnce(&mut BTreeMap<i64, Node>, &mut Writer, &mut bool, &mut bool) -> Option<NodeStoreError>) -> Result<(), NodeStoreError> {
        let mut writer = self.writer.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev = self.current();

        let mut nodes = prev.nodes_by_id.clone();
        let mut relation_changed = false;
        let mut election_changed = false;

        let error = batch(&mut nodes, &mut writer, &mut relation_changed, &mut election_changed);

        let snap = snapshot_from_nodes(
            nodes,
            &self.peers_func,
            Some(&prev),
            !relation_changed,
            !election_changed,
        );

        *self.data.write().unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(snap);

        error.map_or(Ok(()), Err)
    }

    /// `PutNode` (`node_store.go:333`): adds or replaces the node, its name
    /// resolved as it lands. The resulting node; `None` when the store is
    /// stopped.
    pub fn put_node(&self, mut node: Node) -> Option<Node> {
        if self.is_stopped() {
            return None;
        }

        let _ = self.apply(|nodes, _writer, relation, election| {
            node.given_name = resolve_given_name(nodes, node.id, &node.given_name, None);
            nodes.insert(node.id, node.clone());
            *relation = true;
            *election = true;
            None
        });

        self.current().nodes_by_id.get(&node.id).cloned()
    }

    /// `UpdateNodes` (`node_store.go:422`): per-node updates in one
    /// batch, so the election runs once after all of them. The IDs are
    /// visited in ascending order.
    pub fn update_nodes(&self, updates: BTreeMap<i64, UpdateNodeFunc>) {
        self.update_nodes_inner(updates, None);
    }

    fn update_nodes_inner(
        &self,
        updates: BTreeMap<i64, UpdateNodeFunc>,
        mut pre: Option<&mut BTreeMap<i64, Node>>,
    ) {
        // A stopped store takes no work: the update does not run, and the node
        // as it was is not reported.
        if updates.is_empty() || self.is_stopped() {
            return;
        }

        let _ = self.apply(|nodes, _writer, relation, election| {
            apply_updates(updates, nodes, pre.as_deref_mut(), relation, election);

            None
        });
    }

    /// `UpdateNode` (`node_store.go:380`): the node after the update, when
    /// it exists.
    pub fn update_node(&self, id: i64, update: UpdateNodeFunc) -> Option<Node> {
        self.update_nodes(BTreeMap::from([(id, update)]));
        self.get_node(id)
    }

    /// `UpdateNodeDiff` (`node_store.go:398`): the node as it was before
    /// the update, and as it is after.
    pub fn update_node_diff(
        &self,
        id: i64,
        update: UpdateNodeFunc,
    ) -> (Option<Node>, Option<Node>) {
        let mut pre = BTreeMap::new();
        self.update_nodes_inner(BTreeMap::from([(id, update)]), Some(&mut pre));

        (pre.remove(&id), self.get_node(id))
    }

    /// `DeleteNode` (`node_store.go:467`): removes the node and returns its
    /// peers in the snapshot the delete replaces.
    pub fn delete_node(&self, id: i64) -> Vec<i64> {
        if self.is_stopped() {
            return Vec::new();
        }

        let prev = self.current();

        let _ = self.apply(|nodes, writer, relation, election| {
            nodes.remove(&id);
            writer.deleting.remove(&id);
            *relation = true;
            *election = true;
            None
        });

        prev.peers_by_node.get(&id).cloned().unwrap_or_default()
    }

    /// `DeleteNodes` (`node_store.go:502`): removes the nodes and runs
    /// updates on the nodes that stay, in one snapshot; each removed node's
    /// peers in the snapshot the delete replaces.
    pub fn delete_nodes(
        &self,
        ids: &[i64],
        updates: BTreeMap<i64, UpdateNodeFunc>,
    ) -> BTreeMap<i64, Vec<i64>> {
        if self.is_stopped() {
            return BTreeMap::new();
        }

        let prev = self.current();

        let _ = self.apply(|nodes, writer, relation, election| {
            for id in ids {
                nodes.remove(id);
                writer.deleting.remove(id);
            }

            *relation = true;
            *election = true;

            apply_updates(updates, nodes, None, relation, election);

            None
        });

        ids.iter()
            .map(|id| (*id, prev.peers_by_node.get(id).cloned().unwrap_or_default()))
            .collect()
    }

    /// `SetGivenName` (`node_store.go:551`): the admin rename, which
    /// refuses a taken label instead of bumping it.
    ///
    /// # Errors
    ///
    /// [`NodeStoreError::GivenNameInvalid`], [`NodeStoreError::GivenNameTaken`]
    /// or [`NodeStoreError::NotFound`].
    pub fn set_given_name(&self, id: i64, name: &str) -> Result<Option<Node>, NodeStoreError> {
        // The original's stopped queue takes no work and answers no error
        // here, with an invalid view.
        if self.is_stopped() {
            return Ok(None);
        }

        self.write_if(id, Work::SetName(name))
    }

    /// `UpdateNodeIf` (`node_store.go:604`): the update inside the writer,
    /// or nothing when it fails, which it returns.
    ///
    /// # Errors
    ///
    /// [`NodeStoreError::NotFound`], [`NodeStoreError::RevisionChanged`],
    /// [`NodeStoreError::GivenNameTaken`], the check's error, or
    /// [`NodeStoreError::Stopped`].
    pub fn update_node_if(
        &self,
        id: i64,
        revision: &str,
        bump_name: bool,
        check: CheckFunc,
    ) -> Result<Option<Node>, NodeStoreError> {
        self.write_if(id, Work::UpdateIf { revision, bump_name, check })
    }

    /// `BeginDeleteIf` (`node_store.go:629`): claims the node for a delete
    /// when it still has `revision`; `""` guards nothing.
    ///
    /// # Errors
    ///
    /// [`NodeStoreError::NotFound`] or [`NodeStoreError::RevisionChanged`].
    pub fn begin_delete_if(&self, id: i64, revision: &str) -> Result<Option<Node>, NodeStoreError> {
        self.write_if(id, Work::BeginDelete { revision, check: None })
    }

    /// `BeginDeleteWhen` (`node_store.go:639`): the claim guarded by a check
    /// that reads the node as the writer holds it.
    ///
    /// # Errors
    ///
    /// [`NodeStoreError::NotFound`], or the check's error.
    pub fn begin_delete_when(&self, id: i64, check: CheckFunc) -> Result<Option<Node>, NodeStoreError> {
        self.write_if(id, Work::BeginDelete { revision: "", check: Some(check) })
    }

    /// `CancelDelete` (`node_store.go:648`): gives a claimed node back.
    pub fn cancel_delete(&self, id: i64) {
        let _ = self.write_if(id, Work::CancelDelete);
    }

    /// `writeIf` (`node_store.go:670`): one guarded write through the
    /// writer; the node is the one at the end of the batch.
    fn write_if(&self, id: i64, work: Work<'_>) -> Result<Option<Node>, NodeStoreError> {
        if self.is_stopped() {
            return Err(NodeStoreError::Stopped);
        }

        let reserved = self.reserved_label.clone();
        let is_cancel = work.is_cancel();

        self.apply(|nodes, writer, relation, election| {
            apply_guarded(work, id, nodes, writer, relation, election, reserved.as_deref())
        })?;

        let node = self.current().nodes_by_id.get(&id).cloned();

        // The view is the node at the end of the batch: a delete later in the
        // batch, after this write or claim was applied, removed it.
        if node.is_none() && !is_cancel {
            return Err(NodeStoreError::NotFound);
        }

        Ok(node)
    }

    /// `RebuildPeerMaps` (`node_store.go:1712`): recomputes the adjacency
    /// with the current `PeersFunc`, as a policy change needs.
    pub fn rebuild_peer_maps(&self) {
        if self.is_stopped() {
            return;
        }

        let _ = self.apply(|_nodes, _writer, relation, election| {
            *relation = true;
            *election = true;
            None
        });
    }

    /// `GetNode` (`node_store.go:1337`).
    #[must_use]
    pub fn get_node(&self, id: i64) -> Option<Node> {
        self.current().nodes_by_id.get(&id).cloned()
    }

    /// `GetNodeByNodeKey` (`node_store.go:1355`).
    #[must_use]
    pub fn get_node_by_node_key(&self, node_key: [u8; 32]) -> Option<Node> {
        let snap = self.current();
        snap.nodes_by_node_key.get(&node_key).and_then(|id| snap.nodes_by_id.get(id).cloned())
    }

    /// `GetTaggedNodesByMachineKey` (`node_store.go:1367`): every tagged
    /// node of the machine, by ID.
    #[must_use]
    pub fn get_tagged_nodes_by_machine_key(&self, machine_key: [u8; 32]) -> Vec<Node> {
        let snap = self.current();

        if let Some(tagged) = snap.tagged_by_machine_key.get(&machine_key) {
            return tagged.iter().filter_map(|id| snap.nodes_by_id.get(id).cloned()).collect();
        }

        snap.nodes_by_machine_key
            .get(&machine_key)
            .and_then(|by_user| by_user.get(&0))
            .and_then(|id| snap.nodes_by_id.get(id))
            .filter(|node| node.is_tagged())
            .cloned()
            .into_iter()
            .collect()
    }

    /// `GetNodesByMachineKeyAllUsers` (`node_store.go:1391`): every node
    /// sharing the machine key, by owning user ID; tagged nodes under 0.
    #[must_use]
    pub fn get_nodes_by_machine_key_all_users(
        &self,
        machine_key: [u8; 32],
    ) -> BTreeMap<i64, Node> {
        let snap = self.current();

        snap.nodes_by_machine_key
            .get(&machine_key)
            .map(|by_user| {
                by_user
                    .iter()
                    .filter_map(|(uid, id)| snap.nodes_by_id.get(id).map(|node| (*uid, node.clone())))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// `ListNodes` (`node_store.go:1474`): every node, by ID.
    #[must_use]
    pub fn list_nodes(&self) -> Vec<Node> {
        self.current().nodes_by_id.values().cloned().collect()
    }

    /// `ListPeers` (`node_store.go:1484`): the peers of the node, in the
    /// order of the adjacency.
    #[must_use]
    pub fn list_peers(&self, id: i64) -> Vec<Node> {
        let snap = self.current();

        snap.peers_by_node
            .get(&id)
            .into_iter()
            .flatten()
            .filter_map(|peer| snap.nodes_by_id.get(peer).cloned())
            .collect()
    }

    /// `ListPeerIDs` (`node_store.go:1505`): the sorted IDs of the peers.
    #[must_use]
    pub fn list_peer_ids(&self, id: i64) -> Vec<i64> {
        let mut ids = self.current().peers_by_node.get(&id).cloned().unwrap_or_default();
        ids.sort_unstable();

        ids
    }

    /// `ListNodesByUser` (`node_store.go:1752`).
    #[must_use]
    pub fn list_nodes_by_user(&self, uid: i64) -> Vec<Node> {
        self.snapshot().list_nodes_by_user(uid)
    }

    /// `ListNodesByUsers` (`node_store.go:1731`): the nodes of each user,
    /// from one snapshot.
    #[must_use]
    pub fn list_nodes_by_users(&self, uids: &[i64]) -> BTreeMap<i64, Vec<Node>> {
        let snap = self.snapshot();

        uids.iter().map(|uid| (*uid, snap.list_nodes_by_user(*uid))).collect()
    }

    /// `PrimaryRouteFor` (`node_store.go:1510`).
    #[must_use]
    pub fn primary_route_for(&self, prefix: &GoPrefix) -> Option<i64> {
        self.current()
            .routes
            .get(route_position(&self.current().routes, prefix).ok()?)
            .map(|(_, id)| *id)
    }

    /// `PrimaryRoutesForNode` (`node_store.go:1517`).
    #[must_use]
    pub fn primary_routes_for_node(&self, id: i64) -> Vec<GoPrefix> {
        self.snapshot().primary_routes_for_node(id)
    }

    /// `PrimaryRoutes` (`node_store.go:1681`): each prefix to its primary.
    #[must_use]
    pub fn primary_routes(&self) -> Vec<(GoPrefix, i64)> {
        self.current().primary_routes().to_vec()
    }

    /// `PrimaryRoutesString` (`node_store.go:1687`).
    #[must_use]
    pub fn primary_routes_string(&self) -> String {
        let mut out = String::new();

        for (prefix, id) in self.primary_routes() {
            let _ = writeln!(out, "{prefix}: {id}");
        }

        out
    }

    /// `HANodes` (`node_store.go:1632`): prefixes with several online
    /// advertisers, and lone unhealthy ones that need another probe.
    #[must_use]
    pub fn ha_nodes(&self) -> Vec<(GoPrefix, Vec<i64>)> {
        let snap = self.current();
        let online = advertisers(&snap.nodes_by_id, serves_routes);
        let unhealthy = |id: i64| snap.nodes_by_id.get(&id).is_some_and(|node| node.unhealthy);

        online
            .into_iter()
            .filter(|(_, ids)| ids.len() >= 2 || ids.iter().any(|id| unhealthy(*id)))
            .collect()
    }

    /// `IsNodeHealthy` (`node_store.go:1661`): an unknown node is healthy,
    /// so absence does not exclude it from an election.
    #[must_use]
    pub fn is_node_healthy(&self, id: i64) -> bool {
        self.current().nodes_by_id.get(&id).is_none_or(|node| !node.unhealthy)
    }

    /// `RouterSession` (`node_store.go:1672`): when the node's control
    /// session began, and whether it may win an election.
    #[must_use]
    pub fn router_session(&self, id: i64) -> (GoTime, bool) {
        match self.current().nodes_by_id.get(&id) {
            None => (GoTime::zero(), false),
            Some(node) => (
                node.session_start.clone().unwrap_or_else(GoTime::zero),
                serves_routes(node) && !node.unhealthy,
            ),
        }
    }

    /// `Snapshot` (`node_store.go:1523`): the newest snapshot, for a read
    /// that must show one moment.
    #[must_use]
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.current()
    }

    /// `Index` (`node_store.go:1540`): the newest snapshot with its nodes
    /// in ID order and by tag.
    #[must_use]
    pub fn index(&self) -> SnapshotIndex {
        SnapshotIndex::new(self.current())
    }
}

/// One guarded write, as `work` (`node_store.go:269`) carries one. A
/// `CancelDelete` is told apart after the write by `Work::is_cancel`.
enum Work<'a> {
    SetName(&'a str),
    UpdateIf {
        revision: &'a str,
        bump_name: bool,
        check: CheckFunc,
    },
    BeginDelete {
        revision: &'a str,
        check: Option<CheckFunc>,
    },
    CancelDelete,
}

impl Work<'_> {
    fn is_cancel(&self) -> bool {
        matches!(self, Self::CancelDelete)
    }
}

/// `applyGuarded` (`node_store.go:987`) and the `setName` case of
/// `applyBatch`: the write on the nodes in the writer; an error writes nothing.
fn apply_guarded(
    work: Work<'_>,
    id: i64,
    nodes: &mut BTreeMap<i64, Node>,
    writer: &mut Writer,
    relation: &mut bool,
    election: &mut bool,
    reserved_label: Option<&(dyn Fn(&str) -> bool + Send + Sync)>,
) -> Option<NodeStoreError> {
    match work {
        Work::CancelDelete => {
            writer.deleting.remove(&id);

            return None;
        }
        Work::SetName(name) => {
            let node = nodes.get(&id).cloned();

            if node.is_none() || writer.deleting.contains(&id) {
                return Some(NodeStoreError::NotFound);
            }

            let mut node = node?;

            if !valid_label(name) {
                return Some(NodeStoreError::GivenNameInvalid);
            }

            if resolve_given_name(nodes, id, name, reserved_label) != name {
                return Some(NodeStoreError::GivenNameTaken);
            }

            node.given_name = name.to_owned();
            nodes.insert(id, node);
            *relation = true;
            *election = true;

            return None;
        }
        Work::UpdateIf { .. } | Work::BeginDelete { .. } => {}
    }

    let node = nodes.get(&id).cloned();

    if node.is_none() || writer.deleting.contains(&id) {
        return Some(NodeStoreError::NotFound);
    }

    let mut node = node?;

    match &work {
        Work::UpdateIf { revision, .. } | Work::BeginDelete { revision, .. } => {
            // `revisionIs`: "" guards nothing.
            if !revision.is_empty() && node.revision() != *revision {
                return Some(NodeStoreError::RevisionChanged);
            }
        }
        _ => {}
    }

    match work {
        Work::BeginDelete { check, .. } => {
            if let Some(check) = check
                && let Err(message) = check(&mut node)
            {
                return Some(NodeStoreError::Check(message));
            }

            writer.deleting.insert(id);

            None
        }
        Work::UpdateIf { bump_name, check, .. } => {
            let pre = node.clone();

            if let Err(message) = check(&mut node) {
                return Some(NodeStoreError::Check(message));
            }

            if node.given_name != pre.given_name {
                let resolved = resolve_given_name(nodes, node.id, &node.given_name, reserved_label);

                if resolved != node.given_name && !bump_name {
                    return Some(NodeStoreError::GivenNameTaken);
                }

                node.given_name = resolved;
            }

            nodes.insert(id, node.clone());

            let (moved, elected) = update_changes(&pre, &node);
            *relation = *relation || moved;
            *election = *election || elected;

            None
        }
        _ => None,
    }
}

/// `applyUpdates` (`node_store.go:953`): the updates on the nodes that
/// exist, in ascending ID order; `pre` receives each node as it was.
fn apply_updates(
    updates: BTreeMap<i64, UpdateNodeFunc>,
    nodes: &mut BTreeMap<i64, Node>,
    mut pre: Option<&mut BTreeMap<i64, Node>>,
    relation: &mut bool,
    election: &mut bool,
) {
    for (id, update) in updates {
        let Some(node) = nodes.get(&id).cloned() else {
            continue;
        };

        let old_given_name = node.given_name.clone();
        let mut post = node.clone();
        update(&mut post);

        if post.given_name != old_given_name {
            post.given_name = resolve_given_name(nodes, post.id, &post.given_name, None);
        }

        nodes.insert(id, post.clone());

        if let Some(pre) = pre.as_deref_mut() {
            pre.insert(id, node.clone());
        }

        let (moved, elected) = update_changes(&node, &post);
        *relation = *relation || moved;
        *election = *election || elected;
    }
}

impl Snapshot {
    /// `Snapshot.Node`.
    #[must_use]
    pub fn node(&self, id: i64) -> Option<Node> {
        self.nodes_by_id.get(&id).cloned()
    }

    /// `Snapshot.ListNodes`: every node, by ID.
    #[must_use]
    pub fn list_nodes(&self) -> Vec<Node> {
        self.nodes_by_id.values().cloned().collect()
    }

    /// `Snapshot.ListNodesByUser`.
    #[must_use]
    pub fn list_nodes_by_user(&self, uid: i64) -> Vec<Node> {
        self.nodes_by_user
            .get(&uid)
            .into_iter()
            .flatten()
            .filter_map(|id| self.nodes_by_id.get(id).cloned())
            .collect()
    }

    /// `Snapshot.PrimaryRoutesForNode`: the prefixes this node is the
    /// primary of, sorted.
    #[must_use]
    pub fn primary_routes_for_node(&self, id: i64) -> Vec<GoPrefix> {
        if !self.is_primary_route.contains(&id) {
            return Vec::new();
        }

        self.routes
            .iter()
            .filter(|(_, primary)| *primary == id)
            .map(|(prefix, _)| prefix.clone())
            .collect()
    }

    /// Every prefix to its primary, sorted by prefix.
    #[must_use]
    pub fn primary_routes(&self) -> &[(GoPrefix, i64)] {
        &self.routes
    }
}

/// `SnapshotIndex` (`node_store.go:1531`): a snapshot with its nodes in ID
/// order and by tag.
pub struct SnapshotIndex {
    snapshot: Arc<Snapshot>,
    by_id: Vec<Node>,
    by_tag: BTreeMap<String, Vec<i64>>,
    tags: Vec<String>,
}

impl SnapshotIndex {
    fn new(snapshot: Arc<Snapshot>) -> Self {
        let mut by_id: Vec<Node> = snapshot.nodes_by_id.values().cloned().collect();
        by_id.sort_by_key(|node| node.id);

        let mut by_tag: BTreeMap<String, Vec<i64>> = BTreeMap::new();

        for node in &by_id {
            for tag in node.tags.iter().flatten() {
                by_tag.entry(tag.clone()).or_default().push(node.id);
            }
        }

        let tags: Vec<String> = by_tag.keys().cloned().collect();

        Self {
            snapshot,
            by_id,
            by_tag,
            tags,
        }
    }

    /// The snapshot the index was built from.
    #[must_use]
    pub fn snapshot(&self) -> &Arc<Snapshot> {
        &self.snapshot
    }

    /// `NodesAfter` (`node_store.go:1571`): the nodes with an ID above
    /// `after`, in ID order.
    #[must_use]
    pub fn nodes_after(&self, after: i64) -> &[Node] {
        let index = self.by_id.partition_point(|node| node.id <= after);

        &self.by_id[index..]
    }

    /// `NodesWithTag` (`node_store.go:1584`).
    #[must_use]
    pub fn nodes_with_tag(&self, tag: &str) -> Vec<Node> {
        self.by_tag
            .get(tag)
            .into_iter()
            .flatten()
            .filter_map(|id| self.snapshot.nodes_by_id.get(id).cloned())
            .collect()
    }

    /// `Tags` (`node_store.go:1589`): every tag of the snapshot, sorted.
    #[must_use]
    pub fn tags(&self) -> &[String] {
        &self.tags
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: i64, name: &str) -> Node {
        crate::types::test_node(id, name)
    }

    fn names(nodes: &[Node]) -> Vec<String> {
        let nodes = unique_given_names(nodes.to_vec());
        let mut out: Vec<(i64, String)> = nodes.into_iter().map(|(id, n)| (id, n.given_name)).collect();
        out.sort();
        out.into_iter().map(|(_, name)| name).collect()
    }

    #[test]
    fn duplicate_names_are_bumped_in_load_order() {
        // The bump keeps the base's case: "Laptop" is taken by "laptop", and
        // "Laptop-1" by "laptop-1".
        assert_eq!(
            names(&[node(2, "laptop"), node(1, "laptop"), node(3, "Laptop")]),
            vec!["laptop", "laptop-1", "Laptop-2"]
        );

        // A label with a suffix already has its holder.
        assert_eq!(
            names(&[node(1, "laptop"), node(2, "laptop-1"), node(3, "laptop")]),
            vec!["laptop", "laptop-1", "laptop-2"]
        );

        // An empty name is left alone at load and resolved on a write.
        assert_eq!(names(&[node(1, "")]), vec![""]);
    }

    #[test]
    fn a_label_is_bumped_within_the_label_length() {
        let base = "a".repeat(LABEL_HOSTNAME_LENGTH);
        let bumped = bumped_label(&base, 1);

        assert_eq!(bumped.len(), LABEL_HOSTNAME_LENGTH);
        assert!(bumped.ends_with("-1"));

        assert_eq!(bumped_label("ab-", 12), "ab-12");
        assert_eq!(bumped_label("", 3), "-3");
    }

    #[test]
    fn a_dns_label_is_a_letter_or_digit_first_last_and_between() {
        for valid in ["a", "z9", "a-b", "0", "this-label-is-exactly-sixty-three-characters-long-and-valid-xx"] {
            assert!(valid_label(valid), "{valid}");
        }

        for invalid in [
            "",
            "-a",
            "a-",
            "a_b",
            "a b",
            "bad.name",
            "é",
        ] {
            assert!(!valid_label(invalid), "{invalid:?}");
        }

        assert!(valid_label(&"a".repeat(LABEL_HOSTNAME_LENGTH)));
        assert!(!valid_label(&"a".repeat(LABEL_HOSTNAME_LENGTH + 1)));
    }

    #[test]
    fn the_revision_moves_with_what_an_admin_decides() {
        let base = node(1, "a");

        assert_eq!(base.revision(), base.clone().revision());
        assert_ne!(node(1, "b").revision(), base.revision());

        let mut online = base.clone();
        online.is_online = Some(true);
        assert_eq!(online.revision(), base.revision(), "online is not an admin decision");

        let mut approved = base.clone();
        approved.approved = true;
        assert_ne!(approved.revision(), base.revision());
    }

    #[test]
    fn a_route_is_served_once_approved_and_announced() {
        let mut router = node(1, "r");
        router.approved_routes = Some(vec![GoPrefix::parse("10.0.0.0/24").expect("a prefix")]);

        assert!(router.subnet_routes().is_empty(), "announced nothing");

        router.announced_routes = vec![
            GoPrefix::parse("10.0.0.0/24").expect("a prefix"),
            GoPrefix::parse("10.5.0.0/24").expect("a prefix"),
        ];

        assert_eq!(router.subnet_routes().len(), 1);
        assert!(!router.is_exit_node());

        router.approved_routes = Some(vec![
            GoPrefix::parse("0.0.0.0/0").expect("a prefix"),
            GoPrefix::parse("::/0").expect("a prefix"),
        ]);
        router.announced_routes = vec![
            GoPrefix::parse("::/0").expect("a prefix"),
            GoPrefix::parse("0.0.0.0/0").expect("a prefix"),
        ];

        assert!(router.is_exit_node());
        assert!(router.subnet_routes().is_empty());
    }
}
