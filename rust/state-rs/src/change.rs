//! The change algebra: what must land in a map response.
//!
//! Go's `change` package (`hscontrol/types/change/change.go`) declares one
//! type, [`Change`], that says what a map response must carry: the node's own
//! entry, the DERP map, the DNS configuration, the policy, the peers that
//! changed and the peers that went away. The mapper reads those values to
//! build the response without inspecting the state, and [`Change::merge`]
//! folds the changes of one tick together.
//!
//! # The port
//!
//! * Go's `Merge` panics when the two changes are targeted at different nodes
//!   (`change.go:101-106`). The port answers [`MergeError`] instead: the
//!   mismatch is a programming error, not a runtime condition, and a control
//!   server must not die on one.
//! * Go keeps `changesSize` in the mapper (`hscontrol/mapper/node_conn.go:429-438`).
//!   The port keeps it here, as [`changes_size`], because it is a pure
//!   function over a list of changes and belongs with the type it measures.
//! * Go's `Type` is [`Change::change_type`] here: `type` is a Rust keyword.
//! * Go's `NodeKeyRotated` reads the node's key expiry from the node view.
//!   The port's node view ([`control_rs::NodeView`]) has no expiry field, so
//!   [`node_key_rotated`] takes the expiry as an argument; the caller reads it
//!   from the state.
//! * Go's `PingNode` takes a `*tailcfg.PingRequest`, which may be nil. The
//!   port takes the request by value: Go's own documentation requires it to be
//!   non-nil (`change.go:672-674`), and a nil request is not a thing a
//!   [`Change`] can hold.
//!
//! # Nil and empty
//!
//! Go's slices are either nil or not, and the original keeps the difference
//! where its behaviour depends on it. Rust's [`Vec`] has no nil, so the port
//! keeps the distinction only where the original's behaviour needs it:
//!
//! * A length test is a length test: `len(PeersChanged) > 0` is
//!   `!peers_changed.is_empty()`, so an empty list of changed peers is not a
//!   peer change, exactly as in Go.
//! * `uniqueNodeIDs` returns nil for an empty input (`change.go:410-418`) and
//!   `slices.Concat` returns nil when every input is empty: the port returns an
//!   empty list in both cases.
//! * `CoalescePeerDeltas` asks whether the folded deletions are nil
//!   (`change.go:367`). A deletion always names at least one deleted node, so
//!   the port asks whether the list is empty; the two conditions are the same.
//!
//! # Times on the wire
//!
//! Go's `tailcfg.PeerChange` holds `LastSeen` and `KeyExpiry` as `*time.Time`
//! and writes them with `json:",omitzero"`, which drops a pointer to the zero
//! time. The port's peer change ([`tailcfg_rs::PeerChange`]) holds the two as
//! text, so the port drops the zero time the same way: a time that is Go's
//! zero time is not written at all.

use std::fmt;

use chrono::{DateTime, FixedOffset, Utc};
use control_rs::NodeId;
use tailcfg_rs::{PeerChange, PingRequest};

/// The names of the boolean fields of [`Change`].
///
/// Go keeps the same list in `boolFieldNames` (`change.go:62-72`), unexported
/// and read by the test that checks the struct against it. Rust has no
/// reflection, so the port keeps the list here and the test compares it with
/// the fields the port knows about: a new boolean field breaks the build of
/// the test until it is classified.
pub const BOOL_FIELD_NAMES: [&str; 7] = [
    "include_self",
    "include_derp_map",
    "include_dns",
    "include_domain",
    "include_policy",
    "send_all_peers",
    "requires_runtime_peer_computation",
];

/// What should be included in a map response.
///
/// The mapper uses this to build the response without guessing
/// (`change.go:19-57`).
#[derive(Clone, Debug, Default, PartialEq)]
// Go's `Change` is a flag set: seven booleans say what the response must
// carry, and the port keeps that shape rather than folding the flags into a
// bit set, so that every flag keeps its name in the code that sets it.
#[allow(clippy::struct_excessive_bools)]
pub struct Change {
    /// A human-readable description for logging and debugging.
    pub reason: String,

    /// When set, this response should only be sent to this node.
    pub target_node: NodeId,

    /// The node that triggered this change.
    ///
    /// Used for self-update detection and filtering.
    pub origin_node: NodeId,

    /// Whether the response carries the node's own entry.
    pub include_self: bool,
    /// Whether the response carries the DERP map.
    pub include_derp_map: bool,
    /// Whether the response carries the DNS configuration.
    pub include_dns: bool,
    /// Whether the response carries the domain.
    pub include_domain: bool,
    /// Whether the response carries the packet filters and the SSH policy,
    /// which are always sent together.
    pub include_policy: bool,

    /// The peers whose entry changed.
    pub peers_changed: Vec<NodeId>,
    /// The peers that went away.
    pub peers_removed: Vec<NodeId>,
    /// The patches for the peers that changed.
    pub peer_patches: Vec<PeerChange>,
    /// Whether the response carries every peer.
    pub send_all_peers: bool,

    /// The nodes permanently removed from the state.
    ///
    /// Unlike `peers_removed`, this is an internal lifecycle signal: the
    /// batcher uses it to tear down the deleted nodes' own map sessions.
    pub deleted_nodes: Vec<NodeId>,

    /// Whether the peer visibility must be computed at runtime, per node.
    ///
    /// Used for policy changes, where each node may have different peer
    /// visibility.
    pub requires_runtime_peer_computation: bool,

    /// The ping request to send to the node, when there is one.
    ///
    /// Used by the debug ping endpoint to verify node connectivity. A ping is
    /// always targeted to a specific node through [`Change::target_node`].
    pub ping_request: Option<PingRequest>,
}

impl Change {
    /// Folds another change into this one.
    ///
    /// Go's `Merge` (`change.go:74-131`): the flags are OR-ed together, the
    /// peer lists are concatenated, sorted and deduplicated, the patches are
    /// concatenated, the first origin node wins, the first ping request wins
    /// and two different reasons are joined with `"; "`.
    ///
    /// # Errors
    ///
    /// [`MergeError::DifferentTargetNode`] when the two changes are targeted
    /// at different nodes. Go panics there (`change.go:101-106`); the port
    /// answers an error, because a control server must not die on a
    /// programming error.
    pub fn merge(&self, other: &Change) -> Result<Change, MergeError> {
        let mut merged = self.clone();

        merged.include_self = self.include_self || other.include_self;
        merged.include_derp_map = self.include_derp_map || other.include_derp_map;
        merged.include_dns = self.include_dns || other.include_dns;
        merged.include_domain = self.include_domain || other.include_domain;
        merged.include_policy = self.include_policy || other.include_policy;
        merged.send_all_peers = self.send_all_peers || other.send_all_peers;
        merged.requires_runtime_peer_computation =
            self.requires_runtime_peer_computation || other.requires_runtime_peer_computation;

        merged.peers_changed = sorted_unique(concat(&self.peers_changed, &other.peers_changed));
        merged.peers_removed = sorted_unique(concat(&self.peers_removed, &other.peers_removed));
        merged.deleted_nodes = sorted_unique(concat(&self.deleted_nodes, &other.deleted_nodes));
        merged.peer_patches = concat(&self.peer_patches, &other.peer_patches);

        // The origin node is kept for self-update detection: if either change
        // has one, the merged change keeps it, so that the mapper can detect
        // self-updates and send the node its own changes.
        if merged.origin_node == NodeId(0) {
            merged.origin_node = other.origin_node;
        }

        // The target node is kept for targeted responses. Merging two changes
        // targeted at different nodes is not supported: the merged result has
        // only one target node, which would misroute the other target's
        // content.
        if merged.target_node != NodeId(0)
            && other.target_node != NodeId(0)
            && merged.target_node != other.target_node
        {
            return Err(MergeError::DifferentTargetNode {
                left: merged.target_node,
                right: other.target_node,
            });
        }

        if merged.target_node == NodeId(0) {
            merged.target_node = other.target_node;
        }

        // The first ping request wins.
        //
        // Foot-gun, kept as it is in Go: if two ping requests to the same
        // target merge in the same tick, only the first is emitted. The
        // client-side `isUniquePingRequest` check then suppresses the second
        // when it eventually arrives, and the caller waits out the full
        // ping timeout. Call sites must avoid issuing rapid successive pings
        // to one node within a single batcher tick.
        if merged.ping_request.is_none() {
            merged.ping_request.clone_from(&other.ping_request);
        }

        if !self.reason.is_empty() && !other.reason.is_empty() && self.reason != other.reason {
            merged.reason = format!("{}; {}", self.reason, other.reason);
        } else if !other.reason.is_empty() {
            merged.reason.clone_from(&other.reason);
        }

        Ok(merged)
    }

    /// Whether the change carries nothing.
    ///
    /// Go's `IsEmpty` (`change.go:133-147`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        if self.include_self || self.has_config_update() || self.send_all_peers {
            return false;
        }

        if self.requires_runtime_peer_computation {
            return false;
        }

        if self.ping_request.is_some() {
            return false;
        }

        !self.has_peer_changes() && self.peer_patches.is_empty()
    }

    /// Whether the change is a self update and nothing else.
    ///
    /// Go's `IsSelfOnly` (`change.go:149-159`).
    #[must_use]
    pub fn is_self_only(&self) -> bool {
        if self.target_node == NodeId(0) || !self.include_self {
            return false;
        }

        if self.send_all_peers || self.has_peer_changes() || !self.peer_patches.is_empty() {
            return false;
        }

        true
    }

    /// Whether the response should only be sent to [`Change::target_node`].
    ///
    /// Go's `IsTargetedToNode` (`change.go:162-164`).
    #[must_use]
    pub fn is_targeted_to_node(&self) -> bool {
        self.target_node != NodeId(0)
    }

    /// Whether the change is a full update.
    ///
    /// Go's `IsFull` (`change.go:167-170`).
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.send_all_peers
            && self.include_self
            && self.include_derp_map
            && self.include_dns
            && self.include_domain
            && self.include_policy
    }

    /// The kind of the change, as a bounded set of values for metrics.
    ///
    /// Go's `Type` (`change.go:175-210`): the categories are Prometheus
    /// labels, unlike [`Change::reason`], which is free-form text for
    /// logging. The port returns the same words; the name differs because
    /// `type` is a Rust keyword.
    #[must_use]
    pub fn change_type(&self) -> &'static str {
        // A suppressed update is a healthy outcome, not an unclassified one.
        if self.is_empty() {
            return "empty";
        }

        if self.is_full() {
            return "full";
        }

        if self.is_self_only() {
            return "self";
        }

        if self.requires_runtime_peer_computation {
            return "policy";
        }

        if !self.peer_patches.is_empty() && !self.has_peer_refresh() {
            return "patch";
        }

        if self.has_peer_changes() || self.send_all_peers {
            return "peers";
        }

        if self.has_config_update() {
            return "config";
        }

        if self.ping_request.is_some() {
            return "ping";
        }

        "unknown"
    }

    /// Whether the response should be sent to the node.
    ///
    /// Go's `ShouldSendToNode` (`change.go:226-233`): a targeted response
    /// reaches its target only.
    #[must_use]
    pub fn should_send_to_node(&self, node_id: NodeId) -> bool {
        // If targeted to a specific node, only send to that node.
        if self.target_node != NodeId(0) {
            return self.target_node == node_id;
        }

        true
    }

    /// Whether the change is a tailnet-wide policy recompute.
    ///
    /// Go's `IsBroadcastPolicyChange` (`change.go:291-293`). A recompute reads
    /// the current snapshot and always carries the node's own entry, so every
    /// such change is interchangeable and same-tick duplicates are redundant.
    /// [`Change::origin_node`] does not make one per-node: the render never
    /// reads it. A targeted recompute is per-node, so it is not one of these.
    #[must_use]
    pub fn is_broadcast_policy_change(&self) -> bool {
        self.requires_runtime_peer_computation && !self.is_targeted_to_node()
    }

    /// Whether the change only adds, refreshes or patches peers other than
    /// the node.
    ///
    /// Go's `isPeerDelta` (`change.go:323-334`), unexported there and exported
    /// here because the port's test uses it. [`coalesce_peer_deltas`] can fold
    /// such changes together.
    #[must_use]
    pub fn is_peer_delta(&self, node_id: NodeId) -> bool {
        if self.include_self
            || self.has_config_update()
            || self.send_all_peers
            || self.requires_runtime_peer_computation
        {
            return false;
        }

        if self.origin_node == node_id
            || self.ping_request.is_some()
            || !self.peers_removed.is_empty()
            || !self.deleted_nodes.is_empty()
        {
            return false;
        }

        !self.peers_changed.is_empty() || !self.peer_patches.is_empty()
    }

    /// Whether the change only announces deleted nodes.
    ///
    /// Go's `isDeletion` (`change.go:338-343`), unexported there and exported
    /// here because the port's test uses it. [`coalesce_peer_deltas`] can hoist
    /// and fold such changes.
    #[must_use]
    pub fn is_deletion(&self) -> bool {
        let mut rest = self.clone();
        rest.reason = String::new();
        rest.target_node = NodeId(0);
        rest.peers_removed = Vec::new();
        rest.deleted_nodes = Vec::new();

        !self.deleted_nodes.is_empty() && rest.is_empty() && rest.origin_node == NodeId(0)
    }

    /// Whether the change carries a configuration update.
    ///
    /// Go's `hasConfigUpdate` (`change.go:212-214`).
    #[must_use]
    fn has_config_update(&self) -> bool {
        self.include_derp_map || self.include_dns || self.include_domain || self.include_policy
    }

    /// Whether the change names peers that changed or went away.
    ///
    /// Go's `hasPeerChanges` (`change.go:216-218`).
    #[must_use]
    fn has_peer_changes(&self) -> bool {
        !self.peers_changed.is_empty()
            || !self.peers_removed.is_empty()
            || !self.deleted_nodes.is_empty()
    }

    /// Whether the change refreshes the peer list.
    ///
    /// Go's `hasPeerRefresh` (`change.go:220-222`).
    #[must_use]
    fn has_peer_refresh(&self) -> bool {
        !self.peers_changed.is_empty() || !self.peers_removed.is_empty() || self.send_all_peers
    }
}

/// Why two changes could not be merged.
///
/// Go panics in the one case the port reports (`change.go:101-106`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergeError {
    /// The two changes are targeted at different nodes.
    DifferentTargetNode {
        /// The target of the first change.
        left: NodeId,
        /// The target of the second change.
        right: NodeId,
    },
}

impl fmt::Display for MergeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DifferentTargetNode { left, right } => {
                write!(
                    f,
                    "cannot merge changes with different TargetNode: {left} != {right}"
                )
            }
        }
    }
}

impl std::error::Error for MergeError {}

/// Whether any of the changes is a full update.
///
/// Go's `HasFull` (`change.go:236-238`).
#[must_use]
pub fn has_full(changes: &[Change]) -> bool {
    changes.iter().any(Change::is_full)
}

/// What the node receives when a full update supersedes its changes.
///
/// Go's `CollapseToFull` (`change.go:246-256`): one [`full_update`], then a
/// ping-only [`ping_node`] for every ping request targeted at the node, in
/// order. A full renders the state at drain time, so it covers every state
/// change; a ping is a one-shot command the full cannot carry. An untargeted
/// ping is dropped: the ID in its URL is all that authenticates the answer, so
/// any node could answer for another.
#[must_use]
pub fn collapse_to_full(node_id: NodeId, changes: &[Change]) -> Vec<Change> {
    let mut out = vec![full_update()];

    for change in changes {
        if let Some(request) = &change.ping_request
            && change.target_node == node_id
        {
            out.push(ping_node(node_id, request.clone()));
        }
    }

    out
}

/// The broadcast changes and the targeted ones, apart.
///
/// Go's `SplitTargetedAndBroadcast` (`change.go:259-271`).
#[must_use]
pub fn split_targeted_and_broadcast(changes: &[Change]) -> (Vec<Change>, Vec<Change>) {
    let mut broadcast = Vec::new();
    let mut targeted = Vec::new();

    for change in changes {
        if change.is_targeted_to_node() {
            targeted.push(change.clone());
        } else {
            broadcast.push(change.clone());
        }
    }

    (broadcast, targeted)
}

/// The changes that should be sent to the node.
///
/// Go's `FilterForNode` (`change.go:274-284`).
#[must_use]
pub fn filter_for_node(node_id: NodeId, changes: &[Change]) -> Vec<Change> {
    changes
        .iter()
        .filter(|change| change.should_send_to_node(node_id))
        .cloned()
        .collect()
}

/// Keeps the first broadcast policy change of a tick and drops the rest.
///
/// Go's `DedupePolicyChanges` (`change.go:298-319`): each recompute rebuilds a
/// node's whole netmap from the same snapshot, so the repeats are wasted work.
/// The order and all the other changes are preserved.
#[must_use]
pub fn dedupe_policy_changes(changes: &[Change]) -> Vec<Change> {
    if changes.len() < 2 {
        return changes.to_vec();
    }

    let mut out = Vec::with_capacity(changes.len());
    let mut seen = false;

    for change in changes {
        if change.is_broadcast_policy_change() {
            if seen {
                continue;
            }

            seen = true;
        }

        out.push(change.clone());
    }

    out
}

/// Cuts the changes of one tick down to the few the node renders.
///
/// Go's `CoalescePeerDeltas` (`change.go:355-408`): a burst of joins or
/// deletes renders as a few map responses instead of one per change. Every
/// change renders from the live state after the drain:
///
/// - A deleted node can no longer render anywhere and its ID is never reused,
///   so all the deletions fold into one removal ahead of the tick.
/// - A peer in a run's changed peers is sent whole and is newer than any patch
///   queued for it, so each run of adjacent peer deltas folds into one change
///   and those patches are dropped. Runs never move across other changes,
///   which keeps the other removals and the policy recomputes in order.
#[must_use]
pub fn coalesce_peer_deltas(node_id: NodeId, changes: &[Change]) -> Vec<Change> {
    let mut out: Vec<Change> = Vec::with_capacity(changes.len());
    let mut deleted = Change {
        reason: "node removed".to_owned(),
        ..Change::default()
    };

    for change in changes {
        if change.is_deletion() {
            deleted
                .peers_removed
                .extend(change.peers_removed.iter().copied());
            deleted
                .deleted_nodes
                .extend(change.deleted_nodes.iter().copied());
        }
    }

    let mut changes = changes.to_vec();

    // A deletion always names at least one deleted node, so a non-empty list
    // of deleted nodes is Go's "the folded deletions are not nil"
    // (`change.go:367`).
    if !deleted.deleted_nodes.is_empty() {
        deleted.peers_removed = unique_node_ids(&deleted.peers_removed);
        deleted.deleted_nodes = unique_node_ids(&deleted.deleted_nodes);
        out.push(deleted);
        changes.retain(|change| !change.is_deletion());
    }

    let mut index = 0;
    while index < changes.len() {
        let mut end = index;
        while end < changes.len() && changes[end].is_peer_delta(node_id) {
            end += 1;
        }

        if end - index < 2 {
            out.push(changes[index].clone());
            index += 1;

            continue;
        }

        let mut merged = Change {
            reason: "coalesced peer changes".to_owned(),
            ..Change::default()
        };
        for change in &changes[index..end] {
            merged
                .peers_changed
                .extend(change.peers_changed.iter().copied());
        }

        merged.peers_changed = unique_node_ids(&merged.peers_changed);

        for change in &changes[index..end] {
            for patch in &change.peer_patches {
                let whole = NodeId::from(patch.node_id);
                if merged.peers_changed.binary_search(&whole).is_err() {
                    merged.peer_patches.push(patch.clone());
                }
            }
        }

        out.push(merged);
        index = end;
    }

    out
}

/// The sorted list of node ids, without the duplicates.
///
/// Go's `uniqueNodeIDs` (`change.go:410-418`), unexported there and exported
/// here because the port's test uses it. Go sorts the caller's slice in
/// place; the port copies it, so the list the caller holds is left alone.
#[must_use]
pub fn unique_node_ids(ids: &[NodeId]) -> Vec<NodeId> {
    sorted_unique(ids.to_vec())
}

/// How much a list of changes holds: the changes themselves, and the peers
/// and the patches they carry.
///
/// Go's `changesSize` (`hscontrol/mapper/node_conn.go:429-438`). Go keeps it
/// in the mapper; the port keeps it here, because it is a pure function over
/// a list of changes and belongs with the type it measures.
#[must_use]
pub fn changes_size(changes: &[Change]) -> usize {
    let mut size = changes.len();

    for change in changes {
        size += change.peers_changed.len() + change.peers_removed.len() + change.peer_patches.len();
    }

    size
}

// The constructors. Go's are at `change.go:422-689`.

/// A full update.
///
/// Go's `FullUpdate` (`change.go:422-432`).
#[must_use]
pub fn full_update() -> Change {
    Change {
        reason: "full update".to_owned(),
        include_self: true,
        include_derp_map: true,
        include_dns: true,
        include_domain: true,
        include_policy: true,
        send_all_peers: true,
        ..Change::default()
    }
}

/// A full update targeted at a node.
///
/// Go's `FullSelf` (`change.go:435-446`).
#[must_use]
pub fn full_self(node_id: NodeId) -> Change {
    Change {
        reason: "full self update".to_owned(),
        target_node: node_id,
        include_self: true,
        include_derp_map: true,
        include_dns: true,
        include_domain: true,
        include_policy: true,
        send_all_peers: true,
        ..Change::default()
    }
}

/// Sends a node its own entry and the DNS config derived from it (the
/// `NextDNS` profile and the device metadata).
///
/// Go's `SelfUpdate` (`change.go:450-457`).
#[must_use]
pub fn self_update(node_id: NodeId) -> Change {
    Change {
        reason: "self update".to_owned(),
        target_node: node_id,
        include_self: true,
        include_dns: true,
        ..Change::default()
    }
}

/// A policy update.
///
/// Go's `PolicyOnly` (`change.go:459-464`).
#[must_use]
pub fn policy_only() -> Change {
    Change {
        reason: "policy update".to_owned(),
        include_policy: true,
        ..Change::default()
    }
}

/// A policy update and the peers that changed.
///
/// Go's `PolicyAndPeers` (`change.go:466-472`).
#[must_use]
pub fn policy_and_peers(changed_peers: Vec<NodeId>) -> Change {
    Change {
        reason: "policy and peers update".to_owned(),
        include_policy: true,
        peers_changed: changed_peers,
        ..Change::default()
    }
}

/// The peers that changed.
///
/// Go's `PeersChanged` (`change.go:474-479`).
#[must_use]
pub fn peers_changed(reason: &str, peer_ids: Vec<NodeId>) -> Change {
    Change {
        reason: reason.to_owned(),
        peers_changed: peer_ids,
        ..Change::default()
    }
}

/// The peers that went away.
///
/// Go's `PeersRemoved` (`change.go:481-486`).
#[must_use]
pub fn peers_removed(peer_ids: Vec<NodeId>) -> Change {
    Change {
        reason: "peers removed".to_owned(),
        peers_removed: peer_ids,
        ..Change::default()
    }
}

/// The patches for the peers that changed.
///
/// Go's `PeerPatched` (`change.go:488-493`).
#[must_use]
pub fn peer_patched(reason: &str, patches: Vec<PeerChange>) -> Change {
    Change {
        reason: reason.to_owned(),
        peer_patches: patches,
        ..Change::default()
    }
}

/// A DERP map update.
///
/// Go's `DERPMap` (`change.go:495-500`).
#[must_use]
pub fn derp_map() -> Change {
    Change {
        reason: "DERP map update".to_owned(),
        include_derp_map: true,
        ..Change::default()
    }
}

/// A policy change.
///
/// Go's `PolicyChange` (`change.go:504-510`). A policy change requires the
/// runtime peer visibility computation,
/// [`Change::requires_runtime_peer_computation`].
#[must_use]
pub fn policy_change() -> Change {
    Change {
        reason: "policy change".to_owned(),
        include_policy: true,
        requires_runtime_peer_computation: true,
        ..Change::default()
    }
}

/// A DNS configuration update.
///
/// Go's `DNSConfig` (`change.go:513-518`).
#[must_use]
pub fn dns_config() -> Change {
    Change {
        reason: "DNS config update".to_owned(),
        include_dns: true,
        ..Change::default()
    }
}

/// The patch for a node that came online.
///
/// Go's `NodeOnline` (`change.go:521-531`).
#[must_use]
pub fn node_online(node_id: NodeId) -> Change {
    Change {
        reason: "node online".to_owned(),
        peer_patches: vec![PeerChange {
            node_id: node_id.into(),
            online: Some(true),
            ..PeerChange::default()
        }],
        ..Change::default()
    }
}

/// The patch for a node that went offline.
///
/// Go's `NodeOffline` (`change.go:536-547`). As on Tailscale `SaaS` it says
/// when, so peers need no full map to show it. `SaaS` sends a coarser time; the
/// exact one here is deliberate.
#[must_use]
pub fn node_offline(node_id: NodeId, last_seen: DateTime<FixedOffset>) -> Change {
    Change {
        reason: "node offline".to_owned(),
        peer_patches: vec![PeerChange {
            node_id: node_id.into(),
            online: Some(false),
            last_seen: wire_time(last_seen),
            ..PeerChange::default()
        }],
        ..Change::default()
    }
}

/// The patch for a node's key expiry.
///
/// Go's `KeyExpiry` (`change.go:550-560`). The expiry is optional, as Go's
/// pointer is: without one the patch says nothing about the expiry.
#[must_use]
pub fn key_expiry(node_id: NodeId, expiry: Option<DateTime<FixedOffset>>) -> Change {
    Change {
        reason: "key expiry".to_owned(),
        peer_patches: vec![PeerChange {
            node_id: node_id.into(),
            key_expiry: expiry.and_then(wire_time),
            ..PeerChange::default()
        }],
        ..Change::default()
    }
}

/// The change for a node that was added or updated.
///
/// Go's `NodeAdded` (`change.go:566-571`). [`Change::origin_node`] is set, so
/// that the mapper can detect the self-update.
#[must_use]
pub fn node_added(id: NodeId) -> Change {
    let mut change = peers_changed("node added", vec![id]);
    change.origin_node = id;

    change
}

/// The changes for a deleted node: the teardown of its own sessions, which
/// reaches no other node, and its removal from each of the peers.
///
/// Go's `NodeRemoved` (`change.go:577-595`). Each change names the node in
/// [`Change::deleted_nodes`], so that a peer's tick folds it with the tick's
/// other deletions; see [`coalesce_peer_deltas`].
#[must_use]
pub fn node_removed(id: NodeId, peers: Vec<NodeId>) -> Vec<Change> {
    let mut out = Vec::with_capacity(1 + peers.len());
    out.push(Change {
        reason: "node removed".to_owned(),
        target_node: id,
        deleted_nodes: vec![id],
        ..Change::default()
    });

    for peer in peers {
        out.push(Change {
            reason: "node removed".to_owned(),
            target_node: peer,
            peers_removed: vec![id],
            deleted_nodes: vec![id],
            ..Change::default()
        });
    }

    out
}

/// The change for a node whose key expiry changed.
///
/// Go's `KeyExpiryFor` (`change.go:599-604`). [`Change::origin_node`] is set,
/// so that the mapper can detect the self-update.
#[must_use]
pub fn key_expiry_for(id: NodeId, expiry: DateTime<FixedOffset>) -> Change {
    let mut change = key_expiry(id, Some(expiry));
    change.origin_node = id;

    change
}

/// The change for a node that reported new endpoints or a new DERP region.
///
/// Go's `EndpointOrDERPUpdate` (`change.go:610-612`). It has no
/// [`Change::origin_node`]: the node already knows what it reported, so, as on
/// Tailscale `SaaS`, only its peers are sent the patch.
#[must_use]
pub fn endpoint_or_derp_update(patch: PeerChange) -> Change {
    peer_patched("endpoint/DERP update", vec![patch])
}

/// The change for a node that logged in again: its node key (and possibly its
/// disco key, its key expiry or its endpoints) changed, but nothing
/// structural did.
///
/// Go's `NodeKeyRotated` (`change.go:624-652`). The peers only need those
/// changed fields, so it is sent as the minimal incremental peer patch rather
/// than re-advertising the whole node: the smallest update that conveys the
/// rotation, and the least disruptive for the peers reconciling it.
///
/// The key expiry is an argument, not read from the node: the port's node
/// view ([`control_rs::NodeView`]) has no expiry field, and Go's zero time
/// does not reach the wire, so an expiry that is disabled is `None`.
///
/// The node key is sent as it is. Go writes it with `omitzero`, which drops
/// the zero key; the port's peer change cannot tell a zero key from a
/// missing one, and a node always has a key.
///
/// Use it only when nothing else the peers read changed: a peer change has no
/// field for the hostinfo or for the node's expired flag, which only control
/// can clear, and only by sending the whole node.
#[must_use]
pub fn node_key_rotated(
    node: &control_rs::NodeView,
    key_expiry: Option<DateTime<FixedOffset>>,
) -> Change {
    // The expiry is sent in UTC, as the original's node view does: the stored
    // zone depends on the database, and a year 9999 expiry in a zone east of
    // UTC is already in the year 10000, which Go's `encoding/json` refuses.
    let expiry = key_expiry.and_then(wire_utc_time);

    // The peers get an expired node without its endpoints.
    let endpoints = if node.expired {
        None
    } else {
        Some(node.endpoints.clone())
    };

    let mut change = peer_patched(
        "node key rotated (relogin)",
        vec![PeerChange {
            node_id: node.id.into(),
            key: Some(node.key),
            disco_key: node.disco_key,
            key_expiry: expiry,
            endpoints,
            ..PeerChange::default()
        }],
    );
    change.origin_node = node.id;

    change
}

/// The change for a user that was added or updated.
///
/// Go's `UserAdded` (`change.go:656-661`). A full update is sent to refresh
/// the user profiles on all the nodes.
#[must_use]
pub fn user_added() -> Change {
    Change {
        reason: "user added".to_owned(),
        ..full_update()
    }
}

/// The change for a user that was removed.
///
/// Go's `UserRemoved` (`change.go:665-670`). A full update is sent to refresh
/// the user profiles on all the nodes.
#[must_use]
pub fn user_removed() -> Change {
    Change {
        reason: "user removed".to_owned(),
        ..full_update()
    }
}

/// The change that sends a ping request to a node.
///
/// Go's `PingNode` (`change.go:675-681`). The node responds to the ping
/// request's URL to prove its connectivity.
#[must_use]
pub fn ping_node(node_id: NodeId, request: PingRequest) -> Change {
    Change {
        reason: "ping node".to_owned(),
        target_node: node_id,
        ping_request: Some(request),
        ..Change::default()
    }
}

/// The change for when the DNS extra records change.
///
/// Go's `ExtraRecords` (`change.go:684-689`).
#[must_use]
pub fn extra_records() -> Change {
    Change {
        reason: "extra records update".to_owned(),
        ..dns_config()
    }
}

/// The concatenation of two lists, as Go's `slices.Concat` builds it.
fn concat<T: Clone>(left: &[T], right: &[T]) -> Vec<T> {
    left.iter().chain(right.iter()).cloned().collect()
}

/// The sorted list, without the duplicates.
fn sorted_unique(mut ids: Vec<NodeId>) -> Vec<NodeId> {
    ids.sort_unstable();
    ids.dedup();

    ids
}

/// The text of a time on the wire, or nothing when it is Go's zero time.
///
/// Go writes a `*time.Time` with `json:",omitzero"`, which drops a pointer to
/// the zero time, so the port drops it as well. A time in UTC is written with
/// the `Z` Go writes, a time in another zone with its offset.
fn wire_time(time: DateTime<FixedOffset>) -> Option<String> {
    if is_go_zero_time(&time) {
        return None;
    }

    if time.offset().local_minus_utc() == 0 {
        return Some(control_rs::time::go_utc(time.with_timezone(&Utc)));
    }

    Some(control_rs::time::go_local(time))
}

/// The text of a time on the wire in UTC, or nothing when it is Go's zero
/// time.
///
/// Go's `time.Time.MarshalJSON` writes the time in the zone it holds, and
/// `omitzero` drops the zero time.
fn wire_utc_time(time: DateTime<FixedOffset>) -> Option<String> {
    if is_go_zero_time(&time) {
        return None;
    }

    Some(control_rs::time::go_utc(time.with_timezone(&Utc)))
}

/// Whether the time is Go's zero time, `0001-01-01T00:00:00Z`.
fn is_go_zero_time(time: &DateTime<FixedOffset>) -> bool {
    // The year 1 is inside `chrono`'s range, so the zero time needs no
    // special case; the fallback would be a bug in `chrono`, not in the port.
    let zero = chrono::NaiveDate::from_ymd_opt(1, 1, 1).unwrap_or(chrono::NaiveDate::MIN);

    time.naive_utc() == zero.and_time(chrono::NaiveTime::MIN)
}
