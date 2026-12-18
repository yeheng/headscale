//! The policy manager: `PolicyManager` (`policy.go`), the stateful owner of one
//! policy in force.
//!
//! Where [`crate::policy::compile`] answers one policy in one function call,
//! the manager keeps the policy, its users and its nodes, compiles them
//! together, gates the work and the cache clearing on content hashes, and
//! answers the questions the rest of the server asks: the packet filter and
//! matchers of a node, its SSH policy and SSH check period, the tag and route
//! authorization maps, the via-route result of a viewer/peer pair, the node
//! attributes and their changed-node buffer, and the peer map.
//!
//! # What is ported
//!
//! - `NewPolicyManager`, `SetPolicy`, `PreparePolicy`, `PolicyInForce`,
//!   `InstallPolicy` and `RestorePolicy`, including the `validateUserReferences`
//!   refusal of an ambiguous `user@` token on a policy write, the boot
//!   warn-and-continue on an ambiguous reference, and the `RunTests`/
//!   `RunSSHTests` boot warnings.
//! - `RunTests`, `RunSSHTests`, `evaluateTests` and `evaluateSSHTests`: the
//!   policy's own `tests` and `sshTests` blocks evaluated against the live
//!   compiled filter and against a fresh compile of a written policy, with a
//!   failing write refused before the live state is touched and both failure
//!   classes aggregated in Go's `multierr` wording.
//! - `AmbiguousUsers`, `Filter`, `FilterForNode`, `MatchersForNode`,
//!   `BuildPeerMap`, `NodeNeedsPeerRecompute`, `NodeIsViaTarget`,
//!   `DERPMap`, `Version` and `DebugString`.
//! - `SetUsers` and `SetNodes` with their rollback on a failed recompile, the
//!   cache invalidation rules (`invalidateAutogroupSelfCache` and
//!   `invalidateGlobalPolicyCache`), `NodesGeneration`, `equalUsers` and
//!   `nodesHavePolicyAffectingChanges`.
//! - `SSHPolicy`, its per-node cache and shared compiled rules, and
//!   `SSHCheckParams` with `sshNodesShareUser`, `sshRuleAllowsUser` and
//!   `checkPeriodFromRule`.
//! - `NodeCanHaveTag`, `UserCanHaveTag`, `TagOwnedByTags`, `TagsOwnedByTags`,
//!   `PolicyTags`, `TagExists`, `UndefinedTag` and `NodeCanApproveRoute`.
//! - `SetRouterSession` and `ViaRoutesForPeer`, the three-pass via-grant
//!   resolution (match, primary election and regular-overlap passes) and the
//!   `isPreferredViaPrimary`, `grantReachesInternet` and
//!   `prefixesReachInternet` helpers.
//! - `NodeCapMap`, `NodeCapMaps`, `NodeCapMapsForPeers`,
//!   `NodesWithChangedCapMap` and `refreshNodeAttrsLocked`, the append-only
//!   changed-node buffer and the fast-path gate that skips the nodeAttrs
//!   compile while the policy has never used it.
//! - `warnMalformedNextDNSAttrs` and `malformedNextDNSAttrs`.
//!
//! `myNodeCapMap` is not a symbol of the original: the self view's
//! `maps.Copy(capMap, selfPolicyCaps)` lives in [`crate::policy::node_attrs`]
//! as [`crate::policy::node_attrs::my_node_cap_map`] /
//! [`crate::policy::node_attrs::apply_self_policy_caps`].
//!
//! # What is not ported
//!
//! - `DebugString` is byte-for-byte different from the original: Go marshals
//!   the parsed policy and filter with `json.MarshalIndent` and prints its maps
//!   in Go's randomized iteration order, while this port has no JSON encoder
//!   for the policy and prints deterministic debug forms. Nothing in a capture
//!   compares it; the manager fixture does not dump it either.
//! - `deephash`: change detection uses SHA-256 over deterministic encodings of
//!   the same data Go hashes. The policy model cannot carry every nil-versus-
//!   empty distinction of Go's parsed struct (for example an absent `groups`
//!   map and an explicit `{}` both decode to an empty list here), so two
//!   policies that differ only in such a spelling hash the same where Go's
//!   `deephash` would report a change. The fields that select a compile path
//!   (`acls`, `grants`) do keep their presence, and the compiled filter, tag
//!   and auto-approver maps, exit set and policy content cover the change
//!   gates the manager promises.
//! - A node's `user_id` is the port's one model of the original's `UserID`
//!   foreign key and its hydrated `User` association. The original can hold a
//!   non-tagged node whose `User()` is nil; this port treats an untagged
//!   `Some(user_id)` as having user identity. For every node the manager was
//!   given through `SetNodes`, and for every node of the fixtures, the two
//!   agree; an unhydrated node handed to the manager directly is the residual
//!   gap (`TestSSHCheckParamsUnhydratedUserNoPanic` only asserts the absence of
//!   a panic).
//! - The original's per-node caches are `xsync.Map`s that readers fill while
//!   holding only the read lock and the SSH rules carry their own mutex. This
//!   port guards the whole state with one `Mutex`, so a reader that fills a
//!   cache takes the write lock. Observable results are the same; concurrent
//!   readers serialize.
//!
//! # The oracle
//!
//! `rust/harness/goread/cmd/huscan -manager` runs the original's own
//! `PolicyManager` through the step script of every fixture in
//! `tests/fixtures/policy-manager/` and dumps each step's answer;
//! `rust/state-rs/tests/policy_manager.rs` runs the same script through this
//! module and compares the dumps byte for byte. Acceptance errors are compared
//! as errors only, because the original's sentences are not reproduced.
//!
//! The unit tests in this module port the original's manager tests whose
//! behaviour the fixture format cannot express (rollback after a failed
//! recompile, cache-hit and cache-invalidation observations, concurrent
//! access, the changed-CapMap buffer and the malformed-nextdns helper).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use tailcfg_rs::{DERPMap, RawMessage, SSHPolicy};

use crate::policy::compile::{
    CompiledPolicy, FilterRule, Node, User, grant_app_part, grant_has_via, is_exit_route,
    matching_users, resolve_alias, resolve_via_destinations,
};
use crate::policy::ipset::{IpSet, IpSetBuilder, the_internet};
use crate::policy::matcher::Match;
use crate::policy::node_attrs::{NodeCapMap, compile_node_attrs};
use crate::policy::owners::Owners;
use crate::policy::ssh::{
    CompiledSshRule, check_period_from_rule, compile_ssh_rules, contains_localpart,
    contains_nonroot, contains_root, normal_users, resolve_localparts, ssh_policy_for_node,
};
use crate::policy::sshtest;
use crate::policy::test;
use crate::policy::report::Failure;
use crate::policy::types::{
    Alias, Grant, Owner, Policy, Prefix, Ssh, SshAction, Username,
};
use crate::policy::validate;

/// `ErrPolicyEmpty`: `SetPolicy` refuses a zero-length policy text.
pub const ERR_POLICY_EMPTY: &str = "policy is empty, use \"{}\" to allow all";

/// `NextDNSAttrPrefix` (`types.go:127`).
const NEXTDNS_ATTR_PREFIX: &str = "nextdns:";

/// `NextDNSAttrNoInfo` (`types.go:128`): the one `nextdns:` attr without a
/// profile.
const NEXTDNS_ATTR_NO_INFO: &str = "nextdns:no-device-info";

/// `routerSession`: where a router's control session began, for the via
/// election. `None` from the callback marks the router unavailable. The
/// callback runs with the manager's lock held and must remain a lock-free
/// snapshot read, as the original's comment requires.
pub type RouterSession = Box<dyn Fn(i64) -> Option<DateTime<Utc>> + Send + Sync>;

/// `types.ViaRouteResult` (`types/node.go:71`): what
/// [`PolicyManager::via_routes_for_peer`] computes for one viewer/peer pair.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ViaRouteResult {
    /// Routes the viewer reaches through this peer's via tag.
    pub include: Vec<Prefix>,
    /// Routes the peer advertises that a via grant forbids steering through
    /// it.
    pub exclude: Vec<Prefix>,
    /// Routes whose primary election defers to the global HA election.
    pub use_primary: Vec<Prefix>,
}

/// `PreparedPolicy`: a policy that passed every check of a write, ready for
/// [`PolicyManager::install_policy`]. `policy: None` is "no policy", which
/// `prepare_policy` never returns because `set_policy` refuses empty input;
/// it is representable so `policy_in_force` can hand one back.
#[derive(Clone, Debug)]
pub struct PreparedPolicy {
    policy: Option<Policy>,
}

/// The manager's guarded state.
struct State {
    policy: Option<Policy>,
    users: Vec<User>,
    nodes: Vec<Node>,
    nodes_by_id: BTreeMap<i64, Node>,
    compiled: CompiledPolicy,
    owners: Owners,
    filter_hash: Option<[u8; 32]>,
    tag_owner_hash: Option<[u8; 32]>,
    auto_approve_hash: Option<[u8; 32]>,
    exit_set_hash: Option<[u8; 32]>,
    ssh_policy_map: BTreeMap<i64, SSHPolicy>,
    ssh_rules: Option<Vec<CompiledSshRule>>,
    filter_rules_map: BTreeMap<i64, Vec<FilterRule>>,
    matchers_for_node_map: BTreeMap<i64, Vec<Match>>,
    node_attrs_map: BTreeMap<i64, NodeCapMap>,
    node_attrs_hashes: BTreeMap<i64, [u8; 32]>,
    node_attrs_changed: Vec<i64>,
    nodes_gen: u64,
    router_session: Option<RouterSession>,
}

/// `PolicyManager`: one policy in force with its users, nodes and caches.
///
/// All methods take `&self`; the manager is `Send + Sync`. The lock is
/// poisoned only if a caller panics while holding it, and a poisoned lock is
/// recovered (the original holds no Rust lock that can poison).
pub struct PolicyManager {
    state: Mutex<State>,
}

impl PolicyManager {
    /// `NewPolicyManager`: decode, validate and compile `bytes` (empty is "no
    /// policy") against `users` and `nodes`.
    ///
    /// Ambiguous `user@` references are logged and tolerated at boot, as in
    /// the original. A failed `tests` or `sshTests` run is also logged and
    /// tolerated: a stale stored policy does not lock the server out of boot.
    ///
    /// # Errors
    ///
    /// A policy that does not parse or does not validate, with `parsing
    /// policy` as the original's context, or a failure compiling the policy's
    /// tag owners or node attributes.
    pub fn new(bytes: &[u8], users: Vec<User>, nodes: Vec<Node>) -> Result<Self, String> {
        let policy = unmarshal_policy(bytes).map_err(|error| format!("parsing policy: {error}"))?;

        if let Err(error) = validate_user_references(policy.as_ref(), &users) {
            tracing::error!(error = %error, "ambiguous policy users at boot");
        }

        let nodes_by_id = nodes_by_id(&nodes);
        let mut state = State {
            policy,
            users,
            nodes,
            nodes_by_id,
            compiled: CompiledPolicy::compile(&Policy::default(), &[], &[]),
            owners: Owners::default(),
            filter_hash: None,
            tag_owner_hash: None,
            auto_approve_hash: None,
            exit_set_hash: None,
            ssh_policy_map: BTreeMap::new(),
            ssh_rules: None,
            filter_rules_map: BTreeMap::new(),
            matchers_for_node_map: BTreeMap::new(),
            node_attrs_map: BTreeMap::new(),
            node_attrs_hashes: BTreeMap::new(),
            node_attrs_changed: Vec::new(),
            nodes_gen: 0,
            router_session: None,
        };

        update_locked(&mut state)?;

        warn_malformed_next_dns_attrs(state.policy.as_ref());

        let manager = Self {
            state: Mutex::new(state),
        };

        // Boot path: log a warning if the stored policy's tests would fail
        // against the current users and nodes, but keep the server running.
        // A stale stored policy (e.g. referencing a user that was deleted
        // while the server was offline) should not block boot; the operator
        // finds out via logs and re-runs the write boundary when ready.
        if let Err(error) = manager.run_tests() {
            tracing::warn!(
                error = %error,
                "policy tests failed at boot; server starting anyway, fix the policy and reload"
            );
        }

        if let Err(error) = manager.run_ssh_tests() {
            tracing::warn!(
                error = %error,
                "policy sshTests failed at boot; server starting anyway, fix the policy and reload"
            );
        }

        Ok(manager)
    }

    /// `PolicyManager.RunTests`: evaluate the live policy's `tests` block
    /// against the live compiled filter, wrapping a failure in `test(s)
    /// failed:\n<breakdown>`.
    ///
    /// # Errors
    ///
    /// The rendered failure breakdown when any assertion fails or an entry
    /// cannot be evaluated.
    pub fn run_tests(&self) -> Result<(), String> {
        self.run_tests_failure()
            .map_or(Ok(()), |failure| Err(failure.to_string()))
    }

    /// [`PolicyManager::run_tests`] as the original's error tree.
    pub(crate) fn run_tests_failure(&self) -> Option<Failure> {
        let state = self.lock();

        let policy = state.policy.as_ref()?;

        if policy.tests.is_empty() {
            return None;
        }

        test::run_policy_tests(
            policy,
            state.compiled.filter(),
            &state.users,
            &state.nodes,
        )
        .failure()
    }

    /// `PolicyManager.RunSSHTests`: evaluate the live policy's `sshTests`
    /// block against the live users and nodes, wrapping a failure in `test(s)
    /// failed:\n<breakdown>`.
    ///
    /// # Errors
    ///
    /// The rendered failure breakdown when any assertion fails or an entry
    /// cannot be evaluated.
    pub fn run_ssh_tests(&self) -> Result<(), String> {
        self.run_ssh_tests_failure()
            .map_or(Ok(()), |failure| Err(failure.to_string()))
    }

    /// [`PolicyManager::run_ssh_tests`] as the original's error tree.
    pub(crate) fn run_ssh_tests_failure(&self) -> Option<Failure> {
        let state = self.lock();

        let policy = state.policy.as_ref()?;

        if policy.ssh_tests.is_empty() {
            return None;
        }

        sshtest::run_ssh_policy_tests(policy, &state.users, &state.nodes).failure()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `PolicyManager.AmbiguousUsers`: every user token of the policy in force
    /// that more than one user matches, sorted and deduplicated.
    #[must_use]
    pub fn ambiguous_users(&self) -> Vec<String> {
        let state = self.lock();

        let Some(policy) = state.policy.as_ref() else {
            return Vec::new();
        };

        let mut tokens: Vec<String> = walk_usernames(policy)
            .into_iter()
            .filter(|username| matching_users(&state.users, username.as_str()).len() >= 2)
            .map(|username| username.as_str().to_owned())
            .collect();

        tokens.sort();
        tokens.dedup();

        tokens
    }

    /// `PolicyManager.SetPolicy`: decode, validate, run the policy's
    /// `tests`/`sshTests` and install `bytes`.
    ///
    /// Ambiguous user references refuse the write before the lock is taken,
    /// as in the original. The two test blocks evaluate against a sandbox
    /// compiled from the new policy and the current users and nodes, also
    /// before the write lock: a failure refuses the write without touching
    /// the live policy, and both failure classes are aggregated in Go's
    /// `multierr` wording. The return value is whether a change was reported.
    ///
    /// # Errors
    ///
    /// [`ERR_POLICY_EMPTY`] for empty bytes, `parsing policy: ...` for a
    /// decode or validation failure, `validating policy user references: ...`
    /// for an ambiguous user token, the `test(s) failed:\n...` breakdown for a
    /// failed test (two failures joined as `multiple errors:\n\t...`), or the
    /// compile error (the previous policy stays in force when the recompile
    /// fails).
    pub fn set_policy(&self, bytes: &[u8]) -> Result<bool, String> {
        self.set_policy_failure(bytes)
            .map_err(|failure| failure.to_string())
    }

    /// [`PolicyManager::set_policy`] as the original's error tree: each step
    /// a `contextError`, the two test blocks aggregated by `multierr.New`, for
    /// [`crate::policy::report::explain`].
    ///
    /// # Errors
    ///
    /// [`Failure`].
    pub fn set_policy_failure(&self, bytes: &[u8]) -> Result<bool, Failure> {
        if bytes.is_empty() {
            return Err(Failure::Empty);
        }

        let policy = unmarshal_policy_failure(bytes)
            .map_err(|failure| Failure::context("parsing policy", failure, true))?;

        let (users, nodes) = {
            let state = self.lock();

            (state.users.clone(), state.nodes.clone())
        };

        validate_user_references_failure(policy.as_ref(), &users)
            .map(|failure| {
                Failure::context("validating policy user references", failure, true)
            })
            .map_or(Ok(()), Err)?;

        // SetPolicy is the user-write boundary: the tests run against a
        // sandbox before the lock, as in the original.
        aggregate_test_failures(
            test::evaluate_tests_failure(policy.as_ref(), &users, &nodes),
            sshtest::evaluate_ssh_tests_failure(policy.as_ref(), &users, &nodes),
        )?;

        let mut state = self.lock();
        let prev = std::mem::replace(&mut state.policy, policy);

        let changed = match update_locked(&mut state) {
            Ok(changed) => changed,
            Err(error) => {
                state.policy = prev;

                return Err(Failure::plain(error));
            }
        };

        if changed {
            warn_malformed_next_dns_attrs(state.policy.as_ref());
        }

        Ok(changed)
    }

    /// `PreparePolicy`: run every check of a policy write of `bytes` against
    /// `users` and `nodes` on a throwaway manager (including compiling the SSH
    /// rules when there is a node), and keep the parsed policy so an install
    /// need not run them again.
    ///
    /// # Errors
    ///
    /// `creating policy manager: ...` when the throwaway manager cannot be
    /// built, the `set_policy` error as-is, or `verifying SSH rules: ...` when
    /// the SSH rules do not compile.
    pub fn prepare_policy(
        bytes: &[u8],
        users: &[User],
        nodes: &[Node],
    ) -> Result<PreparedPolicy, String> {
        Self::prepare_policy_failure(bytes, users, nodes)
            .map_err(|failure| failure.to_string())
    }

    /// [`PolicyManager::prepare_policy`] as the original's error tree.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    pub fn prepare_policy_failure(
        bytes: &[u8],
        users: &[User],
        nodes: &[Node],
    ) -> Result<PreparedPolicy, Failure> {
        let manager = Self::new(&[], users.to_vec(), nodes.to_vec()).map_err(|error| {
            Failure::wrapped(format!("creating policy manager: {error}"), Failure::plain(error))
        })?;

        manager.set_policy_failure(bytes)?;

        if let Some(first) = nodes.first() {
            manager
                .ssh_policy("", first)
                .map_err(|error| Failure::wrap("verifying SSH rules", Failure::plain(error)))?;
        }

        Ok(manager.policy_in_force())
    }

    /// `PolicyManager.PolicyInForce`: the policy in force as a prepared policy
    /// for [`PolicyManager::restore_policy`].
    #[must_use]
    pub fn policy_in_force(&self) -> PreparedPolicy {
        let state = self.lock();

        PreparedPolicy {
            policy: state.policy.clone(),
        }
    }

    /// `PolicyManager.InstallPolicy`: put `prepared` in force. Its tests ran in
    /// [`PolicyManager::prepare_policy`]; only the user-reference check that
    /// depends on the current users runs again.
    ///
    /// # Errors
    ///
    /// `validating policy user references: ...` for an ambiguous token against
    /// the current users, or the compile error (the previous policy stays in
    /// force).
    pub fn install_policy(&self, prepared: &PreparedPolicy) -> Result<bool, String> {
        let mut state = self.lock();

        validate_user_references(prepared.policy.as_ref(), &state.users)
            .map_err(|error| format!("validating policy user references: {error}"))?;

        let changed = swap_locked(&mut state, prepared.policy.clone())?;

        if changed {
            warn_malformed_next_dns_attrs(state.policy.as_ref());
        }

        Ok(changed)
    }

    /// `PolicyManager.RestorePolicy`: put back what
    /// [`PolicyManager::policy_in_force`] returned, checking nothing. It
    /// recompiles as every user and node change does.
    ///
    /// # Errors
    ///
    /// The compile error, leaving the previous policy in force.
    pub fn restore_policy(&self, prepared: &PreparedPolicy) -> Result<bool, String> {
        let mut state = self.lock();

        swap_locked(&mut state, prepared.policy.clone())
    }

    /// `PolicyManager.DERPMap`: the policy's custom DERP map, `None` without
    /// one.
    #[must_use]
    pub fn derp_map(&self) -> Option<DERPMap> {
        let state = self.lock();

        state
            .policy
            .as_ref()
            .and_then(|policy| policy.derp_map.clone())
    }

    /// `PolicyManager.Filter`: the global filter rules and their matchers.
    #[must_use]
    pub fn filter(&self) -> (Vec<FilterRule>, Vec<Match>) {
        let state = self.lock();

        (
            state.compiled.filter().to_vec(),
            state.compiled.matchers().to_vec(),
        )
    }

    /// `PolicyManager.BuildPeerMap`: for each node ID, the peers it lists,
    /// built over the `nodes` argument rather than the manager's own list, as
    /// the original allows.
    #[must_use]
    pub fn build_peer_map(&self, nodes: &[Node]) -> BTreeMap<i64, Vec<i64>> {
        let state = self.lock();

        state.compiled.build_peer_map_for(nodes)
    }

    /// `PolicyManager.FilterForNode`: the packet filter rules for `node`,
    /// reduced to what reaches it. Results are cached for a node that has not
    /// changed since the manager's copy was stored.
    #[must_use]
    pub fn filter_for_node(&self, node: &Node) -> Vec<FilterRule> {
        let mut state = self.lock();

        if let Some(rules) = state.filter_rules_map.get(&node.id) {
            return rules.clone();
        }

        let rules = state.compiled.filter_for_node(node);

        if cacheable_locked(&state, node) {
            state.filter_rules_map.insert(node.id, rules.clone());
        }

        rules
    }

    /// `PolicyManager.MatchersForNode`: the global matchers, plus for a policy
    /// with per-node grants the self and via matchers `node` adds. Results are
    /// cached on the slow path for a node that has not changed since the
    /// manager's copy was stored.
    #[must_use]
    pub fn matchers_for_node(&self, node: &Node) -> Vec<Match> {
        let mut state = self.lock();

        if !state.compiled.needs_per_node_filter() {
            return state.compiled.matchers().to_vec();
        }

        if let Some(matchers) = state.matchers_for_node_map.get(&node.id) {
            return matchers.clone();
        }

        let matchers = state.compiled.matchers_for_node(node);

        if cacheable_locked(&state, node) {
            state
                .matchers_for_node_map
                .insert(node.id, matchers.clone());
        }

        matchers
    }

    /// `PolicyManager.SetUsers`: replace the user list and recompile when it
    /// changed. Returns `(policy_changed, peers_changed)`; both are `false`
    /// for an unchanged list, and `peers_changed` is `true` whenever the list
    /// moved.
    ///
    /// # Errors
    ///
    /// The recompile error, in which case the previous user list — which the
    /// manager is still compiled from — stays stored, so a retry recompiles.
    pub fn set_users(&self, users: Vec<User>) -> Result<(bool, bool), String> {
        let mut state = self.lock();

        if equal_users(&state.users, &users) {
            return Ok((false, false));
        }

        let prev = std::mem::replace(&mut state.users, users);
        let had_per_node_filter = state.compiled.needs_per_node_filter();

        // SSH policies and autogroup:self sources resolve users by name, and
        // the self sources are outside the filter hash, so update_locked can
        // report no change while per-node results moved.
        state.ssh_policy_map.clear();
        state.ssh_rules = None;
        state.filter_rules_map.clear();
        state.matchers_for_node_map.clear();

        let mut policy_changed = match update_locked(&mut state) {
            Ok(changed) => changed,
            Err(error) => {
                state.users = prev;

                return Err(error);
            }
        };

        if let Err(error) = validate_user_references(state.policy.as_ref(), &state.users) {
            tracing::error!(error = %error, "ambiguous policy users after updating users");
        }

        // SSH rules and per-node filters embed user identity outside the
        // filter hash, so a user change needs a client refresh even when the
        // hash did not move.
        let needs_refresh = had_per_node_filter
            || state.compiled.needs_per_node_filter()
            || state
                .policy
                .as_ref()
                .is_some_and(|policy| !policy.ssh.is_empty());

        if needs_refresh {
            policy_changed = true;
        }

        Ok((policy_changed, true))
    }

    /// `PolicyManager.SetNodes`: replace the node list, invalidating exactly
    /// the per-node caches whose inputs changed and recompiling when a
    /// policy-affecting property moved. Returns whether a change was reported;
    /// only a reported change increments [`PolicyManager::nodes_generation`].
    ///
    /// # Errors
    ///
    /// The recompile error, restoring the previous node list so a retry
    /// recompiles.
    pub fn set_nodes(&self, nodes: Vec<Node>) -> Result<bool, String> {
        let mut state = self.lock();

        let policy_changed = nodes_have_policy_affecting_changes(&state.nodes, &nodes);

        invalidate_node_cache(&mut state, &nodes);

        let new_by_id = nodes_by_id(&nodes);
        let prev_nodes = std::mem::replace(&mut state.nodes, nodes);
        let prev_by_id = std::mem::replace(&mut state.nodes_by_id, new_by_id);

        if !policy_changed {
            return Ok(false);
        }

        let needs_update = match update_locked(&mut state) {
            Ok(needs_update) => needs_update,
            Err(error) => {
                state.nodes = prev_nodes;
                state.nodes_by_id = prev_by_id;

                return Err(error);
            }
        };

        if !needs_update {
            state.ssh_policy_map.clear();
            state.ssh_rules = None;
            state.filter_rules_map.clear();
            state.matchers_for_node_map.clear();
        }

        state.nodes_gen = state.nodes_gen.wrapping_add(1);

        Ok(true)
    }

    /// `PolicyManager.NodesGeneration`: how many `set_nodes` calls reported a
    /// change.
    #[must_use]
    pub fn nodes_generation(&self) -> u64 {
        self.lock().nodes_gen
    }

    /// `PolicyManager.NodeNeedsPeerRecompute`: whether peers must recompute
    /// their netmap when `node`'s online state changes — a subnet router, a
    /// relay target or a via target.
    #[must_use]
    pub fn node_needs_peer_recompute(&self, node: &Node) -> bool {
        let state = self.lock();

        state.compiled.node_needs_peer_recompute(node)
    }

    /// `PolicyManager.NodeIsViaTarget`: whether a grant steers traffic through
    /// `node`.
    #[must_use]
    pub fn node_is_via_target(&self, node: &Node) -> bool {
        let state = self.lock();

        state.compiled.node_is_via_target(node)
    }

    /// `PolicyManager.SSHPolicy`: the SSH policy of `node`, compiling the
    /// shared rules on first access and caching the per-node result when the
    /// node is the manager's own current view.
    ///
    /// # Errors
    ///
    /// `compiling SSH policy: ...` when a rule has an unsupported action.
    pub fn ssh_policy(&self, base_url: &str, node: &Node) -> Result<SSHPolicy, String> {
        let mut state = self.lock();

        if let Some(policy) = state.ssh_policy_map.get(&node.id) {
            return Ok(policy.clone());
        }

        let ssh_policy = {
            let rules = ssh_rules_locked(&mut state, base_url)?;

            ssh_policy_for_node(rules, node)
        };

        if cacheable_locked(&state, node) {
            state.ssh_policy_map.insert(node.id, ssh_policy.clone());
        }

        Ok(ssh_policy)
    }

    /// `PolicyManager.SSHCheckParams`: the check period of the first SSH check
    /// rule that lets `src_node_id` log in to `dst_node_id` as `local_user`,
    /// in nanoseconds, and whether one matched. A matched rule without a
    /// `checkPeriod` reports the 12-hour default; `always` reports `0`.
    #[must_use]
    pub fn ssh_check_params(
        &self,
        src_node_id: i64,
        dst_node_id: i64,
        local_user: &str,
    ) -> (i64, bool) {
        let state = self.lock();

        ssh_check_params_locked(&state, src_node_id, dst_node_id, local_user)
    }

    /// `PolicyManager.NodeCanHaveTag`: whether a node registering or
    /// re-authenticating may request `tag`.
    #[must_use]
    pub fn node_can_have_tag(&self, node: &Node, tag: &str) -> bool {
        let state = self.lock();

        let Some(policy) = state.policy.as_ref() else {
            return false;
        };

        state
            .owners
            .node_can_have_tag(policy, &state.users, node, tag)
    }

    /// `PolicyManager.UserCanHaveTag`: whether `user` is one of the tag's
    /// owners, directly or through a group.
    #[must_use]
    pub fn user_can_have_tag(&self, user: &User, tag: &str) -> bool {
        let state = self.lock();

        let Some(policy) = state.policy.as_ref() else {
            return false;
        };

        state
            .owners
            .user_can_have_tag(policy, &state.users, user, tag)
    }

    /// `PolicyManager.TagOwnedByTags`: whether `owner_tags` may apply `tag`.
    #[must_use]
    pub fn tag_owned_by_tags(&self, tag: &str, owner_tags: &[String]) -> bool {
        self.tags_owned_by_tags(owner_tags)
            .iter()
            .any(|owned| owned == tag)
    }

    /// `PolicyManager.TagsOwnedByTags`: `owner_tags`, plus every declared tag
    /// whose `tagOwners` names one of them, one hop and no further, sorted and
    /// without duplicates.
    #[must_use]
    pub fn tags_owned_by_tags(&self, owner_tags: &[String]) -> Vec<String> {
        let state = self.lock();

        if let Some(policy) = state.policy.as_ref() {
            return state.owners.tags_owned_by_tags(policy, owner_tags);
        }

        let mut out = owner_tags.to_vec();
        out.sort();
        out.dedup();

        out
    }

    /// `PolicyManager.PolicyTags`: every tag declared in `tagOwners`, sorted.
    #[must_use]
    pub fn policy_tags(&self) -> Vec<String> {
        let state = self.lock();

        if state.policy.is_none() {
            return Vec::new();
        }

        state.owners.policy_tags()
    }

    /// `PolicyManager.TagExists`: whether the policy declares `tag`.
    #[must_use]
    pub fn tag_exists(&self, tag: &str) -> bool {
        let state = self.lock();

        state.policy.is_some() && state.owners.tag_exists(tag)
    }

    /// `PolicyManager.UndefinedTag`: the first of `tags` the policy does not
    /// declare; `None` without a policy or when every tag is declared.
    #[must_use]
    pub fn undefined_tag(&self, tags: &[String]) -> Option<String> {
        let state = self.lock();

        state.policy.as_ref()?;

        state.owners.undefined_tag(tags)
    }

    /// `PolicyManager.NodeCanApproveRoute`: whether `node` may approve
    /// `route` — exit routes from the exit set, every other route from the
    /// auto-approver map, including a subnet of an approved prefix.
    #[must_use]
    pub fn node_can_approve_route(&self, node: &Node, route: Prefix) -> bool {
        let state = self.lock();

        state.owners.node_can_approve_route(node, route)
    }

    /// `PolicyManager.SetRouterSession`: install the via election's session
    /// check. `None` treats every router as available with one session age.
    pub fn set_router_session(&self, session: Option<RouterSession>) {
        self.lock().router_session = session;
    }

    /// `PolicyManager.ViaRoutesForPeer`: the routes a via grant steers for
    /// `viewer` through `peer`, the peer's routes a via grant excludes, and
    /// the routes whose primary election defers to the global HA election.
    ///
    /// This holds the manager's lock for its full duration, as the original
    /// documents.
    #[must_use]
    #[allow(clippy::too_many_lines)] // the original's three-pass via resolution
    pub fn via_routes_for_peer(&self, viewer: &Node, peer: &Node) -> ViaRouteResult {
        let state = self.lock();

        via_routes_for_peer_locked(&state, viewer, peer)
    }

    /// `PolicyManager.Version`: the policy version, `2`.
    #[must_use]
    pub fn version(&self) -> i32 {
        2
    }

    /// `PolicyManager.DebugString`: a deterministic diagnostic rendering of
    /// the manager's state. It is not byte-equal to the original's (see the
    /// module notes); nothing compares it.
    #[must_use]
    pub fn debug_string(&self) -> String {
        let state = self.lock();
        let mut out = String::new();

        let _ = writeln!(out, "PolicyManager (v{}):\n", self.version());

        if let Some(policy) = state.policy.as_ref() {
            let _ = writeln!(out, "Policy:\n{policy:?}\n");
        }

        let _ = writeln!(
            out,
            "AutoApprover ({}):",
            state.owners.auto_approvers().len()
        );
        for (prefix, approvers) in state.owners.auto_approvers() {
            let _ = writeln!(out, "\t{}:", prefix.to_text());
            for range in approvers.ranges() {
                let _ = writeln!(out, "\t\t{}", range.to_text());
            }
        }

        let _ = writeln!(out, "\nTagOwner ({}):", state.owners.tag_owners().len());
        for (tag, owners) in state.owners.tag_owners() {
            let _ = writeln!(out, "\t{tag}:");
            for range in owners.ranges() {
                let _ = writeln!(out, "\t\t{}", range.to_text());
            }
        }

        if state.policy.is_some() {
            let _ = writeln!(out, "\nCompiled filter:\n{:?}\n", state.compiled.filter());
        }

        let _ = writeln!(
            out,
            "\nMatchers:\nan internal structure used to filter nodes and routes"
        );
        for matcher in state.compiled.matchers() {
            let _ = writeln!(out, "{}\n", matcher.debug_string());
        }

        let _ = writeln!(out, "\nNodes:");
        for node in &state.nodes {
            let _ = writeln!(
                out,
                "{}: {} ipv4={:?} ipv6={:?} tags={:?} user_id={:?}",
                node.id, node.given_name, node.ipv4, node.ipv6, node.tags, node.user_id
            );
        }

        out
    }

    /// `PolicyManager.NodeCapMap`: the compiled capability map of `id`, or
    /// `None` when none target it. The returned map is a defensive clone.
    #[must_use]
    pub fn node_cap_map(&self, id: i64) -> Option<NodeCapMap> {
        let state = self.lock();

        state
            .node_attrs_map
            .get(&id)
            .filter(|caps| !caps.is_empty())
            .cloned()
    }

    /// `PolicyManager.NodeCapMaps`: every node's compiled capability map.
    #[must_use]
    pub fn node_cap_maps(&self) -> BTreeMap<i64, NodeCapMap> {
        self.lock().node_attrs_map.clone()
    }

    /// `PolicyManager.NodeCapMapsForPeers`: the capability maps of the
    /// requested peers under one lock. `None` when `peers` is empty or the
    /// policy compiles no capabilities; the whole table is copied when at
    /// least as many peers as entries are asked for, which may include
    /// unselected entries, as the original documents.
    #[must_use]
    pub fn node_cap_maps_for_peers(&self, peers: &[Node]) -> Option<BTreeMap<i64, NodeCapMap>> {
        if peers.is_empty() {
            return None;
        }

        let state = self.lock();

        if state.node_attrs_map.is_empty() {
            return None;
        }

        let mut out = BTreeMap::new();

        if peers.len() >= state.node_attrs_map.len() {
            out = state.node_attrs_map.clone();
        } else {
            for peer in peers {
                if let Some(caps) = state.node_attrs_map.get(&peer.id) {
                    out.insert(peer.id, caps.clone());
                }
            }
        }

        Some(out)
    }

    /// `PolicyManager.NodesWithChangedCapMap`: the node IDs whose capability
    /// map shifted across one or more policy updates since the last drain.
    /// The buffer drains on return.
    ///
    /// The original's order is Go's map-iteration order; this port's order is
    /// deterministic (new entries by ID, then entries that lost all attrs by
    /// ID), and callers compare the set.
    #[must_use]
    pub fn nodes_with_changed_cap_map(&self) -> Vec<i64> {
        let mut state = self.lock();

        std::mem::take(&mut state.node_attrs_changed)
    }
}

/// `unmarshalPolicy` (`types.go:3512`): empty bytes are no policy; otherwise
/// decode as `HuJSON`, run `validate()`, and keep the parsed policy.
///
/// Shared with [`crate::policy::test::check_policy`] so the two paths decode
/// and validate identically.
pub(crate) fn unmarshal_policy(bytes: &[u8]) -> Result<Option<Policy>, String> {
    unmarshal_policy_failure(bytes).map_err(|failure| failure.to_string())
}

/// `unmarshalPolicy` as the original's error tree: the decode's refusals,
/// then `validate()`'s, collected as Go's `multierr.New` collects them.
pub(crate) fn unmarshal_policy_failure(
    bytes: &[u8],
) -> Result<Option<Policy>, Failure> {
    let Some(policy) = crate::policy::types::decode_policy(bytes)? else {
        return Ok(None);
    };

    validate::validate_failures(&policy).map_or(Ok(Some(policy)), Err)
}

/// `walkUsernames` (`policy.go:204`): every user token of the policy that
/// names users, in the original's walk order.
fn walk_usernames(policy: &Policy) -> Vec<&Username> {
    fn alias_username(alias: &Alias) -> Option<&Username> {
        match alias {
            Alias::User(username) => Some(username),
            _ => None,
        }
    }

    let mut out = Vec::new();

    for (_, members) in &policy.groups {
        out.extend(members.iter());
    }

    for (_, owners) in &policy.tag_owners {
        for owner in owners {
            if let Owner::User(username) = owner {
                out.push(username);
            }
        }
    }

    for (_, approvers) in &policy.auto_approvers.routes {
        for owner in approvers {
            if let Owner::User(username) = owner {
                out.push(username);
            }
        }
    }

    for owner in &policy.auto_approvers.exit_node {
        if let Owner::User(username) = owner {
            out.push(username);
        }
    }

    for acl in &policy.acls {
        for source in &acl.sources {
            if let Some(username) = alias_username(source) {
                out.push(username);
            }
        }
        for destination in &acl.destinations {
            if let Some(username) = alias_username(&destination.alias) {
                out.push(username);
            }
        }
    }

    for grant in &policy.grants {
        for source in &grant.sources {
            if let Some(username) = alias_username(source) {
                out.push(username);
            }
        }
        for destination in &grant.destinations {
            if let Some(username) = alias_username(destination) {
                out.push(username);
            }
        }
    }

    for attr in &policy.node_attrs {
        for target in &attr.targets {
            if let Some(username) = alias_username(target) {
                out.push(username);
            }
        }
    }

    for ssh in &policy.ssh {
        for source in &ssh.sources {
            if let Some(username) = alias_username(source) {
                out.push(username);
            }
        }
        for destination in &ssh.destinations {
            if let Some(username) = alias_username(destination) {
                out.push(username);
            }
        }
    }

    out
}

/// `types.Users.String()` (`users.go:49`): `[ 2: yala, 7: yala,  ]`.
fn users_string(users: &[&User]) -> String {
    let mut out = String::from("[ ");

    for user in users {
        let _ = write!(out, "{}: {}, ", user.id, user.name);
    }

    out.push_str(" ]");

    out
}

/// Go's `multierr.New` over the ACL-test and SSH-test results: nil errors are
/// dropped, one error is returned as-is, and several are joined with
/// `multiple errors:\n\t` before each error's text.
fn aggregate_test_failures(acl: Option<Failure>, ssh: Option<Failure>) -> Result<(), Failure> {
    Failure::multiple(vec![acl, ssh].into_iter().flatten().collect())
        .map_or(Ok(()), Err)
}

/// `validateUserReferences` (`policy.go:182`): refuse every `user@` token the
/// current users make ambiguous, at every place the policy names users.
/// Missing users stay tolerant, as in the original; the errors are combined
/// with Go's `multierr` wording.
fn validate_user_references(policy: Option<&Policy>, users: &[User]) -> Result<(), String> {
    validate_user_references_failure(policy, users).map_or(Ok(()), |failure| Err(failure.to_string()))
}

/// `validateUserReferences` as the original's error tree: one
/// `ambiguousUserError` per ambiguous token, joined by `multierr.New`.
fn validate_user_references_failure(policy: Option<&Policy>, users: &[User]) -> Option<Failure> {
    let Some(policy) = policy else {
        return None;
    };

    if users.is_empty() {
        return None;
    }

    let mut errors = Vec::new();

    for username in walk_usernames(policy) {
        let matches = matching_users(users, username.as_str());

        if matches.len() >= 2 {
            errors.push(Failure::Ambiguous {
                token: username.as_str().to_owned(),
                users: matches
                    .iter()
                    .map(|user| (u64::try_from(user.id).unwrap_or(u64::MAX), user.name.clone()))
                    .collect(),
                display: format!(
                    "multiple users found: token {:?} found: {}",
                    username.as_str(),
                    users_string(&matches)
                ),
            });
        }
    }

    Failure::multiple(errors)
}

/// `updateLocked` (`policy.go:352`): compile the policy in force against the
/// current users and nodes, refresh the four change hashes and the node
/// attributes, clear the per-node caches when anything changed, and report
/// whether anything did.
///
/// Every fallible step runs before the state is written, so a failure leaves
/// the previous compiled state in place.
fn update_locked(state: &mut State) -> Result<bool, String> {
    let policy = state.policy.clone().unwrap_or_default();

    // One compiled snapshot and one resolution of tag owners, auto-approvers
    // and the exit set serve this whole update.
    let compiled = CompiledPolicy::compile(&policy, &state.users, &state.nodes);
    let owners = Owners::compile(&policy, &state.users, &state.nodes)
        .map_err(|error| format!("resolving tag owners map: {error}"))?;

    // Fast path for the steady-state shape: the tailnet has no nodeAttrs
    // entries and never had any. As soon as the policy adds one the hash map
    // becomes non-empty and the gate stays open.
    let refresh_node_attrs = state.policy.is_none()
        || !policy.node_attrs.is_empty()
        || policy.randomize_client_port
        || !state.node_attrs_hashes.is_empty();

    let node_attrs = if refresh_node_attrs {
        Some(
            compile_node_attrs(&policy, &state.users, &state.nodes)
                .map_err(|error| format!("compiling nodeAttrs: {error}"))?,
        )
    } else {
        None
    };

    let filter_hash = hash_filter_and_policy(compiled.filter(), state.policy.as_ref());
    let tag_owner_hash = hash_tag_owners(&owners);
    let auto_approve_hash = hash_auto_approvers(&owners);
    let exit_set_hash = hash_exit_set(&owners);

    let filter_changed = state.filter_hash != Some(filter_hash);
    let tag_owner_changed = state.tag_owner_hash != Some(tag_owner_hash);
    let auto_approve_changed = state.auto_approve_hash != Some(auto_approve_hash);
    let exit_set_changed = state.exit_set_hash != Some(exit_set_hash);

    state.compiled = compiled;
    state.owners = owners;
    state.filter_hash = Some(filter_hash);
    state.tag_owner_hash = Some(tag_owner_hash);
    state.auto_approve_hash = Some(auto_approve_hash);
    state.exit_set_hash = Some(exit_set_hash);

    // Install the compiled per-node CapMap and append the diff to the changed
    // buffer before the cache clear, as the original does.
    if let Some(node_attrs) = node_attrs {
        refresh_node_attrs_locked(state, node_attrs);
    }

    let needs_update =
        filter_changed || tag_owner_changed || auto_approve_changed || exit_set_changed;

    // Only clear the caches when an update is reported: reloading the same
    // policy must not leave nodes with stale filters until they reconnect.
    if needs_update {
        state.ssh_policy_map.clear();
        state.ssh_rules = None;
        state.filter_rules_map.clear();
        state.matchers_for_node_map.clear();

        tracing::debug!(
            filter_changed,
            tag_owner_changed,
            auto_approve_changed,
            exit_set_changed,
            "policy changes require node updates"
        );
    }

    Ok(needs_update)
}

/// `swapLocked` (`policy.go:916`): compile `policy` in place of the policy in
/// force; on failure the previous policy stays.
fn swap_locked(state: &mut State, policy: Option<Policy>) -> Result<bool, String> {
    let prev = std::mem::replace(&mut state.policy, policy);

    match update_locked(state) {
        Ok(changed) => Ok(changed),
        Err(error) => {
            state.policy = prev;

            Err(error)
        }
    }
}

/// `sshRulesLocked` (`policy.go:615`): the shared compiled SSH rules,
/// compiling them on first access with the base URL of that call.
fn ssh_rules_locked<'a>(
    state: &'a mut State,
    base_url: &str,
) -> Result<&'a [CompiledSshRule], String> {
    if state.ssh_rules.is_none() {
        let policy = state.policy.clone().unwrap_or_default();
        let rules = compile_ssh_rules(base_url, &policy, &state.users, &state.nodes)
            .map_err(|error| format!("compiling SSH policy: {error}"))?;

        state.ssh_rules = Some(rules);
    }

    Ok(state.ssh_rules.as_deref().unwrap_or(&[]))
}

/// `SSHCheckParams` under the lock.
fn ssh_check_params_locked(
    state: &State,
    src_node_id: i64,
    dst_node_id: i64,
    local_user: &str,
) -> (i64, bool) {
    let Some(policy) = state.policy.as_ref() else {
        return (0, false);
    };

    if policy.ssh.is_empty() {
        return (0, false);
    }

    let mut src_node: Option<&Node> = None;
    let mut dst_node: Option<&Node> = None;

    for node in &state.nodes {
        if node.id == src_node_id {
            src_node = Some(node);
        }
        if node.id == dst_node_id {
            dst_node = Some(node);
        }
        if src_node.is_some() && dst_node.is_some() {
            break;
        }
    }

    let (Some(src_node), Some(dst_node)) = (src_node, dst_node) else {
        return (0, false);
    };

    for rule in &policy.ssh {
        if rule.action != SshAction::Check {
            continue;
        }

        let Ok(src_ips) = resolve_ssh_sources(policy, &state.users, &state.nodes, &rule.sources)
        else {
            continue;
        };

        let src_addresses = src_node.ips();

        if !src_addresses
            .iter()
            .any(|address| src_ips.contains(*address))
        {
            continue;
        }

        if !ssh_rule_allows_user(rule, src_node, local_user, &state.users) {
            continue;
        }

        let dst_addresses = dst_node.ips();
        let mut has_other_dests = false;

        for destination in &rule.destinations {
            if let Alias::AutoGroup(autogroup) = destination
                && autogroup.as_str() == "autogroup:self"
            {
                if ssh_nodes_share_user(src_node, dst_node) {
                    return (check_period_from_rule(rule), true);
                }

                continue;
            }

            has_other_dests = true;

            let Ok(dst_ips) = resolve_alias(policy, &state.users, &state.nodes, destination) else {
                continue;
            };

            if dst_addresses
                .iter()
                .any(|address| dst_ips.contains(*address))
            {
                return (check_period_from_rule(rule), true);
            }
        }

        // Localpart self-access: a source outside dst still gets the rule for
        // its own user's nodes, or itself if tagged.
        if has_other_dests
            && contains_localpart(&rule.users)
            && dst_addresses
                .iter()
                .any(|address| src_ips.contains(*address))
        {
            if dst_node.is_tagged() {
                if src_node_id == dst_node_id {
                    return (check_period_from_rule(rule), true);
                }
            } else if ssh_nodes_share_user(src_node, dst_node) {
                return (check_period_from_rule(rule), true);
            }
        }
    }

    (0, false)
}

/// `SSHSrcAliases.Resolve` as `SSHCheckParams` reads it: every alias resolves
/// or the rule is skipped (the original wraps any alias error in a non-nil
/// error and skips the rule).
fn resolve_ssh_sources(
    policy: &Policy,
    users: &[User],
    nodes: &[Node],
    sources: &[Alias],
) -> Result<IpSet, String> {
    let mut builder = IpSetBuilder::new();
    let mut errors = Vec::new();

    for source in sources {
        match resolve_alias(policy, users, nodes, source) {
            Ok(resolved) => builder.add_set(resolved.set()),
            Err(error) => errors.push(error),
        }
    }

    if errors.is_empty() {
        Ok(builder.build())
    } else {
        Err(errors.join("\n"))
    }
}

/// `sshNodesShareUser` (`policy.go:729`): two user-owned nodes of the same
/// user. The original also requires each `User()` association to be hydrated;
/// this port's `user_id` stands for both (see the module notes).
fn ssh_nodes_share_user(src_node: &Node, dst_node: &Node) -> bool {
    !src_node.is_tagged()
        && !dst_node.is_tagged()
        && src_node.user_id.is_some()
        && dst_node.user_id.is_some()
        && src_node.user_id == dst_node.user_id
}

/// `sshRuleAllowsUser` (`policy.go:736`): whether the rule lets `src_node` log
/// in as `local_user`, mirroring the `SSHUsers` map `compileSSHPolicy` emits.
fn ssh_rule_allows_user(rule: &Ssh, src_node: &Node, local_user: &str, users: &[User]) -> bool {
    if local_user.is_empty() {
        return false;
    }

    let is_root = local_user == "root";
    let listed = if is_root {
        contains_root(&rule.users)
    } else {
        contains_nonroot(&rule.users)
            || normal_users(&rule.users).any(|user| user.as_str() == local_user)
    };

    // `localUser == "0"` is the original's empty switch case: it only reaches
    // the localpart path below.
    if local_user != "0" && listed {
        return true;
    }

    if !src_node.has_user_identity() || !contains_localpart(&rule.users) {
        return false;
    }

    let Some(user_id) = src_node.user_id else {
        return false;
    };

    let localparts = resolve_localparts(&rule.users, users);

    localparts
        .get(&user_id)
        .is_some_and(|localpart| localpart == local_user)
}

/// `equalUsers` (`policy.go:1443`): the same users ignoring order, by every
/// field the policy reads (`User.PolicyEqual`).
fn equal_users(a: &[User], b: &[User]) -> bool {
    if a.len() != b.len() {
        return false;
    }

    let key = |user: &User| {
        (
            user.id,
            user.name.clone(),
            user.email.clone(),
            user.provider_identifier.clone(),
        )
    };

    let mut left: Vec<_> = a.iter().map(key).collect();
    let mut right: Vec<_> = b.iter().map(key).collect();

    left.sort();
    right.sort();

    left == right
}

/// `nodeIDViewMap` (`policy.go:1544`): nodes indexed by ID; a duplicate ID
/// keeps the last node.
fn nodes_by_id(nodes: &[Node]) -> BTreeMap<i64, Node> {
    let mut map = BTreeMap::new();

    for node in nodes {
        map.insert(node.id, node.clone());
    }

    map
}

/// `cacheableLocked` (`policy.go:1532`): a per-node result computed from
/// `node` may be cached under its ID only when `node` is the manager's own
/// current copy.
fn cacheable_locked(state: &State, node: &Node) -> bool {
    state
        .nodes_by_id
        .get(&node.id)
        .is_some_and(|own| !node.has_policy_change(own))
}

/// `nodesHavePolicyAffectingChanges` (`policy.go:1549`).
fn nodes_have_policy_affecting_changes(old_nodes: &[Node], new_nodes: &[Node]) -> bool {
    if old_nodes.len() != new_nodes.len() {
        return true;
    }

    let old_by_id = nodes_by_id(old_nodes);

    for new_node in new_nodes {
        let Some(old_node) = old_by_id.get(&new_node.id) else {
            return true;
        };

        if new_node.has_policy_change(old_node) {
            return true;
        }
    }

    false
}

/// `invalidateNodeCache` (`policy.go:2430`).
fn invalidate_node_cache(state: &mut State, new_nodes: &[Node]) {
    if state.compiled.needs_per_node_filter() {
        invalidate_autogroup_self_cache(state, new_nodes);
    } else {
        invalidate_global_policy_cache(state, new_nodes);
    }
}

/// `invalidateAutogroupSelfCache` (`policy.go:2318`): clear only the cache
/// entries whose owning user's device set changed.
fn invalidate_autogroup_self_cache(state: &mut State, new_nodes: &[Node]) {
    let old_by_id = nodes_by_id(&state.nodes);
    let new_by_id = nodes_by_id(new_nodes);

    let mut affected_users: BTreeSet<i64> = BTreeSet::new();

    // Removed nodes: only untagged nodes participate in autogroup:self.
    for (node_id, old_node) in &old_by_id {
        if !new_by_id.contains_key(node_id) && !old_node.is_tagged() {
            affected_users.insert(old_node.user_id.unwrap_or(0));
        }
    }

    // Added nodes.
    for (node_id, new_node) in &new_by_id {
        if !old_by_id.contains_key(node_id) && !new_node.is_tagged() {
            affected_users.insert(new_node.user_id.unwrap_or(0));
        }
    }

    // Modified nodes: tag-status changes, user changes and address changes.
    for (node_id, new_node) in &new_by_id {
        let Some(old_node) = old_by_id.get(node_id) else {
            continue;
        };

        if old_node.is_tagged() != new_node.is_tagged() {
            if old_node.is_tagged() {
                affected_users.insert(new_node.user_id.unwrap_or(0));
            } else {
                affected_users.insert(old_node.user_id.unwrap_or(0));
            }

            continue;
        }

        if new_node.is_tagged() {
            continue;
        }

        if old_node.user_id != new_node.user_id {
            affected_users.insert(old_node.user_id.unwrap_or(0));
            affected_users.insert(new_node.user_id.unwrap_or(0));
        }

        if old_node.ips() != new_node.ips() {
            affected_users.insert(new_node.user_id.unwrap_or(0));
        }
    }

    // The original iterates filterRulesMap only and clears the matchers entry
    // alongside each filter cache entry it removes.
    let cached_ids: Vec<i64> = state.filter_rules_map.keys().copied().collect();

    for node_id in cached_ids {
        let node = new_by_id.get(&node_id).or_else(|| old_by_id.get(&node_id));

        let Some(node) = node else {
            state.filter_rules_map.remove(&node_id);
            state.matchers_for_node_map.remove(&node_id);

            continue;
        };

        let node_user_id = if node.is_tagged() {
            0
        } else {
            node.user_id.unwrap_or(0)
        };

        if affected_users.contains(&node_user_id) {
            state.filter_rules_map.remove(&node_id);
            state.matchers_for_node_map.remove(&node_id);
        }
    }
}

/// `invalidateGlobalPolicyCache` (`policy.go:2445`): clear only the entries
/// of nodes whose own policy-affecting properties changed, and entries of
/// nodes that are gone.
fn invalidate_global_policy_cache(state: &mut State, new_nodes: &[Node]) {
    let old_by_id = nodes_by_id(&state.nodes);
    let new_by_id = nodes_by_id(new_nodes);

    for (node_id, new_node) in &new_by_id {
        if let Some(old_node) = old_by_id.get(node_id)
            && new_node.has_policy_change(old_node)
        {
            state.filter_rules_map.remove(node_id);
            state.matchers_for_node_map.remove(node_id);
        }
    }

    state
        .filter_rules_map
        .retain(|node_id, _| new_by_id.contains_key(node_id));
    state
        .matchers_for_node_map
        .retain(|node_id, _| new_by_id.contains_key(node_id));
}

/// `refreshNodeAttrsLocked` (`policy.go:2539`): install a compiled per-node
/// `CapMap` and append the IDs whose map differs from the previous snapshot to
/// the changed buffer. Append, never overwrite.
fn refresh_node_attrs_locked(state: &mut State, new_map: BTreeMap<i64, NodeCapMap>) {
    let mut new_hashes = BTreeMap::new();

    for (id, cap_map) in &new_map {
        new_hashes.insert(*id, hash_node_cap_map(cap_map));
    }

    let mut changed = Vec::new();

    for (id, hash) in &new_hashes {
        if state.node_attrs_hashes.get(id) != Some(hash) {
            changed.push(*id);
        }
    }

    for id in state.node_attrs_hashes.keys() {
        if !new_hashes.contains_key(id) {
            changed.push(*id);
        }
    }

    state.node_attrs_map = new_map;
    state.node_attrs_hashes = new_hashes;
    state.node_attrs_changed.extend(changed);
}

/// `isPreferredViaPrimary` (`policy.go:2192`): an older control session wins;
/// on a tie the lower node ID wins.
fn is_preferred_via_primary(
    node_id: i64,
    since: &DateTime<Utc>,
    primary_id: i64,
    primary_since: Option<&DateTime<Utc>>,
) -> bool {
    primary_id == 0
        || primary_since
            .is_none_or(|current| since < current || (since == current && node_id < primary_id))
}

/// `grantReachesInternet` (`policy.go:2208`): whether a grant's destinations
/// reach the internet by the matcher's own test.
fn grant_reaches_internet(grant: &Grant, destinations: &[Prefix]) -> bool {
    if grant.internet_protocols.is_empty() && grant.app.as_ref().is_some_and(|app| !app.is_empty())
    {
        return false;
    }

    let internet_alias = grant
        .destinations
        .iter()
        .any(|destination| match destination {
            Alias::AutoGroup(autogroup) => autogroup.as_str() == "autogroup:internet",
            Alias::Wildcard => true,
            _ => false,
        });

    if internet_alias {
        return true;
    }

    prefixes_reach_internet(destinations)
}

/// `prefixesReachInternet` (`policy.go:2227`).
fn prefixes_reach_internet(destinations: &[Prefix]) -> bool {
    destinations
        .iter()
        .any(|prefix| the_internet().overlaps_prefix(prefix.address(), prefix.bits()))
}

/// `ViaRoutesForPeer`'s lazy per-grant resolution for one viewer.
struct ViewerGrantState<'a> {
    policy: &'a Policy,
    users: &'a [User],
    nodes: &'a [Node],
    grants: &'a [Grant],
    viewer_ips: Vec<IpAddr>,
    viewer_routes: Vec<Prefix>,
    resolved: Vec<bool>,
    matched: Vec<bool>,
    dst_prefixes: Vec<Vec<Prefix>>,
    autogroup_internet: Vec<bool>,
}

impl ViewerGrantState<'_> {
    /// `matchViewer` (`policy.go:1983`): resolve the grant's sources at most
    /// once and fill its destination prefixes when it matches.
    fn match_viewer(&mut self, index: usize) -> bool {
        if self.resolved[index] {
            return self.matched[index];
        }

        self.resolved[index] = true;

        let matched = {
            let grant = &self.grants[index];
            let mut matched = false;

            for source in &grant.sources {
                let Ok(ips) = resolve_alias(self.policy, self.users, self.nodes, source) else {
                    continue;
                };

                let ip_hit = self.viewer_ips.iter().any(|ip| ips.contains(*ip));
                let route_hit = self
                    .viewer_routes
                    .iter()
                    .any(|route| ips.prefixes().iter().any(|prefix| route.overlaps(*prefix)));

                if ip_hit || route_hit {
                    matched = true;

                    break;
                }
            }

            matched
        };

        self.matched[index] = matched;

        if matched {
            let (prefixes, internet) = {
                let grant = &self.grants[index];

                resolve_via_destinations(self.policy, self.users, self.nodes, &grant.destinations)
            };

            self.dst_prefixes[index] = prefixes;
            self.autogroup_internet[index] = internet;
        }

        matched
    }
}

/// `ViaRoutesForPeer` (`policy.go:2035`) under the lock: the three-pass
/// via-grant resolution (match, primary election, regular-overlap).
#[allow(clippy::too_many_lines)]
fn via_routes_for_peer_locked(state: &State, viewer: &Node, peer: &Node) -> ViaRouteResult {
    let mut result = ViaRouteResult::default();

    let Some(policy) = state.policy.as_ref() else {
        return result;
    };

    if viewer.id == peer.id {
        return result;
    }

    if !policy.grants.iter().any(grant_has_via) {
        return result;
    }

    let peer_subnet_routes = peer.subnet_routes();

    if peer_subnet_routes.is_empty() && !peer.is_exit_node() {
        return result;
    }

    // Ports never steer routes, so an ACL is one grant here, not one per
    // destination.
    let mut grants: Vec<Grant> = policy.grants.clone();

    for acl in &policy.acls {
        let destinations: Vec<Alias> = acl
            .destinations
            .iter()
            .map(|destination| destination.alias.clone())
            .collect();

        grants.push(Grant {
            sources: acl.sources.clone(),
            destinations,
            internet_protocols: Vec::new(),
            app: None,
            via: Vec::new(),
        });
    }

    // A grant's app part covers its routes as a regular grant does.
    for grant in &policy.grants {
        if let Some(app) = grant_app_part(grant) {
            grants.push(app);
        }
    }

    let mut viewer_state = ViewerGrantState {
        policy,
        users: &state.users,
        nodes: &state.nodes,
        grants: &grants,
        viewer_ips: viewer.ips(),
        viewer_routes: viewer.subnet_routes(),
        resolved: vec![false; grants.len()],
        matched: vec![false; grants.len()],
        dst_prefixes: vec![Vec::new(); grants.len()],
        autogroup_internet: vec![false; grants.len()],
    };

    let peer_offered_exit = peer.offered_exit_routes();

    for (index, grant) in grants.iter().enumerate() {
        if !grant_has_via(grant) {
            continue;
        }

        if !viewer_state.match_viewer(index) {
            continue;
        }

        let mut matched_prefixes: Vec<Prefix> = Vec::new();

        for route in &peer_subnet_routes {
            if viewer_state.dst_prefixes[index]
                .iter()
                .any(|prefix| route.overlaps(*prefix))
                || (viewer_state.autogroup_internet[index]
                    && the_internet().overlaps_prefix(route.address(), route.bits()))
            {
                matched_prefixes.push(*route);
            }
        }

        // A peer advertising approved exit routes is the via-tagged node's
        // analogue of advertising the destination.
        if viewer_state.autogroup_internet[index]
            || prefixes_reach_internet(&viewer_state.dst_prefixes[index])
        {
            matched_prefixes.extend(peer_offered_exit.iter().copied());
        }

        if matched_prefixes.is_empty() {
            continue;
        }

        let peer_has_via = grant.via.iter().any(|tag| peer.has_tag(tag.as_str()));

        for prefix in matched_prefixes {
            if peer_has_via {
                if !result.include.contains(&prefix) {
                    result.include.push(prefix);
                }
            } else if !result.exclude.contains(&prefix) {
                result.exclude.push(prefix);
            }
        }
    }

    if result.include.is_empty() && result.exclude.is_empty() {
        return result;
    }

    // Pass 2: multi-router via election. When the via tags match several
    // peers advertising one prefix, only the available peer with the oldest
    // control session (the lower ID on a tie) keeps the prefix in Include,
    // as the global election picks; the others move to Exclude. With no
    // available router, the lowest ID keeps it, so the viewer still gets one
    // route.
    //
    // The candidates are the union over every via grant the viewer matches
    // and whose destination covers the prefix: SaaS elects one router per
    // prefix per viewer, so two grants with different via tags must not each
    // elect their own winner and demote the other's.
    for included in result.include.clone() {
        let mut via_primary_id: i64 = 0;
        let mut via_fallback_id: i64 = 0;
        let mut via_primary_since: Option<DateTime<Utc>> = None;

        for node in &state.nodes {
            if !node.approved || !node.subnet_routes().contains(&included) {
                continue;
            }

            let eligible = grants.iter().enumerate().any(|(index, grant)| {
                grant_has_via(grant)
                    && viewer_state.match_viewer(index)
                    && viewer_state.dst_prefixes[index]
                        .iter()
                        .any(|prefix| included.overlaps(*prefix))
                    && grant.via.iter().any(|tag| node.has_tag(tag.as_str()))
            });

            if !eligible {
                continue;
            }

            if via_fallback_id == 0 || node.id < via_fallback_id {
                via_fallback_id = node.id;
            }

            let since = match &state.router_session {
                None => DateTime::<Utc>::UNIX_EPOCH,
                Some(session) => match session(node.id) {
                    Some(since) => since,
                    None => continue,
                },
            };

            if is_preferred_via_primary(
                node.id,
                &since,
                via_primary_id,
                via_primary_since.as_ref(),
            ) {
                via_primary_id = node.id;
                via_primary_since = Some(since);
            }
        }

        if via_primary_id == 0 {
            via_primary_id = via_fallback_id;
        }

        if via_primary_id != 0 && peer.id != via_primary_id {
            result.include.retain(|prefix| *prefix != included);

            if !result.exclude.contains(&included) {
                result.exclude.push(included);
            }
        }
    }

    // Pass 3: regular (non-via) grants covering the same prefix.
    for (index, grant) in grants.iter().enumerate() {
        if grant_has_via(grant) {
            continue;
        }

        if !viewer_state.match_viewer(index) {
            continue;
        }

        let reaches_internet = grant_reaches_internet(grant, &viewer_state.dst_prefixes[index]);

        let dst_prefixes = viewer_state.dst_prefixes[index].clone();

        for dst_prefix in &dst_prefixes {
            // A regular grant covering a via-included subnet route defers to
            // the global HA primary election. Exit routes have no election.
            let include_snapshot = result.include.clone();

            for prefix in include_snapshot {
                if !is_exit_route(prefix)
                    && dst_prefix.overlaps(prefix)
                    && !result.use_primary.contains(&prefix)
                {
                    result.use_primary.push(prefix);
                }
            }

            // Every address overlaps an exit route, so overlap only decides
            // for subnet routes.
            result
                .exclude
                .retain(|prefix| is_exit_route(*prefix) || !dst_prefix.overlaps(*prefix));
        }

        // A regular grant to the internet lets the viewer use any exit node,
        // not just the via-tagged ones.
        if reaches_internet {
            result.exclude.retain(|prefix| !is_exit_route(*prefix));
        }
    }

    result
}

/// `malformedNextDNSAttrs` (`types.go:137`): the `nextdns:` attrs whose
/// profile the resolver skips.
fn malformed_next_dns_attrs(policy: Option<&Policy>) -> Vec<String> {
    let Some(policy) = policy else {
        return Vec::new();
    };

    let mut bad = Vec::new();

    for grant in &policy.node_attrs {
        for attr in &grant.attrs {
            if let Some(profile) = attr.strip_prefix(NEXTDNS_ATTR_PREFIX)
                && attr != NEXTDNS_ATTR_NO_INFO
                && !valid_nextdns_profile(profile)
            {
                bad.push(attr.clone());
            }
        }
    }

    bad
}

/// `NextDNSProfileRE` (`types.go:133`): `^[A-Za-z0-9._-]{1,64}$`.
fn valid_nextdns_profile(profile: &str) -> bool {
    !profile.is_empty()
        && profile.len() <= 64
        && profile
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// `warnMalformedNextDNSAttrs` (`policy.go:938`): log once per policy load the
/// `nextdns:` attrs the resolver skips.
fn warn_malformed_next_dns_attrs(policy: Option<&Policy>) {
    let bad = malformed_next_dns_attrs(policy);

    if bad.is_empty() {
        return;
    }

    tracing::warn!(
        node_attrs = ?bad,
        "nextdns attrs have no effect: a profile must match [A-Za-z0-9._-]{{1,64}}"
    );
}

/// Feed a length prefix and the bytes into a hash, so no two encodings can
/// collide by concatenation.
fn feed_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes());
    hasher.update(bytes);
}

/// Feed a collection length.
fn feed_len(hasher: &mut Sha256, len: usize) {
    hasher.update(u64::try_from(len).unwrap_or(u64::MAX).to_be_bytes());
}

/// Feed an address set as its normalized ranges' text.
fn feed_ranges(hasher: &mut Sha256, set: &IpSet) {
    let ranges = set.ranges();

    feed_len(hasher, ranges.len());

    for range in ranges {
        let text = range.to_text();
        feed_bytes(hasher, text.as_bytes());
    }
}

fn finish_sha(hasher: Sha256) -> [u8; 32] {
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);

    out
}

/// The content hash of `filterAndPolicy` (`policy.go:163`): the compiled
/// filter rules and the policy content together, so a policy change the
/// compiled filter cannot show (such as `autogroup:self`'s empty global
/// filter) still moves the hash.
fn hash_filter_and_policy(filter: &[FilterRule], policy: Option<&Policy>) -> [u8; 32] {
    let mut hasher = Sha256::new();

    feed_len(&mut hasher, filter.len());

    for rule in filter {
        feed_bytes(&mut hasher, format!("{rule:?}").as_bytes());
    }

    match policy {
        None => {
            hasher.update([0u8]);
        }
        Some(policy) => {
            hasher.update([1u8]);
            feed_bytes(&mut hasher, format!("{policy:?}").as_bytes());
        }
    }

    finish_sha(hasher)
}

/// `deephash.Hash(&tagOwnerMap)`.
fn hash_tag_owners(owners: &Owners) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let tags = owners.tag_owners();

    feed_len(&mut hasher, tags.len());

    for (tag, set) in tags {
        feed_bytes(&mut hasher, tag.as_bytes());
        feed_ranges(&mut hasher, set);
    }

    finish_sha(hasher)
}

/// `deephash.Hash(&autoApproveMap)`.
fn hash_auto_approvers(owners: &Owners) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let routes = owners.auto_approvers();

    feed_len(&mut hasher, routes.len());

    for (prefix, set) in routes {
        feed_bytes(&mut hasher, prefix.to_text().as_bytes());
        feed_ranges(&mut hasher, set);
    }

    finish_sha(hasher)
}

/// `deephash.Hash(&exitSet)`: nil and an empty set are different values.
fn hash_exit_set(owners: &Owners) -> [u8; 32] {
    let mut hasher = Sha256::new();

    match owners.exit_node() {
        None => {
            hasher.update([0u8]);
        }
        Some(set) => {
            hasher.update([1u8]);
            feed_ranges(&mut hasher, set);
        }
    }

    finish_sha(hasher)
}

/// `deephash.Hash(&capMap)`: a node's capability map, including a nil versus
/// an empty capability value list.
fn hash_node_cap_map(cap_map: &NodeCapMap) -> [u8; 32] {
    let mut hasher = Sha256::new();

    feed_len(&mut hasher, cap_map.len());

    for (name, values) in cap_map {
        feed_bytes(&mut hasher, name.as_bytes());

        match values {
            None => {
                hasher.update([0u8]);
            }
            Some(values) => {
                hasher.update([1u8]);
                feed_len(&mut hasher, values.len());

                for raw in values {
                    feed_raw_message(&mut hasher, raw);
                }
            }
        }
    }

    finish_sha(hasher)
}

fn feed_raw_message(hasher: &mut Sha256, raw: &RawMessage) {
    if raw.is_null() {
        hasher.update([0u8]);
    } else {
        hasher.update([1u8]);
        feed_bytes(hasher, raw.as_str().as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use crate::policy::types::parse_prefix;

    fn user(id: i64, name: &str, email: &str) -> User {
        User {
            id,
            name: name.to_owned(),
            email: email.to_owned(),
            provider_identifier: None,
        }
    }

    fn node(id: i64, name: &str, ipv4: &str, tags: &[&str], user_id: Option<i64>) -> Node {
        Node {
            id,
            given_name: name.to_owned(),
            ipv4: Some(ipv4.parse().expect("an IPv4 address")),
            ipv6: None,
            tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
            user_id: if tags.is_empty() { user_id } else { None },
            approved_routes: Vec::new(),
            announced_routes: Vec::new(),
            approved: false,
        }
    }

    fn with_routes(mut node: Node, approved: &[&str], announced: &[&str]) -> Node {
        node.approved_routes = approved.iter().map(|text| prefix(text)).collect();
        node.announced_routes = announced.iter().map(|text| prefix(text)).collect();

        node
    }

    /// A router approved to be on the tailnet, as a registered one is: only
    /// such a node is a candidate of the via election.
    fn approved(mut node: Node) -> Node {
        node.approved = true;

        node
    }

    fn prefix(text: &str) -> Prefix {
        parse_prefix(text).expect("a prefix")
    }

    fn decode(text: &str) -> Policy {
        crate::policy::types::decode(text.as_bytes()).expect("a decodable policy")
    }

    fn cap_names(map: &NodeCapMap) -> Vec<&str> {
        map.keys().map(String::as_str).collect()
    }

    fn read_view(manager: &PolicyManager, node: &Node) -> (Vec<FilterRule>, SSHPolicy) {
        (
            manager.filter_for_node(node),
            manager.ssh_policy("", node).expect("the SSH policy"),
        )
    }

    fn matcher_strings(matchers: &[Match]) -> Vec<String> {
        matchers.iter().map(Match::debug_string).collect()
    }

    fn filter_text(manager: &PolicyManager) -> (Vec<FilterRule>, Vec<String>) {
        let (rules, matchers) = manager.filter();

        (rules, matcher_strings(&matchers))
    }

    #[test]
    fn an_empty_policy_is_no_policy_and_answers_the_defaults() {
        let manager =
            PolicyManager::new(&[], Vec::new(), Vec::new()).expect("an empty policy manager");

        assert_eq!(manager.version(), 2);
        assert!(manager.derp_map().is_none());
        assert_eq!(manager.ambiguous_users(), Vec::<String>::new());
        assert_eq!(manager.policy_tags(), Vec::<String>::new());
        assert!(!manager.tag_exists("tag:a"));
        assert_eq!(manager.undefined_tag(&[String::from("tag:a")]), None);
        assert_eq!(
            manager.tags_owned_by_tags(&[
                String::from("tag:b"),
                String::from("tag:a"),
                String::from("tag:a"),
            ]),
            vec![String::from("tag:a"), String::from("tag:b")]
        );
        assert_eq!(manager.nodes_generation(), 0);
        assert!(manager.node_cap_map(1).is_none());
        assert!(manager.node_cap_maps().is_empty());
        assert_eq!(manager.ssh_check_params(1, 2, "root"), (0, false));

        let sample_user = user(1, "alice", "alice@example.com");
        let sample_node = node(1, "alice-laptop", "100.64.0.1", &[], Some(1));

        assert!(
            manager
                .node_cap_maps_for_peers(std::slice::from_ref(&sample_node))
                .is_none()
        );
        assert!(!manager.node_can_have_tag(&sample_node, "tag:a"));
        assert!(!manager.user_can_have_tag(&sample_user, "tag:a"));
        assert!(!manager.node_can_approve_route(&sample_node, prefix("0.0.0.0/0")));

        let ssh = manager
            .ssh_policy("", &sample_node)
            .expect("an empty SSH policy");
        assert_eq!(ssh.rules.unwrap_or_default(), Vec::new());

        assert_eq!(manager.set_policy(b"").unwrap_err(), ERR_POLICY_EMPTY);
        assert!(manager.set_policy(b"{}").expect("the allow-all policy"));
        assert!(!manager.set_policy(b"{}").expect("the same policy again"));
    }

    #[test]
    fn new_reports_parse_and_validation_errors_as_parsing_policy() {
        let parse_error = PolicyManager::new(b"{", Vec::new(), Vec::new())
            .err()
            .expect("a parse error");
        assert!(parse_error.starts_with("parsing policy: "), "{parse_error}");

        let validation_error = PolicyManager::new(
            br#"{"acls":[{"action":"accept","src":["tag:x"],"dst":["*:*"]}]}"#,
            Vec::new(),
            Vec::new(),
        )
        .err()
        .expect("a validation error");
        assert!(
            validation_error.starts_with("parsing policy: "),
            "{validation_error}"
        );
        assert!(validation_error.contains("tag:x"), "{validation_error}");
    }

    #[test]
    fn ambiguous_user_references_warn_on_boot_and_refuse_set_policy() {
        let users = vec![user(2, "yala", ""), user(7, "yala", "yala@yala.yala")];
        let policy_bytes = br#"{
            "groups": {"group:admins": ["yala@"]},
            "tagOwners": {"tag:ssh": ["group:admins"]},
            "acls": [{"action":"accept","src":["*"],"dst":["*:*"]}],
            "ssh": [{"action":"accept","src":["group:admins"],"dst":["tag:ssh"],"users":["root"]}]
        }"#;

        let manager = PolicyManager::new(policy_bytes, users.clone(), Vec::new())
            .expect("ambiguous usernames must not block loading a stored policy");
        assert_eq!(manager.ambiguous_users(), vec![String::from("yala@")]);

        let before = filter_text(&manager);
        let error = manager
            .set_policy(policy_bytes)
            .expect_err("a policy write refuses an ambiguous user");
        assert!(
            error.starts_with("validating policy user references: "),
            "{error}"
        );
        assert!(error.contains("multiple users found"), "{error}");
        assert!(error.contains("yala@"), "{error}");
        assert!(error.contains("[ 2: yala, 7: yala,  ]"), "{error}");
        assert_eq!(
            filter_text(&manager),
            before,
            "a rejected write keeps the filter"
        );
        assert_eq!(manager.ambiguous_users(), vec![String::from("yala@")]);

        // Missing users stay tolerant, as in the original (#2863).
        let tolerant = PolicyManager::new(
            br#"{"acls":[{"action":"accept","src":["ghost@"],"dst":["*:*"]}]}"#,
            vec![user(1, "alice", "")],
            Vec::new(),
        );
        assert!(tolerant.is_ok());

        // Empty users skip the check entirely.
        let empty = PolicyManager::new(
            br#"{
                "groups": {"group:admins": ["yala@"]},
                "acls": [{"action":"accept","src":["yala@"],"dst":["*:*"]}]
            }"#,
            Vec::new(),
            Vec::new(),
        );
        assert!(empty.is_ok());
    }

    #[test]
    fn duplicate_user_errors_are_combined_like_multierr() {
        let users = vec![user(1, "alice", ""), user(2, "dup", ""), user(3, "dup", "")];
        let policy = decode(
            r#"{
                "groups": {"group:admins": ["dup@"]},
                "acls": [{"action":"accept","src":["dup@"],"dst":["*:*"]}]
            }"#,
        );

        let error =
            validate_user_references(Some(&policy), &users).expect_err("two ambiguous tokens");
        assert!(error.starts_with("multiple errors:\n\t"), "{error}");
        assert_eq!(error.matches("multiple users found").count(), 2, "{error}");
        assert!(error.contains("token \"dup@\""), "{error}");

        let one = decode(r#"{"acls":[{"action":"accept","src":["dup@"],"dst":["*:*"]}]}"#);
        let error = validate_user_references(Some(&one), &users).expect_err("one ambiguous alias");
        assert!(!error.starts_with("multiple errors:"), "{error}");
        assert_eq!(error.matches("multiple users found").count(), 1, "{error}");
    }

    #[test]
    fn validate_user_references_reports_every_policy_site() {
        let users = vec![user(1, "alice", ""), user(2, "dup", ""), user(3, "dup", "")];
        let policies = [
            r#"{"groups":{"group:admins":["dup@"]},"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}"#,
            r#"{"tagOwners":{"tag:ssh":["dup@"]},"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}"#,
            r#"{"autoApprovers":{"routes":{"10.0.0.0/8":["dup@"]}},"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}"#,
            r#"{"autoApprovers":{"exitNode":["dup@"]},"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}"#,
            r#"{"acls":[{"action":"accept","src":["dup@"],"dst":["*:*"]}]}"#,
            r#"{"acls":[{"action":"accept","src":["*"],"dst":["dup@:*"]}]}"#,
            r#"{"grants":[{"src":["dup@"],"dst":["*"],"ip":["*"]}]}"#,
            r#"{"grants":[{"src":["*"],"dst":["dup@"],"ip":["*"]}]}"#,
            r#"{"tagOwners":{"tag:ssh":["alice@"]},"ssh":[{"action":"accept","src":["dup@"],"dst":["tag:ssh"],"users":["root"]}]}"#,
            r#"{"tagOwners":{"tag:ssh":["alice@"]},"ssh":[{"action":"accept","src":["alice@"],"dst":["dup@"],"users":["root"]}]}"#,
            r#"{"nodeAttrs":[{"target":["dup@"],"attr":["randomize-client-port"]}],"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}"#,
        ];

        for text in policies {
            let policy = decode(text);
            let error = validate_user_references(Some(&policy), &users)
                .expect_err("every site must surface duplicate-user errors");
            assert!(error.contains("multiple users found"), "{text}: {error}");
            assert!(error.contains("dup@"), "{text}: {error}");

            let single = vec![user(1, "alice", "")];
            assert!(
                validate_user_references(Some(&policy), &single).is_ok(),
                "{text}: one alice user resolves the token"
            );
        }
    }

    #[test]
    fn ambiguous_users_are_sorted_and_deduplicated() {
        let users = vec![
            user(1, "bee", ""),
            user(2, "bee", ""),
            user(3, "aye", ""),
            user(4, "aye", ""),
        ];
        let policy_bytes = br#"{
            "groups": {"group:g": ["bee@", "aye@"]},
            "acls": [
                {"action":"accept","src":["aye@"],"dst":["bee@:*"]},
                {"action":"accept","src":["bee@"],"dst":["aye@:*"]}
            ]
        }"#;
        let manager =
            PolicyManager::new(policy_bytes, users, Vec::new()).expect("boot tolerates ambiguity");

        assert_eq!(
            manager.ambiguous_users(),
            vec![String::from("aye@"), String::from("bee@")]
        );
    }

    #[test]
    fn set_users_returns_change_flags() {
        let default_user = user(1, "user1", "user1@headscale.net");
        let allow = br#"{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}"#;

        let manager = PolicyManager::new(allow, vec![default_user.clone()], Vec::new())
            .expect("an allow-all manager");
        assert_eq!(
            manager
                .set_users(vec![default_user.clone()])
                .expect("same users"),
            (false, false)
        );

        let email_changed = user(1, "user1", "other@headscale.net");
        assert_eq!(
            manager
                .set_users(vec![email_changed])
                .expect("email change"),
            (false, true)
        );

        let mut provider_changed = default_user.clone();
        provider_changed.provider_identifier = Some(String::from("provider-1"));
        assert_eq!(
            manager
                .set_users(vec![provider_changed])
                .expect("provider change"),
            (false, true)
        );

        let ssh_check = br#"{
            "ssh": [{
                "action": "check",
                "src": ["user1@headscale.net"],
                "dst": ["autogroup:self"],
                "users": ["root"]
            }]
        }"#;
        let ssh_manager = PolicyManager::new(ssh_check, vec![default_user.clone()], Vec::new())
            .expect("an SSH manager");
        assert_eq!(
            ssh_manager
                .set_users(vec![default_user.clone()])
                .expect("same users"),
            (false, false)
        );
        assert_eq!(
            ssh_manager
                .set_users(vec![user(1, "renamed", "user1@headscale.net")])
                .expect("rename with SSH"),
            (true, true)
        );
        assert_eq!(
            ssh_manager
                .set_users(vec![user(1, "renamed", "other@headscale.net")])
                .expect("email change with SSH"),
            (true, true)
        );

        // Order is not a change either.
        let u1 = user(1, "u1", "u1@example.com");
        let u2 = user(2, "u2", "u2@example.com");
        let two =
            PolicyManager::new(allow, vec![u1.clone(), u2.clone()], Vec::new()).expect("two users");
        assert_eq!(
            two.set_users(vec![u2, u1]).expect("reordered users"),
            (false, false)
        );
    }

    #[test]
    fn set_users_drops_stale_self_filters() {
        let pol = br#"{
            "groups": {"group:a": ["u1@", "u3@"]},
            "acls": [{"action": "accept", "src": ["group:a"], "dst": ["autogroup:self:*"]}]
        }"#;
        let u1 = user(1, "u1", "");
        let u3 = user(3, "u3", "");
        let x3 = user(3, "x3", "");
        let nodes = vec![
            node(1, "u1-a", "100.64.0.1", &[], Some(1)),
            node(2, "u3-a", "100.64.0.3", &[], Some(3)),
            node(3, "u3-b", "100.64.0.4", &[], Some(3)),
        ];

        let cases = [
            (vec![u1.clone()], vec![u1.clone(), u3.clone()]),
            (vec![u1.clone(), x3], vec![u1, u3]),
        ];

        for (before, after) in cases {
            let manager = PolicyManager::new(pol, before, nodes.clone())
                .expect("a manager before the rename");
            for sample in &nodes {
                let _ = manager.filter_for_node(sample);
                let _ = manager.matchers_for_node(sample);
            }

            let (policy_changed, peers_changed) =
                manager.set_users(after.clone()).expect("a user change");
            assert!(policy_changed, "moved self sources must reach clients");
            assert!(peers_changed);

            let fresh = PolicyManager::new(pol, after, nodes.clone()).expect("a fresh manager");
            for sample in &nodes {
                assert_eq!(
                    manager.filter_for_node(sample),
                    fresh.filter_for_node(sample),
                    "node {} FilterForNode",
                    sample.id
                );
                assert_eq!(
                    matcher_strings(&manager.matchers_for_node(sample)),
                    matcher_strings(&fresh.matchers_for_node(sample)),
                    "node {} MatchersForNode",
                    sample.id
                );
            }
        }
    }

    #[test]
    fn set_users_reports_lost_via_sources() {
        let pol = br#"{
            "tagOwners": {"tag:router": ["u1@"]},
            "grants": [{"src": ["u3@"], "dst": ["10.0.0.0/16"], "via": ["tag:router"], "ip": ["*"]}]
        }"#;
        let u1 = user(1, "u1", "");
        let u3 = user(3, "u3", "");
        let x3 = user(3, "x3", "");
        let router = with_routes(
            node(1, "router", "100.64.0.1", &["tag:router"], None),
            &["10.0.0.0/16"],
            &["10.0.0.0/16"],
        );
        let client = node(2, "u3-a", "100.64.0.3", &[], Some(3));
        let nodes = vec![router.clone(), client];

        let manager = PolicyManager::new(pol, vec![u1.clone(), u3], nodes)
            .expect("a manager with a via source");
        assert!(
            !manager.filter_for_node(&router).is_empty(),
            "the router admits u3 before the rename"
        );

        let (policy_changed, _) = manager.set_users(vec![u1, x3]).expect("a user rename");
        assert!(
            manager.filter_for_node(&router).is_empty(),
            "nobody is named u3 any more"
        );
        assert!(policy_changed, "the withdrawn rule must reach clients");
    }

    #[test]
    fn a_failed_set_users_keeps_the_compiled_policy_and_retries() {
        let users = vec![user(1, "alice", ""), user(2, "bob", "")];
        let nodes = vec![
            node(1, "a1", "100.64.0.1", &[], Some(1)),
            node(2, "a2", "100.64.0.2", &[], Some(1)),
            node(3, "b1", "100.64.0.3", &[], Some(2)),
        ];
        let pol = br#"{
            "acls": [
                {"action": "accept", "src": ["charlie@"], "dst": ["autogroup:self:22"]},
                {"action": "accept", "src": ["bob@"], "dst": ["bob@:*"]}
            ],
            "ssh": [{"action": "accept", "src": ["charlie@"], "dst": ["autogroup:self"], "users": ["root"]}],
            "nodeAttrs": [{"target": ["bob@"], "attr": ["randomize-client-port"]}]
        }"#;

        let manager = PolicyManager::new(pol, users.clone(), nodes.clone()).expect("a manager");
        let before = read_view(&manager, &nodes[0]);

        let mut renamed = users.clone();
        renamed[0].name = String::from("charlie");

        let good = manager.policy_in_force();
        manager.lock().policy = Some(decode(r#"{"tagOwners":{"tag:srv":["tag:missing"]}}"#));
        let error = manager
            .set_users(renamed)
            .expect_err("the corrupt policy fails to compile");
        assert!(error.starts_with("resolving tag owners map: "), "{error}");
        manager.lock().policy = good.policy.clone();

        assert_eq!(
            read_view(&manager, &nodes[0]),
            before,
            "a failed SetUsers must not change compiled results"
        );

        let (changed, peers) = manager
            .set_users(users.clone())
            .expect("reversing the rename");
        assert!(!changed);
        assert!(!peers);
        assert_eq!(
            read_view(&manager, &nodes[0]),
            before,
            "reversing the rename must serve the original results"
        );

        let mut grown = nodes.clone();
        grown.push(node(4, "b2", "100.64.0.4", &[], Some(2)));
        assert!(
            manager
                .set_nodes(grown.clone())
                .expect("the grown node list")
        );

        let fresh = PolicyManager::new(pol, users, grown.clone()).expect("a fresh manager");
        for sample in &grown {
            assert_eq!(
                read_view(&manager, sample),
                read_view(&fresh, sample),
                "node {} after a later write must match a fresh compile",
                sample.given_name
            );
        }
    }

    #[test]
    fn a_failed_set_nodes_keeps_the_compiled_policy_and_retries() {
        let users = vec![user(1, "alice", ""), user(2, "bob", "")];
        let nodes = vec![
            node(1, "a1", "100.64.0.1", &[], Some(1)),
            node(2, "a2", "100.64.0.2", &[], Some(1)),
            node(3, "b1", "100.64.0.3", &[], Some(2)),
        ];
        let pol = br#"{
            "tagOwners": {"tag:srv": ["alice@"]},
            "acls": [{"action": "accept", "src": ["alice@"], "dst": ["alice@:*"]}],
            "ssh": [{"action": "accept", "src": ["alice@"], "dst": ["alice@"], "users": ["root"]}]
        }"#;

        let manager = PolicyManager::new(pol, users.clone(), nodes.clone()).expect("a manager");
        let before = read_view(&manager, &nodes[0]);
        let before_global = filter_text(&manager);

        let mut retagged = nodes.clone();
        retagged[1] = node(2, "a2", "100.64.0.2", &["tag:srv"], None);

        let good = manager.policy_in_force();
        manager.lock().policy = Some(decode(r#"{"tagOwners":{"tag:srv":["tag:missing"]}}"#));
        let error = manager
            .set_nodes(retagged.clone())
            .expect_err("the corrupt policy fails to compile");
        assert!(error.starts_with("resolving tag owners map: "), "{error}");
        manager.lock().policy = good.policy.clone();

        assert_eq!(
            read_view(&manager, &nodes[0]),
            before,
            "a failed SetNodes must not change compiled results"
        );
        assert_eq!(
            filter_text(&manager),
            before_global,
            "a failed SetNodes must not change the global filter"
        );

        assert!(manager.set_nodes(retagged.clone()).expect("the retry"));

        let fresh = PolicyManager::new(pol, users, retagged.clone()).expect("a fresh manager");
        for sample in &retagged {
            let (got_filter, got_ssh) = read_view(&manager, sample);
            let (want_filter, want_ssh) = read_view(&fresh, sample);
            assert_eq!(
                got_filter, want_filter,
                "node {} filter after the retry",
                sample.given_name
            );
            assert_eq!(
                got_ssh, want_ssh,
                "node {} SSH after the retry",
                sample.given_name
            );
        }
    }

    #[test]
    fn set_nodes_fails_by_keeping_the_previous_list_for_retries() {
        let users = vec![user(1, "user1", "")];
        let nodes = vec![node(1, "n1", "100.64.0.1", &[], Some(1))];
        let pol = br#"{
            "tagOwners": {"tag:a": ["user1@"]},
            "acls": [{"action": "accept", "src": ["user1@"], "dst": ["user1@:*"]}]
        }"#;
        let manager = PolicyManager::new(pol, users, nodes.clone()).expect("a manager");

        let mut grown = nodes.clone();
        grown.push(node(2, "n2", "100.64.0.2", &[], Some(1)));

        let good = manager.policy_in_force();
        manager.lock().policy = Some(decode(r#"{"tagOwners":{"tag:a":["tag:missing"]}}"#));
        assert!(manager.set_nodes(grown.clone()).is_err());
        manager.lock().policy = good.policy;

        let generation = manager.nodes_generation();
        assert!(
            manager.set_nodes(grown).expect("the retry"),
            "the retry must recompile, not see the failed input as current"
        );
        assert_eq!(manager.nodes_generation(), generation + 1);
        assert_eq!(
            manager.lock().nodes.len(),
            2,
            "the retry stores the grown node list"
        );
    }

    #[test]
    fn nodes_generation_counts_changing_set_nodes() {
        let users = vec![user(1, "user1", "")];
        let nodes = vec![node(1, "n1", "100.64.0.1", &[], Some(1))];
        let pol = br#"{
            "acls": [{"action": "accept", "src": ["user1@"], "dst": ["user1@:*"]}]
        }"#;
        let manager = PolicyManager::new(pol, users, nodes.clone()).expect("a manager");
        let generation = manager.nodes_generation();

        assert!(
            !manager.set_nodes(nodes.clone()).expect("unchanged"),
            "unchanged nodes must not advance the generation"
        );
        assert_eq!(manager.nodes_generation(), generation);

        let mut added = nodes.clone();
        added.push(node(2, "n2", "100.64.0.2", &[], Some(1)));
        assert!(manager.set_nodes(added).expect("added node"));
        assert_eq!(
            manager.nodes_generation(),
            generation + 1,
            "a changing SetNodes must advance the generation once"
        );
    }

    #[test]
    fn unapproved_routes_keep_the_generation() {
        let users = vec![user(1, "user1", "")];
        let policies = [
            (
                r#"{"acls": [{"action": "accept", "src": ["user1@"], "dst": ["10.77.0.0/24:*"]}]}"#,
                false,
                false,
            ),
            (
                r#"{"acls": [{"action": "accept", "src": ["user1@"], "dst": ["autogroup:self:*"]}]}"#,
                false,
                true,
            ),
            (
                r#"{
                    "tagOwners": {"tag:router": ["user1@"]},
                    "grants": [{"src": ["user1@"], "dst": ["10.77.0.0/24"],
                        "ip": ["*"], "via": ["tag:router"]}]
                }"#,
                true,
                true,
            ),
        ];

        for (policy, router_tagged, needs_per_node) in policies {
            let router = if router_tagged {
                node(1, "router", "100.64.0.1", &["tag:router"], None)
            } else {
                node(1, "router", "100.64.0.1", &[], Some(1))
            };
            let client = node(2, "client", "100.64.0.2", &[], Some(1));
            let nodes = vec![router.clone(), client.clone()];
            let manager =
                PolicyManager::new(policy.as_bytes(), users.clone(), nodes).expect("a manager");
            assert_eq!(
                manager.lock().compiled.needs_per_node_filter(),
                needs_per_node
            );
            let generation = manager.nodes_generation();

            let announced = with_routes(router.clone(), &[], &["10.77.0.0/24"]);
            assert!(
                !manager
                    .set_nodes(vec![announced.clone(), client.clone()])
                    .expect("announced only"),
                "unapproved routes are not policy inputs"
            );
            assert_eq!(manager.nodes_generation(), generation);
            assert_eq!(
                manager
                    .lock()
                    .nodes_by_id
                    .get(&1)
                    .expect("router")
                    .announced_routes,
                vec![prefix("10.77.0.0/24")]
            );

            let approved = with_routes(announced, &["10.77.0.0/24"], &["10.77.0.0/24"]);
            assert!(
                manager
                    .set_nodes(vec![approved, client])
                    .expect("approved route"),
                "approval changes served routes"
            );
            assert_eq!(manager.nodes_generation(), generation + 1);
        }
    }

    #[test]
    fn prefixes_overlap_like_netip() {
        assert!(prefix("10.0.0.0/8").overlaps(prefix("10.1.0.0/16")));
        assert!(!prefix("10.0.0.0/8").overlaps(prefix("11.0.0.0/8")));
        assert!(prefix("0.0.0.0/0").overlaps(prefix("100.64.0.1/32")));
        assert!(!prefix("::/0").overlaps(prefix("100.64.0.1/32")));
        assert!(prefix("10.0.0.0/8").overlaps(prefix("10.0.0.0/8")));

        // Both sides are trimmed to their common width.
        let unmasked = Prefix::from_parts("10.1.2.3".parse().expect("an address"), 8);
        assert!(unmasked.overlaps(prefix("10.0.0.0/8")));

        // An invalid width overlaps nothing, even itself.
        let invalid = Prefix::from_parts("10.0.0.1".parse().expect("an address"), 33);
        assert!(!invalid.overlaps(invalid));
    }

    #[test]
    fn node_policy_changes_ignore_unapproved_routes_and_order() {
        let base = node(1, "n", "100.64.0.1", &[], Some(1));
        assert!(!base.has_policy_change(&base));

        let moved = node(1, "n", "100.64.0.2", &[], Some(1));
        assert!(base.has_policy_change(&moved));

        let other_user = node(1, "n", "100.64.0.1", &[], Some(2));
        assert!(base.has_policy_change(&other_user));

        let tagged = node(1, "n", "100.64.0.1", &["tag:a"], None);
        assert!(base.has_policy_change(&tagged));

        let announced_only = with_routes(base.clone(), &[], &["10.0.0.0/24"]);
        assert!(
            !base.has_policy_change(&announced_only),
            "an unapproved announced route is not a policy input"
        );

        let approved = with_routes(base.clone(), &["10.0.0.0/24"], &["10.0.0.0/24"]);
        assert!(base.has_policy_change(&approved));

        let reordered = with_routes(
            base.clone(),
            &["10.0.0.0/24", "10.1.0.0/24"],
            &["10.0.0.0/24", "10.1.0.0/24"],
        );
        let reordered_again = with_routes(
            base.clone(),
            &["10.1.0.0/24", "10.0.0.0/24"],
            &["10.1.0.0/24", "10.0.0.0/24"],
        );
        assert!(
            !reordered.has_policy_change(&reordered_again),
            "approved routes are compared as an unordered set"
        );

        let first_exit = with_routes(base.clone(), &["0.0.0.0/0", "::/0"], &["0.0.0.0/0", "::/0"]);
        let second_exit = with_routes(base.clone(), &["::/0", "0.0.0.0/0"], &["::/0", "0.0.0.0/0"]);
        assert!(!first_exit.has_policy_change(&second_exit));
    }

    #[test]
    fn changed_cap_map_buffer_reports_the_symmetric_difference() {
        let users = vec![
            user(1, "alice", "alice@example.com"),
            user(2, "bob", "bob@example.org"),
        ];
        let nodes = vec![
            node(1, "alice-laptop", "100.64.0.1", &[], Some(1)),
            node(2, "bob-laptop", "100.64.0.2", &[], Some(2)),
            node(3, "server", "100.64.0.3", &["tag:server"], None),
            node(4, "client", "100.64.0.4", &["tag:client"], None),
            node(5, "prod", "100.64.0.5", &["tag:prod"], None),
        ];
        let tag_owners = r#""tag:server": ["alice@example.com"],
            "tag:client": ["alice@example.com"],
            "tag:prod": ["alice@example.com"]"#;
        let policy_a = format!(
            r#"{{"tagOwners": {{{tag_owners}}},
                "nodeAttrs": [{{"target": ["tag:server"], "attr": ["randomize-client-port"]}}]}}"#
        );
        let policy_b = format!(
            r#"{{"tagOwners": {{{tag_owners}}},
                "nodeAttrs": [{{"target": ["tag:client", "tag:prod"], "attr": ["randomize-client-port"]}}]}}"#
        );

        let manager = PolicyManager::new(policy_a.as_bytes(), users.clone(), nodes.clone())
            .expect("a manager with nodeAttrs");

        let mut initial = manager.nodes_with_changed_cap_map();
        initial.sort_unstable();
        assert_eq!(
            initial,
            vec![3],
            "first build reports every node with a non-empty CapMap"
        );
        assert_eq!(manager.nodes_with_changed_cap_map(), Vec::<i64>::new());

        assert!(
            manager
                .set_policy(policy_b.as_bytes())
                .expect("the swapped targets")
        );
        let mut delta = manager.nodes_with_changed_cap_map();
        delta.sort_unstable();
        assert_eq!(
            delta,
            vec![3, 4, 5],
            "the diff is the symmetric difference of the two maps"
        );
        assert_eq!(manager.nodes_with_changed_cap_map(), Vec::<i64>::new());

        assert!(
            !manager
                .set_policy(policy_b.as_bytes())
                .expect("the same policy bytes")
        );
        assert!(
            manager.nodes_with_changed_cap_map().is_empty(),
            "reloading the same policy must not produce CapMap diffs"
        );

        assert!(manager.node_cap_map(3).is_none());
        assert_eq!(
            cap_names(&manager.node_cap_map(4).expect("client caps")),
            vec!["randomize-client-port"]
        );
        assert_eq!(
            manager.node_cap_map(4).expect("client caps")["randomize-client-port"],
            None
        );
        assert_eq!(
            manager.node_cap_maps().keys().copied().collect::<Vec<_>>(),
            vec![4, 5]
        );

        // The returned maps are defensive copies.
        let mut all = manager.node_cap_maps();
        assert_eq!(
            cap_names(all.get(&4).expect("client caps in the bulk snapshot")),
            vec!["randomize-client-port"]
        );
        all.insert(99, NodeCapMap::new());
        all.get_mut(&4)
            .expect("client caps")
            .insert(String::from("caller-only"), None);
        assert!(manager.node_cap_map(99).is_none());
        assert_eq!(
            cap_names(&manager.node_cap_map(4).expect("client caps")),
            vec!["randomize-client-port"]
        );

        // Removing nodeAttrs clears the map and reports every prior entry.
        let policy_c = format!(r#"{{"tagOwners": {{{tag_owners}}}}}"#);
        assert!(
            manager
                .set_policy(policy_c.as_bytes())
                .expect("no nodeAttrs")
        );
        let mut cleared = manager.nodes_with_changed_cap_map();
        cleared.sort_unstable();
        assert_eq!(cleared, vec![4, 5]);
        assert!(manager.node_cap_map(4).is_none());
        assert!(manager.node_cap_maps().is_empty());
    }

    #[test]
    fn node_cap_maps_for_peers_uses_the_threshold_and_returns_none_without_caps() {
        let users = vec![user(1, "alice", "")];
        let nodes = vec![
            node(1, "a", "100.64.0.1", &[], Some(1)),
            node(2, "b", "100.64.0.2", &[], Some(1)),
            node(3, "c", "100.64.0.3", &[], Some(1)),
        ];
        let manager = PolicyManager::new(
            br#"{"nodeAttrs":[{"target":["*"],"attr":["disable-ipv4"]}]}"#,
            users,
            nodes.clone(),
        )
        .expect("a manager");

        assert!(manager.node_cap_maps_for_peers(&[]).is_none());

        let only_one = manager
            .node_cap_maps_for_peers(&[nodes[0].clone()])
            .expect("one requested peer");
        assert_eq!(only_one.len(), 1);
        assert!(only_one.contains_key(&1));

        // A peer with no caps still yields an empty (non-nil) map below
        // the threshold.
        let missing = manager
            .node_cap_maps_for_peers(&[node(99, "missing", "100.64.0.99", &[], None)])
            .expect("a requested peer without caps");
        assert!(missing.is_empty());

        // At or above the threshold the whole table is copied.
        let above = manager
            .node_cap_maps_for_peers(&[nodes[0].clone(), nodes[1].clone(), nodes[2].clone()])
            .expect("the same count of peers");
        assert_eq!(above.len(), 3);

        let too_many = manager
            .node_cap_maps_for_peers(&[
                nodes[0].clone(),
                node(99, "missing-a", "100.64.0.99", &[], None),
                node(98, "missing-b", "100.64.0.98", &[], None),
            ])
            .expect("above the threshold");
        assert_eq!(
            too_many.len(),
            3,
            "copying the whole table may include unselected entries"
        );

        let no_caps = PolicyManager::new(b"{}", vec![user(1, "alice", "")], nodes.clone())
            .expect("a manager without caps");
        assert!(
            no_caps
                .node_cap_maps_for_peers(&[nodes[0].clone()])
                .is_none()
        );
        assert!(no_caps.node_cap_map(1).is_none());
        assert!(no_caps.node_cap_maps().is_empty());
    }

    #[test]
    fn malformed_next_dns_attrs_are_reported_and_kept_in_the_cap_map() {
        let policy = decode(
            r#"{
                "nodeAttrs": [{
                    "target": ["*"],
                    "attr": ["nextdns:a/b?c", "nextdns:abc123", "nextdns:no-device-info"]
                }]
            }"#,
        );
        assert_eq!(
            malformed_next_dns_attrs(Some(&policy)),
            vec![String::from("nextdns:a/b?c")]
        );

        let edge = decode(
            r#"{
                "nodeAttrs": [{
                    "target": ["*"],
                    "attr": ["nextdns:", "nextdns:a.b_c-1", "nextdns:no-device-info2"]
                }]
            }"#,
        );
        assert_eq!(
            malformed_next_dns_attrs(Some(&edge)),
            vec![String::from("nextdns:")]
        );

        assert!(valid_nextdns_profile("a.b_c-1"));
        assert!(valid_nextdns_profile(&"a".repeat(64)));
        assert!(!valid_nextdns_profile(&"a".repeat(65)));
        assert!(!valid_nextdns_profile(""));
        assert!(!valid_nextdns_profile("a/b"));
        assert!(!valid_nextdns_profile("a?b"));
        assert!(!valid_nextdns_profile("a@b"));
        assert!(!valid_nextdns_profile("aé"));
        assert_eq!(malformed_next_dns_attrs(None), Vec::<String>::new());

        let users = vec![user(1, "alice", "")];
        let nodes = vec![node(1, "laptop", "100.64.0.1", &[], Some(1))];
        let manager = PolicyManager::new(
            br#"{
                "nodeAttrs": [{
                    "target": ["*"],
                    "attr": ["nextdns:a/b?c", "nextdns:abc123"]
                }]
            }"#,
            users,
            nodes,
        )
        .expect("malformed profiles load and stay in the CapMap");
        assert_eq!(
            cap_names(&manager.node_cap_map(1).expect("node caps")),
            vec!["nextdns:a/b?c", "nextdns:abc123"]
        );
    }

    #[test]
    fn ssh_policy_removal_clears_rules_and_rules_are_shared() {
        let users = vec![user(1, "user1", "user1@headscale.net")];
        let nodes = vec![
            node(1, "server", "100.64.0.1", &[], Some(1)),
            node(2, "client", "100.64.0.2", &[], Some(1)),
        ];
        let with_ssh = br#"{
            "acls": [],
            "ssh": [{
                "action": "accept",
                "src":    ["autogroup:member"],
                "dst":    ["autogroup:self"],
                "users":  ["root"]
            }]
        }"#;
        let without_cases = [
            br#"{"acls": []}"#.as_slice(),
            br#"{"acls": [], "ssh": []}"#.as_slice(),
        ];

        for without in without_cases {
            let manager = PolicyManager::new(with_ssh, users.clone(), nodes.clone())
                .expect("a manager with SSH");
            let before = manager.ssh_policy("", &nodes[0]).expect("the SSH policy");
            assert!(
                !before.rules.unwrap_or_default().is_empty(),
                "precondition: server has SSH rules"
            );

            assert!(manager.set_policy(without).expect("removing SSH"));
            let after = manager
                .ssh_policy("", &nodes[0])
                .expect("an empty SSH policy");
            let rules = after
                .rules
                .expect("nil SSHPolicy means unchanged; the rules list is never null");
            assert_eq!(rules, Vec::new());
        }

        let shared_policy = br#"{"ssh": [
            {"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self"], "users": ["a"]},
            {"action": "accept", "src": ["user1@headscale.net"], "dst": ["autogroup:self"], "users": ["b"]}
        ]}"#;
        let manager =
            PolicyManager::new(shared_policy, users, nodes).expect("a manager with two rules");
        let first = manager
            .ssh_policy("", &node(1, "server", "100.64.0.1", &[], Some(1)))
            .expect("first node");
        let second = manager
            .ssh_policy("", &node(2, "client", "100.64.0.2", &[], Some(1)))
            .expect("second node");
        assert_eq!(first.rules.as_ref().map(Vec::len), Some(2));
        assert_eq!(second.rules.as_ref().map(Vec::len), Some(2));
    }

    #[test]
    fn ssh_policy_caches_only_the_managers_own_node_and_compiles_rules_once() {
        let users = vec![user(1, "user1", "user1@headscale.net")];
        let own = node(1, "server", "100.64.0.1", &[], Some(1));
        let policy = br#"{
            "ssh": [{"action": "check", "checkPeriod": "2h",
                "src": ["user1@headscale.net"], "dst": ["autogroup:self"], "users": ["root"]}]
        }"#;
        let manager =
            PolicyManager::new(policy, users, vec![own.clone()]).expect("a manager with SSH");

        // The first call compiles the shared rules with its base URL; the
        // second node reuses them, just as the original's sshRules does.
        let foreign = node(1, "server", "100.64.0.99", &[], Some(1));
        let first = manager
            .ssh_policy("https://first.example", &foreign)
            .expect("foreign node first");
        assert!(
            !manager.lock().ssh_policy_map.contains_key(&1),
            "a view that differs from the manager's copy must not be cached"
        );
        let first_rule = &first.rules.as_ref().expect("rules")[0];
        let action = first_rule.action.as_ref().expect("an action");
        assert!(action.hold_and_delegate.contains("https://first.example/"));

        let own_result = manager
            .ssh_policy("https://second.example", &own)
            .expect("own node");
        assert!(
            manager.lock().ssh_policy_map.contains_key(&1),
            "the manager's own node is cached"
        );
        let own_rule = &own_result.rules.as_ref().expect("rules")[0];
        let own_action = own_rule.action.as_ref().expect("an action");
        assert!(
            own_action
                .hold_and_delegate
                .contains("https://first.example/"),
            "rules are compiled once with the first base URL"
        );

        // A cached node returns its cache even with a different base URL.
        let cached = manager
            .ssh_policy("https://third.example", &own)
            .expect("cached node");
        assert_eq!(cached, own_result);
    }

    #[test]
    #[allow(clippy::too_many_lines)] // global and self cache invalidation, each observed in turn
    fn filter_and_matcher_caches_follow_the_original_invalidation_rules() {
        let users = vec![user(1, "u1", ""), user(2, "u2", "")];
        let global_policy = br#"{"acls":[{"action":"accept","src":["u1@"],"dst":["*:*"]}]}"#;
        let global = PolicyManager::new(
            global_policy,
            users.clone(),
            vec![
                node(1, "u1-a", "100.64.0.1", &[], Some(1)),
                node(2, "u2-a", "100.64.0.2", &[], Some(2)),
            ],
        )
        .expect("a global manager");

        {
            let mut state = global.lock();
            for id in [1, 2, 3] {
                state.filter_rules_map.insert(id, Vec::new());
                state.matchers_for_node_map.insert(id, Vec::new());
            }
        }
        let changed_nodes = vec![
            node(1, "u1-a", "100.64.0.99", &[], Some(1)),
            node(2, "u2-a", "100.64.0.2", &[], Some(2)),
        ];
        {
            let mut state = global.lock();
            invalidate_node_cache(&mut state, &changed_nodes);
            assert_eq!(
                state.filter_rules_map.keys().copied().collect::<Vec<_>>(),
                vec![2],
                "only the changed node's filter cache is dropped"
            );
            assert_eq!(
                state
                    .matchers_for_node_map
                    .keys()
                    .copied()
                    .collect::<Vec<_>>(),
                vec![2]
            );
        }

        // A rewritten node view is not cached.
        let foreign = node(1, "u1-a", "100.64.0.77", &[], Some(1));
        let _ = global.filter_for_node(&foreign);
        assert!(
            !global.lock().filter_rules_map.contains_key(&1),
            "a node whose view differs from the manager's copy is not cached"
        );

        // The global policy returns the compiled matchers directly and does
        // not use the per-node slow path.
        let matchers = global.matchers_for_node(&foreign);
        assert_eq!(
            matcher_strings(&matchers),
            matcher_strings(global.lock().compiled.matchers())
        );
        assert!(global.lock().matchers_for_node_map.contains_key(&2));
        assert!(!global.lock().matchers_for_node_map.contains_key(&1));

        let self_policy = br#"{
            "groups": {"group:a": ["u1@"]},
            "acls": [{"action":"accept","src":["group:a"],"dst":["autogroup:self:*"]}]
        }"#;
        let self_based = PolicyManager::new(
            self_policy,
            users,
            vec![
                node(1, "u1-a", "100.64.0.1", &[], Some(1)),
                node(2, "u1-b", "100.64.0.3", &[], Some(1)),
                node(3, "u2-a", "100.64.0.4", &[], Some(2)),
            ],
        )
        .expect("an autogroup:self manager");
        assert!(self_based.lock().compiled.needs_per_node_filter());

        let own = node(1, "u1-a", "100.64.0.1", &[], Some(1));
        let foreign_self = node(1, "u1-a", "100.64.0.77", &[], Some(1));
        let _ = self_based.matchers_for_node(&foreign_self);
        assert!(!self_based.lock().matchers_for_node_map.contains_key(&1));
        let _ = self_based.matchers_for_node(&own);
        assert!(self_based.lock().matchers_for_node_map.contains_key(&1));

        {
            let mut state = self_based.lock();
            for id in [1, 2, 3, 4] {
                state.filter_rules_map.insert(id, Vec::new());
                state.matchers_for_node_map.insert(id, Vec::new());
            }
        }
        let changed_u1 = vec![
            node(1, "u1-a", "100.64.0.88", &[], Some(1)),
            node(2, "u1-b", "100.64.0.3", &[], Some(1)),
            node(3, "u2-a", "100.64.0.4", &[], Some(2)),
        ];
        {
            let mut state = self_based.lock();
            invalidate_node_cache(&mut state, &changed_u1);
            assert_eq!(
                state.filter_rules_map.keys().copied().collect::<Vec<_>>(),
                vec![3],
                "u1's nodes are dropped, u2's kept, and the gone node drops"
            );
            assert_eq!(
                state
                    .matchers_for_node_map
                    .keys()
                    .copied()
                    .collect::<Vec<_>>(),
                vec![3]
            );
        }

        let retagged = vec![
            node(1, "u1-a", "100.64.0.88", &["tag:other"], None),
            node(2, "u1-b", "100.64.0.3", &[], Some(1)),
            node(3, "u2-a", "100.64.0.4", &[], Some(2)),
        ];
        {
            let mut state = self_based.lock();
            for id in [1, 2, 3] {
                state.filter_rules_map.insert(id, Vec::new());
            }
            invalidate_node_cache(&mut state, &retagged);
            assert_eq!(
                state.filter_rules_map.keys().copied().collect::<Vec<_>>(),
                vec![1, 3],
                "a tag-status change invalidates the remaining untagged node of \
                 the old user; the retagged node is now tagged on the new side"
            );
        }
    }

    #[test]
    fn node_cap_tags_and_routes_answer_as_the_owners_module_does() {
        let users = vec![user(1, "alice", "alice@example.com")];
        let router = node(1, "router", "100.64.0.1", &["tag:router"], None);
        let policy = br#"{
            "tagOwners": {
                "tag:router": ["alice@example.com"],
                "tag:child": ["tag:router"]
            },
            "autoApprovers": {
                "routes": {"10.0.0.0/8": ["tag:router"]},
                "exitNode": ["tag:router"]
            },
            "acls": [{"action":"accept","src":["*"],"dst":["*:*"]}]
        }"#;
        let manager =
            PolicyManager::new(policy, users.clone(), vec![router.clone()]).expect("a manager");

        assert!(manager.tag_exists("tag:router"));
        assert_eq!(
            manager.policy_tags(),
            vec![String::from("tag:child"), String::from("tag:router")]
        );
        assert_eq!(
            manager.undefined_tag(&[String::from("tag:router"), String::from("tag:missing")]),
            Some(String::from("tag:missing"))
        );
        assert_eq!(
            manager.tags_owned_by_tags(&[String::from("tag:router")]),
            vec![String::from("tag:child"), String::from("tag:router")]
        );
        assert!(manager.tag_owned_by_tags("tag:child", &[String::from("tag:router")]));
        assert!(!manager.tag_owned_by_tags("tag:other", &[String::from("tag:router")]));
        assert!(manager.user_can_have_tag(&users[0], "tag:router"));
        assert!(!manager.user_can_have_tag(&users[0], "tag:child"));
        assert!(
            !manager.node_can_have_tag(&router, "tag:router"),
            "a tagged node carries no user and its IP is not in the user-owned set"
        );
        let pending = node(9, "pending", "100.64.0.9", &[], Some(1));
        assert!(
            manager.node_can_have_tag(&pending, "tag:router"),
            "an unregistered node proves ownership through its user"
        );
        assert!(!manager.node_can_have_tag(&pending, "tag:child"));

        assert!(
            manager.node_can_approve_route(&router, prefix("10.0.0.0/8")),
            "the exact approved prefix"
        );
        assert!(
            manager.node_can_approve_route(&router, prefix("10.1.0.0/16")),
            "a subnet of an approved prefix"
        );
        assert!(!manager.node_can_approve_route(&router, prefix("11.0.0.0/8")));
        assert!(
            manager.node_can_approve_route(&router, prefix("0.0.0.0/0")),
            "an exit route from the exit set"
        );
        assert!(manager.node_can_approve_route(&router, prefix("::/0")));
    }

    #[test]
    fn an_exit_route_is_answered_from_the_exit_set_only() {
        let no_exit = PolicyManager::new(
            br#"{
                "tagOwners": {"tag:router": ["alice@example.com"]},
                "autoApprovers": {"routes": {"0.0.0.0/0": ["tag:router"]}},
                "acls": [{"action":"accept","src":["*"],"dst":["*:*"]}]
            }"#,
            vec![user(1, "alice", "alice@example.com")],
            vec![node(1, "router", "100.64.0.1", &["tag:router"], None)],
        )
        .expect("a manager with a routes-only exit");
        assert!(
            !no_exit.node_can_approve_route(
                &node(1, "router", "100.64.0.1", &["tag:router"], None),
                prefix("0.0.0.0/0")
            ),
            "an exit route is answered from the exit set, never the routes map"
        );
    }

    #[test]
    fn ssh_check_params_matches_the_original_table() {
        let users = vec![
            user(1, "user1", "user1@example.com"),
            user(2, "user2", "user2@example.com"),
        ];
        let nodes = vec![
            node(1, "user1-device", "100.64.0.1", &[], Some(1)),
            node(2, "user2-device", "100.64.0.2", &[], Some(2)),
            node(3, "tagged-server", "100.64.0.3", &["tag:server"], None),
        ];

        let check = |policy: &str, src: i64, dst: i64, local_user: &str| -> (i64, bool) {
            let manager = PolicyManager::new(policy.as_bytes(), users.clone(), nodes.clone())
                .expect("a check policy");
            manager.ssh_check_params(src, dst, local_user)
        };

        let two_hours = 2 * 60 * 60 * 1_000_000_000_i64;
        let three_hours = 3 * 60 * 60 * 1_000_000_000_i64;
        let six_hours = 6 * 60 * 60 * 1_000_000_000_i64;
        let twelve_hours = 12 * 60 * 60 * 1_000_000_000_i64;

        let explicit = r#"{
            "tagOwners": {"tag:server": ["user1@"]},
            "ssh": [{"action": "check", "checkPeriod": "2h", "src": ["user2@"],
                "dst": ["tag:server"], "users": ["autogroup:nonroot"]}]
        }"#;
        assert_eq!(check(explicit, 2, 3, "alice"), (two_hours, true));
        assert_eq!(check(explicit, 2, 3, "root"), (0, false));
        assert_eq!(check(explicit, 1, 3, "alice"), (0, false));
        assert_eq!(check(explicit, 2, 2, "alice"), (0, false));
        assert_eq!(check(explicit, 2, 3, ""), (0, false));
        assert_eq!(check(explicit, 9, 9, "alice"), (0, false));

        let group = r#"{
            "groups": {"group:ops": ["user2@", "ghost@"]},
            "tagOwners": {"tag:server": ["user1@"]},
            "ssh": [{"action": "check", "checkPeriod": "2h", "src": ["group:ops"],
                "dst": ["tag:server"], "users": ["autogroup:nonroot"]}]
        }"#;
        assert_eq!(check(group, 2, 3, "alice"), (two_hours, true));

        let default = r#"{
            "tagOwners": {"tag:server": ["user1@"]},
            "ssh": [{"action": "check", "src": ["user2@"],
                "dst": ["tag:server"], "users": ["autogroup:nonroot"]}]
        }"#;
        assert_eq!(check(default, 2, 3, "alice"), (twelve_hours, true));

        let always = r#"{
            "tagOwners": {"tag:server": ["user1@"]},
            "ssh": [{"action": "check", "checkPeriod": "always", "src": ["user2@"],
                "dst": ["tag:server"], "users": ["autogroup:nonroot"]}]
        }"#;
        assert_eq!(check(always, 2, 3, "alice"), (0, true));

        let accept = r#"{
            "tagOwners": {"tag:server": ["user1@"]},
            "ssh": [{"action": "accept", "src": ["user2@"],
                "dst": ["tag:server"], "users": ["autogroup:nonroot"]}]
        }"#;
        assert_eq!(check(accept, 2, 3, "alice"), (0, false));

        let self_rule = r#"{
            "ssh": [{"action": "check", "checkPeriod": "6h", "src": ["user1@"],
                "dst": ["autogroup:self"], "users": ["autogroup:nonroot"]}]
        }"#;
        assert_eq!(check(self_rule, 1, 1, "alice"), (six_hours, true));
        assert_eq!(check(self_rule, 1, 2, "alice"), (0, false));
        assert_eq!(check(self_rule, 1, 1, "root"), (0, false));

        let literal = r#"{
            "tagOwners": {"tag:server": ["user1@"]},
            "ssh": [{"action": "check", "checkPeriod": "3h", "src": ["user2@"],
                "dst": ["tag:server"], "users": ["deploy"]}]
        }"#;
        assert_eq!(check(literal, 2, 3, "other"), (0, false));
        assert_eq!(check(literal, 2, 3, "deploy"), (three_hours, true));

        let root_rule = r#"{
            "tagOwners": {"tag:server": ["user1@"]},
            "ssh": [{"action": "check", "checkPeriod": "3h", "src": ["user2@"],
                "dst": ["tag:server"], "users": ["root"]}]
        }"#;
        assert_eq!(check(root_rule, 2, 3, "root"), (three_hours, true));
        assert_eq!(check(root_rule, 2, 3, "alice"), (0, false));

        let overlap = r#"{
            "tagOwners": {"tag:server": ["user1@"]},
            "ssh": [
                {"action": "check", "checkPeriod": "12h", "src": ["user1@"],
                    "dst": ["tag:server"], "users": ["localpart:*@example.com"]},
                {"action": "check", "checkPeriod": "always", "src": ["user1@"],
                    "dst": ["autogroup:self"], "users": ["root"]}
            ]
        }"#;
        assert_eq!(check(overlap, 1, 1, "root"), (0, true));
        assert_eq!(check(overlap, 1, 1, "user1"), (twelve_hours, true));
        assert_eq!(check(overlap, 1, 1, "user2"), (0, false));
        assert_eq!(check(overlap, 1, 3, "user1"), (twelve_hours, true));

        let localpart_case = r#"{
            "ssh": [{"action": "check", "checkPeriod": "6h", "src": ["user1@"],
                "dst": ["autogroup:self"], "users": ["localpart:*@EXAMPLE.COM"]}]
        }"#;
        assert_eq!(check(localpart_case, 1, 1, "user1"), (six_hours, true));
        assert_eq!(check(localpart_case, 1, 1, "alice"), (0, false));
    }

    #[test]
    fn ssh_check_params_does_not_panic_on_an_unhydrated_owner() {
        let users = vec![user(1, "user1", "user1@headscale.net")];
        let nodes = vec![
            node(1, "user1-src", "100.64.0.1", &[], Some(1)),
            node(2, "user1-dst", "100.64.0.2", &[], Some(1)),
        ];
        let policy = r#"{
            "ssh": [{"action": "check", "src": ["user1@headscale.net"],
                "dst": ["autogroup:self"], "users": ["root"]}]
        }"#;
        let manager =
            PolicyManager::new(policy.as_bytes(), users.clone(), nodes.clone()).expect("a manager");
        // The port cannot drop the hydrated association; the closest shape
        // is a node whose user_id names no user in the manager's list.
        let unhydrated = node(2, "user1-dst", "100.64.0.2", &[], Some(99));
        assert!(
            manager
                .set_nodes(vec![nodes[0].clone(), unhydrated])
                .expect("the updated node list")
        );
        let _ = manager.ssh_check_params(1, 2, "alice");
    }

    #[test]
    fn prepare_install_and_restore_policy_round_trip() {
        let users = vec![user(1, "user1", "user1@headscale.net")];
        let nodes = vec![node(1, "node", "100.64.0.1", &[], Some(1))];
        let policy_bytes = br#"{"acls":[{"action":"accept","src":["user1@"],"dst":["*:*"]}]}"#;

        let prepared =
            PolicyManager::prepare_policy(policy_bytes, &users, &nodes).expect("a prepared policy");
        let manager =
            PolicyManager::new(b"{}", users.clone(), nodes.clone()).expect("the allow-all manager");
        let before = filter_text(&manager);

        assert!(manager.install_policy(&prepared).expect("the install"));
        let fresh = PolicyManager::new(policy_bytes, users.clone(), nodes.clone()).expect("fresh");
        assert_eq!(manager.filter().0, fresh.filter().0);
        assert_eq!(
            matcher_strings(&manager.filter().1),
            matcher_strings(&fresh.filter().1)
        );
        assert_ne!(filter_text(&manager), before);

        let snapshot = manager.policy_in_force();
        assert!(manager.set_policy(b"{}").expect("allow-all again"));
        assert_eq!(filter_text(&manager), before);
        assert!(manager.restore_policy(&snapshot).expect("the restore"));
        assert_eq!(filter_text(&manager), filter_text(&fresh));
        assert!(
            !manager
                .restore_policy(&snapshot)
                .expect("same policy again")
        );

        assert_eq!(
            PolicyManager::prepare_policy(b"", &users, &nodes).unwrap_err(),
            ERR_POLICY_EMPTY
        );
        let error = PolicyManager::prepare_policy(b"{", &users, &nodes).unwrap_err();
        assert!(error.starts_with("parsing policy: "), "{error}");

        // A prepared policy is checked against the manager's current users.
        let ambiguous_users = vec![
            user(1, "user1", "user1@headscale.net"),
            user(2, "user1", ""),
        ];
        let group_prepared = PolicyManager::prepare_policy(
            br#"{
                "groups": {"group:a": ["user1@"]},
                "acls": [{"action":"accept","src":["group:a"],"dst":["*:*"]}]
            }"#,
            &users,
            &nodes,
        )
        .expect("a policy prepared before the duplicate user appeared");
        let target = PolicyManager::new(b"{}", ambiguous_users, nodes.clone())
            .expect("a manager with ambiguous users");
        let target_before = filter_text(&target);
        let error = target
            .install_policy(&group_prepared)
            .expect_err("the install refuses ambiguity");
        assert!(
            error.starts_with("validating policy user references: "),
            "{error}"
        );
        assert!(error.contains("multiple users found"), "{error}");
        assert_eq!(filter_text(&target), target_before);

        // A compile failure leaves the previous policy in force.
        let broken = PreparedPolicy {
            policy: Some(decode(r#"{"tagOwners":{"tag:srv":["tag:missing"]}}"#)),
        };
        let error = manager
            .install_policy(&broken)
            .expect_err("the corrupt policy fails to compile");
        assert!(error.starts_with("resolving tag owners map: "), "{error}");
        assert_eq!(filter_text(&manager), filter_text(&fresh));

        let error = manager
            .restore_policy(&broken)
            .expect_err("the corrupt policy fails to compile");
        assert!(error.starts_with("resolving tag owners map: "), "{error}");
        assert_eq!(filter_text(&manager), filter_text(&fresh));

        let empty = PreparedPolicy { policy: None };
        assert!(
            manager
                .install_policy(&empty)
                .expect("installing no policy")
        );
        assert!(
            !manager
                .install_policy(&empty)
                .expect("installing no policy again")
        );
    }

    #[test]
    fn via_routes_self_and_grant_shapes() {
        let users = vec![user(1, "user1", "user1@headscale.net")];
        let viewer = node(1, "a", "100.64.0.1", &[], Some(1));
        let router = with_routes(
            node(2, "router", "100.64.0.2", &["tag:router"], None),
            &["10.0.0.0/24"],
            &["10.0.0.0/24"],
        );
        let policy = r#"{
            "tagOwners": {"tag:router": ["user1@"]},
            "grants": [{"src": ["user1@"], "dst": ["10.0.0.0/24"], "ip": ["*"], "via": ["tag:router"]}]
        }"#;
        let manager = PolicyManager::new(
            policy.as_bytes(),
            users.clone(),
            vec![viewer.clone(), router.clone()],
        )
        .expect("a via manager");

        let self_pair = manager.via_routes_for_peer(&router, &router);
        assert_eq!(self_pair, ViaRouteResult::default());
        let viewer_not_source = PolicyManager::new(
            policy.as_bytes(),
            users,
            vec![viewer.clone(), router.clone()],
        )
        .expect("a via manager")
        .via_routes_for_peer(&node(3, "other", "100.64.0.3", &[], Some(2)), &router);
        assert_eq!(viewer_not_source, ViaRouteResult::default());

        let through = manager.via_routes_for_peer(&viewer, &router);
        assert_eq!(through.include, vec![prefix("10.0.0.0/24")]);
        assert_eq!(through.exclude, Vec::new());
        assert_eq!(through.use_primary, Vec::new());

        // No via grant at all short-circuits.
        let plain = r#"{
            "tagOwners": {"tag:router": ["user1@"]},
            "acls": [{"action": "accept", "src": ["user1@"], "dst": ["10.0.0.0/24:*"]}]
        }"#;
        let no_via = PolicyManager::new(
            plain.as_bytes(),
            vec![user(1, "user1", "user1@headscale.net")],
            vec![node(1, "a", "100.64.0.1", &[], Some(1)), router.clone()],
        )
        .expect("a manager without via grants");
        assert_eq!(
            no_via.via_routes_for_peer(&node(1, "a", "100.64.0.1", &[], Some(1)), &router),
            ViaRouteResult::default()
        );
    }

    #[test]
    fn a_failed_router_session_callback_skips_unavailable_routers() {
        let users = vec![user(1, "alice", "")];
        let nodes = vec![
            node(1, "group", "100.64.0.1", &["tag:group"], None),
            approved(with_routes(
                node(2, "router-a", "100.64.0.2", &["tag:router"], None),
                &["10.0.0.0/24"],
                &["10.0.0.0/24"],
            )),
            approved(with_routes(
                node(3, "router-b", "100.64.0.3", &["tag:router"], None),
                &["10.0.0.0/24"],
                &["10.0.0.0/24"],
            )),
        ];
        let policy = r#"{
            "tagOwners": {"tag:group": ["alice@"], "tag:router": ["alice@"]},
            "grants": [{"src": ["tag:group"], "dst": ["10.0.0.0/24"], "ip": ["*"], "via": ["tag:router"]}]
        }"#;
        let manager =
            PolicyManager::new(policy.as_bytes(), users, nodes.clone()).expect("a manager");

        let earlier = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:01Z")
            .expect("a timestamp")
            .with_timezone(&Utc);
        let later = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:02Z")
            .expect("a timestamp")
            .with_timezone(&Utc);
        manager.set_router_session(Some(Box::new(move |id| match id {
            2 => Some(later),
            3 => Some(earlier),
            _ => None,
        })));

        let primary = manager.via_routes_for_peer(&nodes[0], &nodes[2]);
        assert_eq!(primary.include, vec![prefix("10.0.0.0/24")]);
        let other = manager.via_routes_for_peer(&nodes[0], &nodes[1]);
        assert_eq!(other.include, Vec::new());
        assert_eq!(other.exclude, vec![prefix("10.0.0.0/24")]);
    }

    /// A router not approved to be on the tailnet is no candidate: nothing is
    /// elected, and every via-tagged peer advertising the prefix keeps it.
    #[test]
    fn unapproved_routers_are_no_candidates_of_the_via_election() {
        let users = vec![user(1, "alice", "")];
        let nodes = vec![
            node(1, "group", "100.64.0.1", &["tag:group"], None),
            with_routes(
                node(2, "router-a", "100.64.0.2", &["tag:router"], None),
                &["10.0.0.0/24"],
                &["10.0.0.0/24"],
            ),
            with_routes(
                node(3, "router-b", "100.64.0.3", &["tag:router"], None),
                &["10.0.0.0/24"],
                &["10.0.0.0/24"],
            ),
        ];
        let policy = r#"{
            "tagOwners": {"tag:group": ["alice@"], "tag:router": ["alice@"]},
            "grants": [{"src": ["tag:group"], "dst": ["10.0.0.0/24"], "ip": ["*"], "via": ["tag:router"]}]
        }"#;
        let manager =
            PolicyManager::new(policy.as_bytes(), users, nodes.clone()).expect("a manager");

        for peer in &nodes[1..] {
            let routes = manager.via_routes_for_peer(&nodes[0], peer);

            assert_eq!(routes.include, vec![prefix("10.0.0.0/24")]);
            assert_eq!(routes.exclude, Vec::new());
        }
    }

    /// SaaS elects one router per prefix per viewer: two via grants with
    /// different tags covering one prefix do not each elect their own winner
    /// and demote the other's.
    #[test]
    fn the_via_election_elects_once_per_prefix_over_every_matching_grant() {
        let users = vec![user(1, "alice", "")];
        let nodes = vec![
            node(1, "group", "100.64.0.1", &["tag:group"], None),
            approved(with_routes(
                node(2, "router-a", "100.64.0.2", &["tag:router-a"], None),
                &["10.0.0.0/24"],
                &["10.0.0.0/24"],
            )),
            approved(with_routes(
                node(3, "router-b", "100.64.0.3", &["tag:router-b"], None),
                &["10.0.0.0/24"],
                &["10.0.0.0/24"],
            )),
        ];
        let policy = r#"{
            "tagOwners": {
                "tag:group": ["alice@"],
                "tag:router-a": ["alice@"],
                "tag:router-b": ["alice@"]
            },
            "grants": [
                {"src": ["tag:group"], "dst": ["10.0.0.0/24"], "ip": ["*"], "via": ["tag:router-a"]},
                {"src": ["tag:group"], "dst": ["10.0.0.0/24"], "ip": ["*"], "via": ["tag:router-b"]}
            ]
        }"#;
        let manager =
            PolicyManager::new(policy.as_bytes(), users, nodes.clone()).expect("a manager");

        // The lowest ID is elected once, over both grants' candidates. The
        // other grant's exclusion of the winner stays, as in the original:
        // the passes only move an entry from Include to Exclude.
        let winner = manager.via_routes_for_peer(&nodes[0], &nodes[1]);
        assert_eq!(winner.include, vec![prefix("10.0.0.0/24")]);
        assert_eq!(winner.exclude, vec![prefix("10.0.0.0/24")]);

        let other = manager.via_routes_for_peer(&nodes[0], &nodes[2]);
        assert_eq!(other.include, Vec::new());
        assert_eq!(other.exclude, vec![prefix("10.0.0.0/24")]);
    }

    #[test]
    fn concurrent_readers_and_writers_share_the_manager_safely() {
        fn assert_send_sync<T: Send + Sync>() {}

        assert_send_sync::<PolicyManager>();

        let users = vec![
            user(1, "alice", "alice@example.com"),
            user(2, "bob", "bob@example.org"),
        ];
        let nodes = vec![
            node(1, "alice-laptop", "100.64.0.1", &[], Some(1)),
            with_routes(
                node(2, "router", "100.64.0.2", &["tag:router"], None),
                &["10.0.0.0/24", "0.0.0.0/0", "::/0"],
                &["10.0.0.0/24", "0.0.0.0/0", "::/0"],
            ),
            node(3, "server", "100.64.0.3", &["tag:server"], None),
        ];
        let policies = [
            br#"{
                "tagOwners": {"tag:router": ["alice@example.com"], "tag:server": ["alice@example.com"]},
                "grants": [{"src": ["alice@example.com"], "dst": ["10.0.0.0/24"],
                    "ip": ["*"], "via": ["tag:router"]}],
                "acls": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:server:*"]}],
                "ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:server"], "users": ["root"]}],
                "nodeAttrs": [{"target": ["tag:server"], "attr": ["randomize-client-port"]}]
            }"#
            .as_slice(),
            br#"{
                "tagOwners": {"tag:router": ["alice@example.com"], "tag:server": ["alice@example.com"]},
                "grants": [{"src": ["alice@example.com"], "dst": ["autogroup:internet"],
                    "ip": ["*"], "via": ["tag:router"]}],
                "acls": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]}],
                "ssh": [{"action": "check", "checkPeriod": "2h", "src": ["alice@example.com"],
                    "dst": ["autogroup:self"], "users": ["autogroup:nonroot"]}],
                "nodeAttrs": [{"target": ["tag:router"], "attr": ["disable-ipv4"]}]
            }"#
            .as_slice(),
        ];
        let manager = Arc::new(
            PolicyManager::new(policies[0], users.clone(), nodes.clone()).expect("a manager"),
        );

        let mut handles = Vec::new();
        for _ in 0..4 {
            let manager = Arc::clone(&manager);
            let users = users.clone();
            let nodes = nodes.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..50 {
                    let _ = manager.filter();
                    for sample in &nodes {
                        let _ = manager.filter_for_node(sample);
                        let _ = manager.matchers_for_node(sample);
                        let _ = manager.ssh_policy("https://hs.example", sample);
                        let _ = manager.node_cap_map(sample.id);
                        let _ = manager.node_needs_peer_recompute(sample);
                        let _ = manager.node_is_via_target(sample);
                    }
                    let _ = manager.via_routes_for_peer(&nodes[0], &nodes[1]);
                    let _ = manager.ssh_check_params(1, 1, "alice");
                    let _ = manager.build_peer_map(&nodes);
                    let _ = manager.node_cap_maps_for_peers(&nodes);
                    let _ = manager.nodes_with_changed_cap_map();
                    for policy in &policies {
                        let _ = manager.set_policy(policy);
                    }
                    let _ = manager.set_users(users.clone());
                    let _ = manager.set_nodes(nodes.clone());
                    let _ = manager.nodes_generation();
                }
            }));
        }
        for handle in handles {
            handle.join().expect("a worker thread");
        }

        let final_policy =
            PolicyManager::new(policies[1], users, nodes.clone()).expect("the final fresh manager");
        manager.set_policy(policies[1]).expect("the final policy");
        assert_eq!(filter_text(&manager), filter_text(&final_policy));
        for sample in &nodes {
            assert_eq!(
                manager.filter_for_node(sample),
                final_policy.filter_for_node(sample)
            );
        }
    }

    #[test]
    fn via_routes_does_not_mutate_the_policy_grants() {
        let users = vec![user(1, "user1", "user1@headscale.net")];
        let nodes = vec![
            node(1, "a", "100.64.0.1", &[], Some(1)),
            with_routes(
                node(2, "b", "100.64.0.2", &["tag:router"], None),
                &["10.0.0.0/24"],
                &["10.0.0.0/24"],
            ),
        ];
        let policy = br#"{
            "tagOwners": {"tag:router": ["user1@headscale.net"]},
            "grants": [
                {"src": ["*"], "dst": ["*"], "ip": ["tcp:22"]},
                {"src": ["user1@headscale.net"], "dst": ["10.0.0.0/24"], "ip": ["*"], "via": ["tag:router"]}
            ],
            "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
        }"#;
        let manager = PolicyManager::new(policy, users, nodes.clone()).expect("a manager");
        let before = format!("{:?}", manager.lock().policy);
        let before_result = manager.via_routes_for_peer(&nodes[0], &nodes[1]);
        let manager = Arc::new(manager);
        let mut threads = Vec::new();
        for _ in 0..8 {
            let manager = Arc::clone(&manager);
            let viewer = nodes[0].clone();
            let peer = nodes[1].clone();
            threads.push(std::thread::spawn(move || {
                for _ in 0..50 {
                    let _ = manager.via_routes_for_peer(&viewer, &peer);
                }
            }));
        }
        for thread in threads {
            thread.join().expect("a reader thread");
        }
        assert_eq!(format!("{:?}", manager.lock().policy), before);
        assert_eq!(
            manager.via_routes_for_peer(&nodes[0], &nodes[1]),
            before_result
        );
    }

    #[test]
    fn debug_string_renders_the_manager_state_deterministically() {
        let users = vec![user(1, "alice", "alice@example.com")];
        let nodes = vec![with_routes(
            node(1, "router", "100.64.0.1", &["tag:router"], None),
            &["10.0.0.0/24"],
            &["10.0.0.0/24"],
        )];
        let policy = br#"{
            "tagOwners": {"tag:router": ["alice@example.com"]},
            "autoApprovers": {"routes": {"10.0.0.0/24": ["tag:router"]}, "exitNode": ["tag:router"]},
            "acls": [{"action": "accept", "src": ["tag:router"], "dst": ["*:*"]}]
        }"#;
        let manager = PolicyManager::new(policy, users, nodes).expect("a manager");
        let text = manager.debug_string();
        assert!(text.starts_with("PolicyManager (v2):"), "{text}");
        assert!(text.contains("AutoApprover (1):"), "{text}");
        assert!(text.contains("TagOwner (1):"), "{text}");
        assert!(text.contains("\ttag:router:"), "{text}");
        assert!(text.contains("Nodes:"), "{text}");
        assert!(text.contains("router ipv4=Some(100.64.0.1)"), "{text}");
        assert_eq!(text, manager.debug_string());

        let empty = PolicyManager::new(&[], Vec::new(), Vec::new()).expect("empty");
        let empty_text = empty.debug_string();
        assert!(
            empty_text.starts_with("PolicyManager (v2):"),
            "{empty_text}"
        );
        assert!(!empty_text.contains("Compiled filter:"), "{empty_text}");
    }
}
