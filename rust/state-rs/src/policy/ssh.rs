//! The SSH policy: `Policy.compileSSHRules` and `sshPolicyForNode`
//! (`filter.go:340-720`).
//!
//! `ssh` rules become `tailcfg.SSHPolicy` per node: the list of rules the
//! client evaluates for an incoming SSH connection. The original compiles the
//! whole policy once into `compiledSSHRule`s and then filters them per node;
//! this module keeps that split.
//!
//! # What is compiled
//!
//! - A rule's sources resolve like any aliases, except that a failing alias is
//!   skipped while the others still contribute (the original logs the error and
//!   keeps the set); a rule whose source set is empty is left out before its
//!   action is examined.
//! - `autogroup:self` destinations are separated from the other destinations.
//!   `otherDests` produce a single destination set and the rules for a node
//!   inside it; `autogroup:self` produces per-source-user rules.
//! - The SSH user map starts with `autogroup:nonroot` → `"*" = "="`, `root`
//!   → `"root"` (or `""` when unlisted), every literal user mapped to itself,
//!   and finally `"0" = ""` so a numeric login cannot reach uid 0.
//! - Canonical `localpart:*@<domain>` entries add per-user rules mapping the
//!   matching users' email local-part to itself, and let a source node reach
//!   its own user's devices (`hasLocalpart`).
//! - `accept` allows the three forwarding modes; `check` holds the connection
//!   at `{baseURL}/machine/ssh/action/$SRC_NODE_ID/to/$DST_NODE_ID?local_user=$LOCAL_USER`.
//! - Check rules sort before accept rules, stably, when the rules for a node
//!   are assembled.
//!
//! # What is not here
//!
//! `PolicyManager.SSHPolicy`'s per-node cache and `SSHCheckParams` (resolving
//! a check rule's period for a callback) live in [`crate::policy::manager`];
//! `sshTests` evaluation lives in [`crate::policy::sshtest`].
//!
//! # The oracle
//!
//! `rust/harness/goread/cmd/huscan -ssh` runs the original's
//! `NewPolicyManager` and asks `SSHPolicy("https://unused", node.View())` for
//! every node of the capture's topology;
//! `rust/state-rs/tests/policy_ssh.rs` does the same over this module and
//! compares the dumps, over `ssh_results/` and its `forwarding/` subdirectory.

use std::collections::BTreeMap;
use std::net::IpAddr;

use tailcfg_rs::{SSHAction, SSHPolicy, SSHPrincipal, SSHRule};

use crate::policy::compile::{Node, User, resolve_alias};
use crate::policy::ipset::{IpSet, IpSetBuilder};
use crate::policy::types::{Alias, Policy, Ssh, SshAction, SshCheckPeriod};

/// `SSHCheckPeriodDefault` (`types.go:75`): 12 hours, in Go's
/// `time.Duration` nanoseconds — what a `check` rule without `checkPeriod`
/// uses.
pub const SSH_CHECK_PERIOD_DEFAULT_NS: i64 = 12 * 3_600 * 1_000_000_000;

/// `checkPeriodFromRule` (`filter.go:223`): the configured period of a rule,
/// the default when absent, and 0 for `always` (check every session).
#[must_use]
pub(crate) fn check_period_from_rule(rule: &Ssh) -> i64 {
    match rule.check_period {
        None => SSH_CHECK_PERIOD_DEFAULT_NS,
        Some(SshCheckPeriod::Always) => 0,
        Some(SshCheckPeriod::Duration(nanoseconds)) => nanoseconds,
    }
}

/// `sshAccept` (`filter.go:210`): accept with all forwarding allowed.
fn ssh_accept() -> SSHAction {
    SSHAction {
        accept: true,
        allow_agent_forwarding: true,
        allow_local_port_forwarding: true,
        allow_remote_port_forwarding: true,
        ..SSHAction::default()
    }
}

/// `sshCheck` (`filter.go:228`): hold the connection at the server's verdict
/// URL. The client expands the placeholders before fetching it.
fn ssh_check(base_url: &str) -> SSHAction {
    SSHAction {
        hold_and_delegate: format!(
            "{base_url}/machine/ssh/action/$SRC_NODE_ID/to/$DST_NODE_ID?local_user=$LOCAL_USER"
        ),
        ..SSHAction::default()
    }
}

/// The sources of one SSH rule, `sshSources` (`filter.go:276`): the resolved
/// address set, the source users in order, their per-user principals, and the
/// tagged principals with their per-tag duplication.
#[derive(Clone, Debug, Default)]
struct SshSources {
    ips: IpSet,
    user_ids: Vec<i64>,
    principals_by_user: BTreeMap<i64, Vec<SSHPrincipal>>,
    tagged_principals: Vec<SSHPrincipal>,
    all_principals: Vec<SSHPrincipal>,
}

/// One compiled `ssh` rule, `compiledSSHRule` (`filter.go:248`). The fields
/// are private: callers compile once and ask for a node's policy through
/// [`ssh_policy_for_node`].
#[derive(Clone, Debug)]
pub struct CompiledSshRule {
    srcs: SshSources,
    ssh_users: BTreeMap<String, String>,
    localpart_by_user: BTreeMap<i64, String>,
    action: SSHAction,
    accept_env: Vec<String>,
    has_localpart: bool,
    has_self_dest: bool,
    user_rules: BTreeMap<i64, Vec<SSHRule>>,
    dests: Option<IpSet>,
    dest_rules: Vec<SSHRule>,
}

impl CompiledSshRule {
    /// `compiledSSHRule.rules` (`filter.go:286`): the common rule for a set of
    /// principals, plus, when `uid` names a user matched by a localpart entry,
    /// the localpart-scoped rule.
    fn rules(&self, principals: &[SSHPrincipal], uid: Option<i64>) -> Vec<SSHRule> {
        let accept_env = if self.accept_env.is_empty() {
            None
        } else {
            Some(self.accept_env.clone())
        };

        let mut rules = vec![SSHRule {
            principals: Some(principals.to_vec()),
            ssh_users: Some(self.ssh_users.clone()),
            action: Some(self.action.clone()),
            accept_env: accept_env.clone(),
            ..SSHRule::default()
        }];

        if let Some(uid) = uid
            && let Some(localpart) = self.localpart_by_user.get(&uid)
        {
            let ssh_users = BTreeMap::from([(localpart.clone(), localpart.clone())]);

            rules.push(SSHRule {
                principals: Some(principals.to_vec()),
                ssh_users: Some(ssh_users),
                action: Some(self.action.clone()),
                accept_env,
                ..SSHRule::default()
            });
        }

        rules
    }
}

/// `SSHUserLocalpartPrefix` (`types.go:3358`).
const LOCALPART_PREFIX: &str = "localpart:";

/// `SSHUser.ParseLocalpart` (`types.go:3424`): parses the canonical
/// `localpart:*@<domain>` form and returns the domain.
fn parse_localpart(user: &str) -> Option<String> {
    let pattern = user.strip_prefix(LOCALPART_PREFIX)?;
    let (local_part, domain) = pattern.rsplit_once('@')?;

    if local_part != "*" || domain.is_empty() {
        return None;
    }

    Some(domain.to_owned())
}

/// `SSHUser.IsCanonicalLocalpart` (`types.go:3411`).
fn is_canonical_localpart(user: &str) -> bool {
    parse_localpart(user).is_some()
}

/// `SSHUsers.ContainsRoot` (`types.go:3360`).
#[must_use]
pub(crate) fn contains_root(users: &[String]) -> bool {
    users.iter().any(|user| user == "root")
}

/// `SSHUsers.ContainsNonRoot` (`types.go:3364`).
#[must_use]
pub(crate) fn contains_nonroot(users: &[String]) -> bool {
    users.iter().any(|user| user == "autogroup:nonroot")
}

/// `SSHUsers.ContainsLocalpart` (`types.go:3371`).
#[must_use]
pub(crate) fn contains_localpart(users: &[String]) -> bool {
    users.iter().any(|user| is_canonical_localpart(user))
}

/// `SSHUsers.NormalUsers` (`types.go:3381`): the literal user entries, in
/// order; `root`, `autogroup:nonroot` and canonical localparts are not here.
pub(crate) fn normal_users(users: &[String]) -> impl Iterator<Item = &String> {
    users.iter().filter(|user| {
        user.as_str() != "root"
            && user.as_str() != "autogroup:nonroot"
            && !is_canonical_localpart(user)
    })
}

/// Go's `strconv.ParseUint(localpart, 10, 32)` succeeding: a non-empty string
/// of ASCII digits in the 32-bit range. Leading zeros are accepted, signs and
/// underscores are not (`internal/strconv/atoi.go:47`).
fn is_uint32_digits(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && text.parse::<u32>().is_ok()
}

/// `resolveLocalparts` (`filter.go:600`): `userID → email local-part` for the
/// users whose email domain matches a canonical localpart entry.
pub(crate) fn resolve_localparts(users: &[String], all_users: &[User]) -> BTreeMap<i64, String> {
    let entries: Vec<&String> = users
        .iter()
        .filter(|user| is_canonical_localpart(user))
        .collect();

    if entries.is_empty() {
        return BTreeMap::new();
    }

    let mut result = BTreeMap::new();

    for entry in entries {
        let Some(domain) = parse_localpart(entry) else {
            continue;
        };

        for user in all_users {
            if user.email.is_empty() {
                continue;
            }

            let Some((localpart, email_domain)) = user.email.rsplit_once('@') else {
                continue;
            };

            if !equal_fold(email_domain, &domain) {
                continue;
            }

            // A numeric localpart would reach a UID, not a named account.
            if is_uint32_digits(localpart) {
                continue;
            }

            result.insert(user.id, localpart.to_owned());
        }
    }

    result
}

/// Go's `strings.EqualFold`: a rune-by-rune fold through single-character
/// lower- and upper-case mappings (the same helper `db/users.rs` uses).
fn equal_fold(left: &str, right: &str) -> bool {
    let mut left = left.chars();
    let mut right = right.chars();

    loop {
        match (left.next(), right.next()) {
            (None, None) => return true,
            (Some(one), Some(other)) => {
                if !simple_fold_equal(one, other) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Whether two runes are the same under the case folding.
fn simple_fold_equal(one: char, other: char) -> bool {
    if one == other {
        return true;
    }

    folds_to_same(one, other, |character| character.to_lowercase().to_string())
        || folds_to_same(one, other, |character| character.to_uppercase().to_string())
}

/// Whether the two runes fold to the same one character.
fn folds_to_same(one: char, other: char, fold: impl Fn(char) -> String) -> bool {
    let single = |text: String| -> Option<char> {
        let mut chars = text.chars();
        let first = chars.next()?;

        chars.next().is_none().then_some(first)
    };

    match (single(fold(one)), single(fold(other))) {
        (Some(one), Some(other)) => one == other,
        _ => false,
    }
}

/// One SSH principal for an address, `tailcfg.SSHPrincipal{NodeIP: ...}`.
fn principal(address: IpAddr) -> SSHPrincipal {
    SSHPrincipal {
        node_ip: address.to_string(),
        ..SSHPrincipal::default()
    }
}

/// `ipSetToPrincipals` (`filter.go:583`): one principal per address.
fn ip_set_to_principals(set: &IpSet) -> Vec<SSHPrincipal> {
    set.addresses().into_iter().map(principal).collect()
}

/// `groupSourcesByUser` (`filter.go:648`): the source nodes grouped by user
/// and as tagged principals. A node with N tags contributes N copies of its
/// addresses, matching the hosted control plane.
fn group_sources_by_user(
    nodes: &[Node],
    source_ips: &IpSet,
) -> (
    Vec<i64>,
    BTreeMap<i64, Vec<SSHPrincipal>>,
    Vec<SSHPrincipal>,
) {
    let mut user_builders: BTreeMap<i64, IpSetBuilder> = BTreeMap::new();
    let mut tagged_principals = Vec::new();

    for node in nodes {
        let ips = node.ips();

        if !ips.iter().any(|address| source_ips.contains(*address)) {
            continue;
        }

        if node.is_tagged() {
            for _ in 0..node.tags.len() {
                for address in &ips {
                    tagged_principals.push(principal(*address));
                }
            }

            continue;
        }

        let Some(uid) = node.user_id else {
            continue;
        };

        let builder = user_builders.entry(uid).or_default();
        node.append_to(builder);
    }

    let mut user_ids = Vec::new();
    let mut principals_by_user = BTreeMap::new();

    for (uid, builder) in &user_builders {
        let set = builder.build();
        let principals = ip_set_to_principals(&set);

        if !principals.is_empty() {
            principals_by_user.insert(*uid, principals);
            user_ids.push(*uid);
        }
    }

    (user_ids, principals_by_user, tagged_principals)
}

/// `Policy.compileSSHRules` (`filter.go:340`): resolves every SSH rule into a
/// [`CompiledSshRule`], skipping rules whose sources resolve to no address.
///
/// # Errors
///
/// An error when a rule has an action other than `accept` or `check`; the
/// error names the rule's index, as the original's does.
#[allow(clippy::too_many_lines)]
pub fn compile_ssh_rules(
    base_url: &str,
    policy: &Policy,
    users: &[User],
    nodes: &[Node],
) -> Result<Vec<CompiledSshRule>, String> {
    let mut compiled = Vec::with_capacity(policy.ssh.len());
    // Rules whose sources resolve to the same addresses share their sources
    // (`sources` map in `compileSSHRules`).
    let mut source_cache: BTreeMap<String, SshSources> = BTreeMap::new();

    for (index, rule) in policy.ssh.iter().enumerate() {
        let has_localpart = contains_localpart(&rule.users);
        let mut has_self_dest = false;
        let mut other_dests = Vec::new();

        for dst in &rule.destinations {
            if let Alias::AutoGroup(autogroup) = dst
                && autogroup.as_str() == "autogroup:self"
            {
                has_self_dest = true;

                continue;
            }

            other_dests.push(dst);
        }

        // `SSHSrcAliases.Resolve` ignores a failing alias and keeps what the
        // others resolved to.
        let mut source_builder = IpSetBuilder::new();

        for source in &rule.sources {
            if let Ok(resolved) = resolve_alias(policy, users, nodes, source) {
                source_builder.add_set(resolved.set());
            }
        }

        let source_set = source_builder.build();

        if source_set.prefixes().is_empty() {
            continue;
        }

        let action = match rule.action {
            SshAction::Accept => ssh_accept(),
            SshAction::Check => ssh_check(base_url),
            SshAction::Unspecified => {
                return Err(format!(
                    "parsing SSH policy, unknown action {:?}, index: {index}",
                    rule.action
                ));
            }
        };

        // The common SSH user map. The literal users come before the final
        // `0` entry so listing "0" cannot map it to a local user.
        let mut ssh_users = BTreeMap::new();

        if rule.users.iter().any(|user| user == "autogroup:nonroot") {
            ssh_users.insert(String::from("*"), String::from("="));
        }

        if rule.users.iter().any(|user| user == "root") {
            ssh_users.insert(String::from("root"), String::from("root"));
        } else {
            ssh_users.insert(String::from("root"), String::new());
        }

        for user in normal_users(&rule.users) {
            ssh_users.insert(user.clone(), user.clone());
        }

        ssh_users.insert(String::from("0"), String::new());

        let localpart_by_user = if has_localpart {
            resolve_localparts(&rule.users, users)
        } else {
            BTreeMap::new()
        };

        let source_key = source_set.to_strings().join(",");

        let srcs = if let Some(cached) = source_cache.get(&source_key) {
            cached.clone()
        } else {
            let (user_ids, principals_by_user, tagged_principals) =
                group_sources_by_user(nodes, &source_set);

            let mut all_principals = Vec::new();

            for uid in &user_ids {
                if let Some(principals) = principals_by_user.get(uid) {
                    all_principals.extend(principals.clone());
                }
            }

            all_principals.extend(tagged_principals.clone());

            let srcs = SshSources {
                ips: source_set.clone(),
                user_ids,
                principals_by_user,
                tagged_principals,
                all_principals,
            };

            source_cache.insert(source_key, srcs.clone());

            srcs
        };

        let mut compiled_rule = CompiledSshRule {
            srcs,
            ssh_users,
            localpart_by_user,
            action,
            accept_env: rule.accept_env.clone(),
            has_localpart,
            has_self_dest,
            user_rules: BTreeMap::new(),
            dests: None,
            dest_rules: Vec::new(),
        };

        if compiled_rule.has_self_dest || compiled_rule.has_localpart {
            let user_ids = compiled_rule.srcs.user_ids.clone();

            for uid in user_ids {
                let principals = compiled_rule
                    .srcs
                    .principals_by_user
                    .get(&uid)
                    .cloned()
                    .unwrap_or_default();
                let rules = compiled_rule.rules(&principals, Some(uid));

                compiled_rule.user_rules.insert(uid, rules);
            }
        }

        if !other_dests.is_empty() {
            let mut dest_builder = IpSetBuilder::new();

            for dst in other_dests {
                if let Ok(resolved) = resolve_alias(policy, users, nodes, dst) {
                    dest_builder.add_set(resolved.set());
                }
            }

            let dests = dest_builder.build();

            if compiled_rule.has_localpart {
                let user_ids = compiled_rule.srcs.user_ids.clone();

                for uid in user_ids {
                    if let Some(rules) = compiled_rule.user_rules.get(&uid) {
                        let rules = rules.clone();
                        compiled_rule.dest_rules.extend(rules);
                    }
                }

                if !compiled_rule.srcs.tagged_principals.is_empty() {
                    let tagged = compiled_rule.srcs.tagged_principals.clone();
                    let rules = compiled_rule.rules(&tagged, None);
                    compiled_rule.dest_rules.extend(rules);
                }
            } else if !compiled_rule.srcs.all_principals.is_empty() {
                let all = compiled_rule.srcs.all_principals.clone();
                let rules = compiled_rule.rules(&all, None);
                compiled_rule.dest_rules.extend(rules);
            }

            // `dest.IPSet()` is never nil, even with no addresses: `dests` is
            // `Some` whenever the rule had any destination other than
            // `autogroup:self`.
            compiled_rule.dests = Some(dests);
        }

        compiled.push(compiled_rule);
    }

    Ok(compiled)
}

/// `sshPolicyForNode` (`filter.go:500`): the rules one node is given out of
/// the compiled rules.
///
/// The policy always has a rule list (`Some`), even when empty: a nil
/// `SSHPolicy` would tell the client to keep its previous rules.
#[must_use]
pub fn ssh_policy_for_node(compiled: &[CompiledSshRule], node: &Node) -> SSHPolicy {
    let mut rules: Vec<SSHRule> = Vec::new();

    for compiled_rule in compiled {
        // `autogroup:self` destinations: a tagged node cannot match them.
        if compiled_rule.has_self_dest
            && node.has_user_identity()
            && let Some(uid) = node.user_id
            && let Some(user_rules) = compiled_rule.user_rules.get(&uid)
        {
            rules.extend(user_rules.clone());
        }

        let Some(dests) = &compiled_rule.dests else {
            continue;
        };

        let node_ips = node.ips();

        if node_ips.iter().any(|address| dests.contains(*address)) {
            rules.extend(compiled_rule.dest_rules.clone());
        } else if compiled_rule.has_localpart
            && node_ips
                .iter()
                .any(|address| compiled_rule.srcs.ips.contains(*address))
        {
            // Self-access: the source node is not a destination, so it gets
            // rules scoped to its own user (or, tagged, its own addresses).
            if node.is_tagged() {
                let mut builder = IpSetBuilder::new();
                node.append_to(&mut builder);
                let set = builder.build();
                let principals = ip_set_to_principals(&set);

                if !principals.is_empty() {
                    let rules_for_node = compiled_rule.rules(&principals, None);
                    rules.extend(rules_for_node);
                }
            } else if let Some(uid) = node.user_id
                && let Some(user_rules) = compiled_rule.user_rules.get(&uid)
            {
                rules.extend(user_rules.clone());
            }
        }
    }

    // Check rules come before accept rules, stably, as on the hosted control
    // plane.
    rules.sort_by_key(|rule| {
        let is_check = rule
            .action
            .as_ref()
            .is_some_and(|action| !action.hold_and_delegate.is_empty());

        !is_check
    });

    SSHPolicy { rules: Some(rules) }
}

/// `Policy.compileSSHPolicy` (`filter.go:565`): compile the rules and pick
/// one node's policy.
///
/// # Errors
///
/// The same error [`compile_ssh_rules`] returns for an unknown action.
pub fn compile_ssh_policy(
    base_url: &str,
    policy: &Policy,
    users: &[User],
    nodes: &[Node],
    node: &Node,
) -> Result<SSHPolicy, String> {
    let compiled = compile_ssh_rules(base_url, policy, users, nodes)?;

    Ok(ssh_policy_for_node(&compiled, node))
}
