//! The policy's `sshTests` block: SSH reachability assertions (`sshtest.go`).
//!
//! An `sshTests` entry names one source alias, one or more destination aliases
//! and lists login names under `accept`, `deny` and `check`. For every listed
//! user and every destination node, the source's addresses are walked against
//! the node's compiled `tailcfg.SSHPolicy` rules:
//!
//! - `accept`: every listed user reaches every destination through any rule,
//!   whether accept or check.
//! - `deny`: no listed user reaches any destination.
//! - `check`: every listed user reaches every destination through a
//!   check-action (`hold_and_delegate`) rule specifically.
//!
//! # Semantics
//!
//! - The source alias resolves to node addresses: every node address inside
//!   the alias's address set, plus, when the set covers addresses no node
//!   holds, one unassigned address standing in for the rest so a rule matching
//!   the whole range still sees a source. A user-shaped source also carries
//!   its user ID, which scopes `autogroup:self` destinations.
//! - A destination alias selects nodes: `autogroup:self` selects the source
//!   user's untagged nodes (none for a tagged, host or address source), any
//!   other alias resolves through the shared alias resolver and keeps the nodes
//!   with an address in the set. A destination selecting no node passes
//!   `deny` and fails `accept` and `check`.
//! - The SSH rules are compiled once per pass and each destination node's
//!   rules are selected once and keyed by principal address. A source address
//!   with no rule entry is unreachable. `ssh_users` allows a login name when
//!   the map names it with a non-empty value, or, for a non-root user, when
//!   `*` maps to a non-empty value (`autogroup:nonroot`).
//! - All source addresses must agree on every destination node: the first
//!   counter-example fails the node, and the remaining source addresses are not
//!   examined for it. A failure records whether the node was reached at all
//!   (for the `check` rendering) and whether a failing `deny` was reached only
//!   through a check-action rule.
//! - Each assertion kind, login name and destination alias is evaluated once
//!   per entry and reported at every repeated occurrence.
//!
//! # Failure rendering
//!
//! The rendering matches `SSHPolicyTestResults.Errors`: entry errors first,
//! then failed `accept`, `deny` and `check` assertions, each user's failures in
//! sorted login-name order, capped at 100 lines with every label clipped to 256
//! bytes (plus `...`) and the rest counted in `... and N more`. A failed
//! `check` names whether the destination was denied outright or allowed only
//! via an accept rule.
//!
//! # What is not ported
//!
//! `report.go`'s structured report (`TestsFailedError.Failures`, `Explain`,
//! `FailedTest`, `PolicyError`, `Placement`, `testError`, `sourceSentence`)
//! is not ported; the results keep the resolved source error text and the
//! rendering is exact. `CheckPolicy`/`ValidatePolicy`/`standIns` are in
//! [`crate::policy::test`].
//!
//! # The oracle
//!
//! `rust/harness/goread/cmd/huscan -tests` replays every capture of
//! `hscontrol/policy/v2/testdata/policytest_results/` and `sshtest_results/`
//! through the original's `PolicyManager`, and
//! `rust/state-rs/tests/policy_tests.rs` runs the same calls here and compares
//! the dumps byte for byte. A capture's own `error` flag is not the oracle.

use std::collections::BTreeMap;
use std::net::IpAddr;

use tailcfg_rs::SSHRule;

use crate::policy::compile::{Node, User, filter_ip, matching_users, resolve_alias};
use crate::policy::ipset::IpSetBuilder;
use crate::policy::ssh::{CompiledSshRule, compile_ssh_rules, ssh_policy_for_node};
use crate::policy::test::{TestFailures, clip_test_label, users_string};
use crate::policy::report::{FailedTestData, Failure, TestErrorData};
use crate::policy::types::{Alias, Policy, SshPolicyTest};

/// The result of one `sshTests` entry (`SSHPolicyTestResult`, `sshtest.go:27`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SshPolicyTestResult {
    /// The source alias as the author writes it.
    pub src: String,
    /// Whether every assertion held and the entry could be evaluated.
    pub passed: bool,
    /// Non-assertion problems: source resolution, missing assertions,
    /// destination resolution or SSH compile errors, in order.
    pub errors: Vec<String>,
    /// Why `src` did not resolve, when that was the error.
    pub source_err: Option<String>,
    /// `accept` users and destinations that reached.
    pub accept_ok: BTreeMap<String, Vec<String>>,
    /// `accept` users and destinations that did not reach.
    pub accept_fail: BTreeMap<String, Vec<String>>,
    /// `deny` users and destinations that did not reach.
    pub deny_ok: BTreeMap<String, Vec<String>>,
    /// `deny` users and destinations that reached.
    pub deny_fail: BTreeMap<String, Vec<String>>,
    /// `check` users and destinations reached through a check rule.
    pub check_ok: BTreeMap<String, Vec<String>>,
    /// `check` users and destinations not reached through a check rule.
    pub check_fail: BTreeMap<String, Vec<String>>,
    /// The `check` failures where a destination node was not reached at all.
    pub check_denied: BTreeMap<String, Vec<String>>,
    /// The `deny` failures where a node was reached only through a check rule.
    pub deny_via_check: BTreeMap<String, Vec<String>>,
}

/// The aggregate result of one `sshTests` run (`SSHPolicyTestResults`,
/// `sshtest.go:52`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SshPolicyTestResults {
    /// Whether every entry passed.
    pub all_passed: bool,
    /// One result per entry, in the order written.
    pub results: Vec<SshPolicyTestResult>,
}

impl SshPolicyTestResults {
    /// `SSHPolicyTestResults.Errors` (`sshtest.go:59`): the failure breakdown,
    /// `""` when every test passed.
    #[must_use]
    pub fn errors(&self) -> String {
        if self.all_passed {
            return String::new();
        }

        let mut failures = TestFailures::new();

        for result in &self.results {
            if result.passed {
                continue;
            }

            let src = clip_test_label(&result.src);

            for error in &result.errors {
                failures.add(format!("{src}: {}", clip_test_label(error)));
            }

            for (user, dsts) in &result.accept_fail {
                for dst in dsts {
                    failures.add(format!(
                        "{src}/{} -> {}: expected ALLOWED, got DENIED",
                        clip_test_label(display_user(user)),
                        clip_test_label(dst)
                    ));
                }
            }

            for (user, dsts) in &result.deny_fail {
                for dst in dsts {
                    failures.add(format!(
                        "{src}/{} -> {}: expected DENIED, got ALLOWED",
                        clip_test_label(display_user(user)),
                        clip_test_label(dst)
                    ));
                }
            }

            for (user, dsts) in &result.check_fail {
                for dst in dsts {
                    // The reason scans `check_denied`; skip it for lines
                    // that are only counted.
                    let reason = if failures.full() {
                        ""
                    } else {
                        check_fail_reason(result, user, dst)
                    };

                    failures.add(format!(
                        "{src}/{} -> {}: expected ALLOWED via check, got {reason}",
                        clip_test_label(display_user(user)),
                        clip_test_label(dst)
                    ));
                }
            }
        }

        failures.render()
    }

    /// `wrapTestResult` (`test.go:293`) with `data` (`sshtest.go:139`): the
    /// run as a `TestsFailedError` when an entry did not pass, with every
    /// failed assertion and every entry that could not run, for
    /// [`crate::policy::report::explain`].
    pub(crate) fn failure(&self) -> Option<Failure> {
        if self.all_passed {
            return None;
        }

        let mut failed = Vec::new();
        let mut unevaluated = Vec::new();

        for (index, result) in self.results.iter().enumerate() {
            for error in &result.errors {
                let message = match &result.source_err {
                    Some(source_err) => {
                        crate::policy::test::source_sentence(&result.src, source_err)
                    }
                    None => error.clone(),
                };

                unevaluated.push(TestErrorData {
                    block: "sshTests",
                    index,
                    message,
                });
            }

            let mut add = |map: &BTreeMap<String, Vec<String>>,
                           want: &'static str,
                           got: fn(&SshPolicyTestResult, &str, &str) -> &'static str| {
                for (user, dsts) in map {
                    for dst in dsts {
                        failed.push(FailedTestData {
                            kind: "ssh",
                            index,
                            src: result.src.clone(),
                            dst: dst.clone(),
                            user: user.clone(),
                            want,
                            got: got(result, user, dst),
                        });
                    }
                }
            };

            add(&result.accept_fail, "accept", |_, _, _| "deny");
            add(&result.deny_fail, "deny", |result, user, dst| {
                if listed(&result.deny_via_check, user, dst) {
                    "check"
                } else {
                    "accept"
                }
            });
            add(&result.check_fail, "check", |result, user, dst| {
                if listed(&result.check_denied, user, dst) {
                    "deny"
                } else {
                    "accept"
                }
            });
        }

        Some(Failure::TestsFailed {
            failed,
            unevaluated,
            display: format!("test(s) failed:\n{}", self.errors()),
        })
    }
}

/// `displayUser` (`sshtest.go:181`): show an empty username as `""` rather
/// than blank.
fn display_user(user: &str) -> &str {
    if user.is_empty() { "\"\"" } else { user }
}

/// `checkFailReason` (`sshtest.go:191`): whether a `check` failure was denied
/// outright or reached only through an accept rule.
fn check_fail_reason(result: &SshPolicyTestResult, user: &str, dst: &str) -> &'static str {
    if result
        .check_denied
        .get(user)
        .is_some_and(|dsts| dsts.iter().any(|item| item == dst))
    {
        "DENIED"
    } else {
        "ALLOWED via accept"
    }
}

/// One assertion kind of an `sshTests` entry (`sshAssertion`,
/// `sshtest.go:341`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Assertion {
    Accept,
    Deny,
    Check,
}

/// What evaluating one login name against one destination alias found
/// (`sshTestOutcome`, `sshtest.go:420`). `failed` means it could not be
/// evaluated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // the original's outcome is four flags
struct TestOutcome {
    passed: bool,
    not_reached: bool,
    only_check: bool,
    failed: bool,
}

/// `runSSHPolicyTests` (`sshtest.go:232`): every `sshTests` entry against the
/// compiled SSH rules. Pure: it locks nothing and mutates no input.
///
/// # Panics
///
/// Does not panic.
#[must_use]
pub fn run_ssh_policy_tests(
    policy: &Policy,
    users: &[User],
    nodes: &[Node],
) -> SshPolicyTestResults {
    // The base URL is empty because reachability only checks whether
    // `hold_and_delegate` is non-empty, not its value.
    let mut cache = SshTestCache {
        compiled: compile_ssh_rules("", policy, users, nodes),
        by_node: BTreeMap::new(),
    };

    let mut results = SshPolicyTestResults {
        all_passed: true,
        results: Vec::with_capacity(policy.ssh_tests.len()),
    };

    for test in &policy.ssh_tests {
        let result = run_ssh_policy_test(test, policy, users, nodes, &mut cache);

        if !result.passed {
            results.all_passed = false;
        }

        results.results.push(result);
    }

    results
}

/// `evaluateSSHTests` (`sshtest.go:215`): run the block against a fresh
/// compile of `policy`, without touching any manager state, as the original's
/// error tree's error tree: the run's
/// `TestsFailedError` when any entry did not pass, for
/// [`crate::policy::report::explain`].
pub(crate) fn evaluate_ssh_tests_failure(
    policy: Option<&Policy>,
    users: &[User],
    nodes: &[Node],
) -> Option<Failure> {
    let policy = policy?;

    if policy.ssh_tests.is_empty() {
        return None;
    }

    run_ssh_policy_tests(policy, users, nodes).failure()
}

/// Whether `dst` is listed for `user` in one of the per-user outcome maps.
fn listed(map: &BTreeMap<String, Vec<String>>, user: &str, dst: &str) -> bool {
    map.get(user)
        .is_some_and(|dsts| dsts.iter().any(|item| item == dst))
}

/// `runSSHPolicyTest` (`sshtest.go:265`): evaluate one entry — resolve the
/// source, resolve the destinations, then walk the accept/deny/check arrays
/// against each destination's compiled SSH policy.
fn run_ssh_policy_test(
    test: &SshPolicyTest,
    policy: &Policy,
    users: &[User],
    nodes: &[Node],
    cache: &mut SshTestCache,
) -> SshPolicyTestResult {
    let src_label = test.src.as_ref().map_or_else(String::new, ssh_test_label);

    let mut result = SshPolicyTestResult {
        src: src_label.clone(),
        passed: true,
        ..SshPolicyTestResult::default()
    };

    let (src_addrs, src_user_id) =
        match resolve_ssh_test_source(test.src.as_ref(), policy, users, nodes) {
            Ok(resolved) => resolved,
            Err(error) => {
                result.passed = false;
                result
                    .errors
                    .push(format!("failed to resolve source {src_label:?}: {error}"));
                result.source_err = Some(error);

                return result;
            }
        };

    if src_addrs.is_empty() {
        result.passed = false;
        result
            .errors
            .push(format!("source {src_label:?} resolved to no IP addresses"));

        return result;
    }

    // An entry with no assertion arrays would silently pass.
    if test.accept.is_empty() && test.deny.is_empty() && test.check.is_empty() {
        result.passed = false;
        result.errors.push(String::from(
            "no accept, deny, or check assertions specified",
        ));

        return result;
    }

    let dsts = match resolve_ssh_test_dests(&test.dst, policy, users, nodes, src_user_id) {
        Ok(dsts) => dsts,
        Err(error) => {
            result.passed = false;
            result
                .errors
                .push(format!("failed to resolve destinations: {error}"));

            return result;
        }
    };

    for (assertions, kind) in [
        (&test.accept, Assertion::Accept),
        (&test.deny, Assertion::Deny),
        (&test.check, Assertion::Check),
    ] {
        // Each distinct name and alias is evaluated once and reported at
        // every occurrence, as Tailscale SaaS repeats them.
        let mut seen: BTreeMap<(String, String), TestOutcome> = BTreeMap::new();

        for user in assertions {
            evaluate_assertion(
                cache,
                &src_addrs,
                &dsts,
                user,
                kind,
                &mut seen,
                &mut result,
                nodes,
            );
        }
    }

    result
}

/// `evaluateAssertion` (`sshtest.go:355`): record one user's outcome for each
/// destination alias of an entry, under the alias as written.
#[allow(clippy::too_many_arguments)]
fn evaluate_assertion(
    cache: &mut SshTestCache,
    src_addrs: &[IpAddr],
    dsts: &[SshTestDst],
    user: &str,
    kind: Assertion,
    seen: &mut BTreeMap<(String, String), TestOutcome>,
    result: &mut SshPolicyTestResult,
    nodes: &[Node],
) {
    for dst in dsts {
        let key = (user.to_owned(), dst.label.clone());

        let outcome = if let Some(outcome) = seen.get(&key) {
            *outcome
        } else {
            let (passed, not_reached, only_check, error) =
                ssh_test_alias_outcome(cache, src_addrs, &dst.nodes, nodes, user, kind);

            if let Some(error) = &error {
                result.passed = false;
                result
                    .errors
                    .push(format!("compiling SSH policy for {}: {error}", dst.label));
            }

            let outcome = TestOutcome {
                passed,
                not_reached,
                only_check,
                failed: error.is_some(),
            };

            seen.insert(key, outcome);

            outcome
        };

        if outcome.failed {
            continue;
        }

        if !outcome.passed {
            result.passed = false;
        }

        match kind {
            Assertion::Accept if outcome.passed => {
                append_user_dst(&mut result.accept_ok, user, &dst.label);
            }
            Assertion::Accept => {
                append_user_dst(&mut result.accept_fail, user, &dst.label);
            }
            Assertion::Deny if outcome.passed => {
                append_user_dst(&mut result.deny_ok, user, &dst.label);
            }
            Assertion::Deny => {
                append_user_dst(&mut result.deny_fail, user, &dst.label);

                if outcome.only_check {
                    append_user_dst(&mut result.deny_via_check, user, &dst.label);
                }
            }
            Assertion::Check if outcome.passed => {
                append_user_dst(&mut result.check_ok, user, &dst.label);
            }
            Assertion::Check => {
                append_user_dst(&mut result.check_fail, user, &dst.label);

                if outcome.not_reached {
                    append_user_dst(&mut result.check_denied, user, &dst.label);
                }
            }
        }
    }
}

/// `appendUserDst` (`sshtest.go:474`): append a destination to a user's list,
/// keeping repeated occurrences.
fn append_user_dst(map: &mut BTreeMap<String, Vec<String>>, user: &str, dst: &str) {
    map.entry(user.to_owned()).or_default().push(dst.to_owned());
}

/// `sshTestAliasOutcome` (`sshtest.go:427`): whether a user's assertion holds
/// on every node of one destination alias from every source address, whether
/// a failing node was not reached at all, and whether every failing node of a
/// deny was reached only through a check-action rule.
fn ssh_test_alias_outcome(
    cache: &mut SshTestCache,
    src_addrs: &[IpAddr],
    dst_nodes: &[usize],
    nodes: &[Node],
    user: &str,
    kind: Assertion,
) -> (bool, bool, bool, Option<String>) {
    if dst_nodes.is_empty() {
        return (kind == Assertion::Deny, true, false, None);
    }

    let mut passed = true;
    let mut not_reached = false;
    let mut only_check = true;

    for &index in dst_nodes {
        let dst_rules = match compiled_ssh_policy(cache, &nodes[index]) {
            Ok(rules) => rules,
            Err(error) => return (false, false, false, Some(error)),
        };

        for src_addr in src_addrs {
            let (accept, check, plain) = match dst_rules.get(src_addr) {
                Some(rules) => reachability(rules, user),
                None => (false, false, false),
            };

            let holds = match kind {
                Assertion::Accept => accept,
                Assertion::Deny => !accept,
                Assertion::Check => check,
            };

            if !holds {
                passed = false;
                not_reached = not_reached || !accept;
                only_check = only_check && check && !plain;

                break;
            }
        }
    }

    (passed, not_reached, !passed && only_check, None)
}

/// `resolveSSHTestSource` (`sshtest.go:493`): the source alias's principal
/// addresses and, for user-shaped sources, the user ID (so `autogroup:self`
/// can scope to it). Tag, host, and IP sources return user ID 0.
///
/// # Errors
///
/// An unregistered or ambiguous user, or an alias that cannot resolve.
fn resolve_ssh_test_source(
    src: Option<&Alias>,
    policy: &Policy,
    users: &[User],
    nodes: &[Node],
) -> Result<(Vec<IpAddr>, i64), String> {
    let Some(src) = src else {
        return Ok((Vec::new(), 0));
    };

    let mut user_id = 0;

    // Mirrors `resolveTestSource`: an unregistered user fails the test.
    if let Alias::User(username) = src {
        let matches = matching_users(users, username.as_str());

        if matches.is_empty() {
            return Err(format!(
                "resolving: user not found: token {:?}",
                username.as_str()
            ));
        }

        if matches.len() > 1 {
            return Err(format!(
                "resolving: multiple users found: token {:?} found: {}",
                username.as_str(),
                users_string(&matches)
            ));
        }

        user_id = matches[0].id;
    }

    let resolved =
        resolve_alias(policy, users, nodes, src).map_err(|error| format!("resolving: {error}"))?;

    if resolved.set().is_empty() {
        return Ok((Vec::new(), 0));
    }

    let mut out = Vec::new();
    let mut rest = IpSetBuilder::new();

    for prefix in resolved.prefixes() {
        rest.add_prefix(prefix.address(), prefix.bits());
    }

    for node in nodes {
        for ip in node.ips() {
            if resolved.contains(ip) {
                out.push(ip);
                rest.remove_prefix(ip, address_width(ip));
            }
        }
    }

    let rest_set = rest.build();

    if let Some(first) = rest_set.ranges().first() {
        out.push(first.from());
    }

    // Address order, as a full walk has: the first failing address decides
    // how a check failure is rendered.
    out.sort();

    Ok((out, user_id))
}

/// `sshTestLabel` (`sshtest.go:566`): name an `sshTests` alias as its author
/// writes it: a single address bare, not as a `/32` or `/128` prefix.
fn ssh_test_label(alias: &Alias) -> String {
    match alias {
        Alias::Prefix(prefix) => filter_ip(prefix),
        other => other.to_string(),
    }
}

/// One destination alias of an `sshTests` entry and the nodes it selects
/// (`sshTestDst`, `sshtest.go:576`). `nodes` holds indexes into the node
/// slice being evaluated.
struct SshTestDst {
    label: String,
    nodes: Vec<usize>,
}

/// `resolveSSHTestDests` (`sshtest.go:584`): resolve each destination alias
/// of an entry, in order and once per occurrence, so the report can name every
/// alias as written. Each distinct alias resolves once.
fn resolve_ssh_test_dests(
    dsts: &[Alias],
    policy: &Policy,
    users: &[User],
    nodes: &[Node],
    src_user_id: i64,
) -> Result<Vec<SshTestDst>, String> {
    let mut selected: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut out = Vec::with_capacity(dsts.len());

    for alias in dsts {
        let label = ssh_test_label(alias);

        let dst_nodes = if let Some(selected) = selected.get(&label) {
            selected.clone()
        } else {
            let dst_nodes = ssh_test_dst_nodes(alias, policy, users, nodes, src_user_id)?;

            selected.insert(label.clone(), dst_nodes.clone());

            dst_nodes
        };

        out.push(SshTestDst {
            label,
            nodes: dst_nodes,
        });
    }

    Ok(out)
}

/// `sshTestDstNodes` (`sshtest.go:619`): the nodes one destination alias
/// selects. `autogroup:self` walks the node set keyed on the source's owning
/// user; other aliases resolve to an address set and match through
/// [`Node::in_ip_set`].
fn ssh_test_dst_nodes(
    alias: &Alias,
    policy: &Policy,
    users: &[User],
    nodes: &[Node],
    src_user_id: i64,
) -> Result<Vec<usize>, String> {
    if matches!(alias, Alias::AutoGroup(group) if group.as_str() == "autogroup:self") {
        // `autogroup:self` is the source user's untagged nodes; tagged and
        // address sources have no user.
        if src_user_id == 0 {
            return Ok(Vec::new());
        }

        return Ok(nodes
            .iter()
            .enumerate()
            .filter(|(_, node)| node.has_user_identity() && node.user_id == Some(src_user_id))
            .map(|(index, _)| index)
            .collect());
    }

    let resolved = resolve_alias(policy, users, nodes, alias)
        .map_err(|error| format!("resolving destination {:?}: {error}", ssh_test_label(alias)))?;

    if resolved.set().is_empty() {
        return Ok(Vec::new());
    }

    Ok(nodes
        .iter()
        .enumerate()
        .filter(|(_, node)| node.in_ip_set(resolved.set()))
        .map(|(index, _)| index)
        .collect())
}

/// `sshTestCache` (`sshtest.go:681`): one `sshTests` pass's compiled SSH
/// rules and, per destination node, the rules selected from them keyed by
/// principal address.
struct SshTestCache {
    compiled: Result<Vec<CompiledSshRule>, String>,
    by_node: BTreeMap<i64, BTreeMap<IpAddr, Vec<SSHRule>>>,
}

/// `compiledSSHPolicy` (`sshtest.go:694`): the SSH rules of a destination
/// node, selecting them from the compiled rules on first use.
fn compiled_ssh_policy<'a>(
    cache: &'a mut SshTestCache,
    node: &Node,
) -> Result<&'a BTreeMap<IpAddr, Vec<SSHRule>>, String> {
    if let Err(error) = &cache.compiled {
        return Err(error.clone());
    }

    let compiled = cache.compiled.as_ref().map_or(&[][..], Vec::as_slice);

    let entry = cache.by_node.entry(node.id).or_insert_with(|| {
        let mut rules: BTreeMap<IpAddr, Vec<SSHRule>> = BTreeMap::new();
        let policy = ssh_policy_for_node(compiled, node);

        for rule in policy.rules.unwrap_or_default() {
            let Some(principals) = &rule.principals else {
                continue;
            };

            for principal in principals {
                let Ok(address) = principal.node_ip.parse::<IpAddr>() else {
                    continue;
                };

                rules.entry(address).or_default().push(rule.clone());
            }
        }

        rules
    });

    Ok(entry)
}

/// `reachability` (`sshtest.go:734`): whether a source with these rules can
/// log in as `user` through:
///
/// - any of its rules (`accept_hit`, satisfies accept assertions)
/// - a check-action rule (`check_hit`, satisfies check assertions)
/// - a rule that is not a check (`plain_hit`)
fn reachability(rules: &[SSHRule], user: &str) -> (bool, bool, bool) {
    let mut accept_hit = false;
    let mut check_hit = false;
    let mut plain_hit = false;

    for rule in rules {
        let allowed = rule
            .ssh_users
            .as_ref()
            .is_some_and(|users| ssh_user_map_allows(users, user));

        if !allowed {
            continue;
        }

        let Some(action) = &rule.action else {
            continue;
        };

        accept_hit = true;

        if action.hold_and_delegate.is_empty() {
            plain_hit = true;
        } else {
            check_hit = true;
        }

        // Early-out only when every bit is set: a rule satisfying accept
        // does not always satisfy check.
        if check_hit && plain_hit {
            return (accept_hit, check_hit, plain_hit);
        }
    }

    (accept_hit, check_hit, plain_hit)
}

/// `sshUserMapAllows` (`sshtest.go:771`): whether the SSH users map permits
/// `user`.
///
/// - `["root"] == "root"` allows root; `""` disallows it.
/// - `["*"] == "="` is the wildcard fallback for non-root users (set when
///   the rule lists `autogroup:nonroot`).
/// - `[<literal>] == <literal>` for every named user.
fn ssh_user_map_allows(users: &BTreeMap<String, String>, user: &str) -> bool {
    if user.is_empty() {
        return false;
    }

    if let Some(value) = users.get(user) {
        return !value.is_empty();
    }

    if user == "root" {
        return false;
    }

    // Wildcard fallback for non-root users.
    if let Some(value) = users.get("*") {
        return !value.is_empty();
    }

    false
}

/// The width of an address's family in bits.
fn address_width(address: IpAddr) -> u8 {
    if address.is_ipv4() { 32 } else { 128 }
}
