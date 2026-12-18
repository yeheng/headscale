//! The policy's `tests` block: ACL reachability assertions (`test.go`).
//!
//! A `tests` entry asserts that traffic from one source alias to a named
//! `alias:port` destination is allowed (an `accept` entry) or denied (a `deny`
//! entry) by the compiled filter rules, which fold in both `acls` and `grants`.
//! The evaluation works on the same filter rules a node is given: the rules are
//! parsed once, and each assertion is answered by walking them.
//!
//! # Semantics
//!
//! - A source alias resolves to prefixes like any rule alias. A wildcard,
//!   `autogroup:member`, `autogroup:tagged`, an address range or a `hosts`
//!   entry holding one is refused as unknown, as is a `user@` token that names
//!   no user or several; a group whose members are unregistered resolves to no
//!   addresses rather than an error.
//! - A destination parses as `alias:port`. An `accept` asks that *every* source
//!   prefix reaches *every* node behind the destination (the destination's
//!   addresses are split per node, with any unassigned addresses as a final
//!   group); a `deny` passes only when *none* is reached.
//! - An empty `proto` means the client's default set (TCP, UDP, ICMP, ICMPv6):
//!   a rule restricted to any of those matches. A rule with no protocol
//!   restriction matches everything.
//! - A rule's destination allows a requested port range when the requested
//!   range lies wholly inside the rule's range.
//!
//! # Failure rendering
//!
//! A failed run renders one line per error or failed assertion, with the
//! source label and protocol suffix, capped at 100 lines and with each label
//! clipped to 256 bytes (plus `...`); failures past the cap are counted in a
//! final `... and N more` line. `RunTests` and `SetPolicy` wrap the rendering
//! in `test(s) failed:\n...`.
//!
//! # The report
//!
//! A run that did not pass is also [`report::Failure::TestsFailed`]: every
//! failed assertion and every entry that could not run, with
//! `sourceSentence` for a source that did not resolve, which
//! [`crate::policy::report::explain`] places at its entry.
//! `CheckPolicy`, `ValidatePolicy` and `standIns` are ported below, each
//! as a `String` for the older APIs and as a [`report::Failure`] tree.
//!
//! # `CheckPolicy`, `ValidatePolicy` and the stand-ins
//!
//! [`check_policy`] is `CheckPolicy` (`test.go:828`): it runs the
//! `ValidatePolicy` write boundary, tests included, against the synthetic
//! users and nodes [`stand_ins`] builds from the policy instead of a tailnet.
//! Every user the policy names gets a user and an untagged node, every
//! `user:*@domain` gets one user for the domain, every declared tag gets a
//! tagged node, and every address inside a prefix (narrower than the default
//! allocation ranges) the policy names is skipped. [`validate_policy`] is
//! `ValidatePolicy`: `PreparePolicy` on a throwaway manager.
//!
//! # The oracle
//!
//! `rust/harness/goread/cmd/huscan -tests` replays every capture of
//! `hscontrol/policy/v2/testdata/policytest_results/` and `sshtest_results/`
//! through the original's `PolicyManager` (`NewPolicyManager`, `RunTests`,
//! `RunSSHTests`, `SetPolicy`) against the capture's topology;
//! `rust/state-rs/tests/policy_tests.rs` runs the same calls here and compares
//! the dumps byte for byte. A capture's own `error` flag is not the oracle.
//! `huscan -checkpolicy` answers the original's `CheckPolicy` for every capture
//! and for the fixtures in `tests/fixtures/policy-check/`;
//! `rust/state-rs/tests/policy_check.rs` compares the accept/refuse decision
//! and the exact failure text when the policy only failed its tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::policy::compile::{
    FilterRule, Node, Resolved, User, compile_filter_rules, matching_users, resolve_alias,
};
use crate::policy::ipset::{IpRange, IpSet, IpSetBuilder, parse_ip_set};
use crate::policy::report::{FailedTestData, Failure, TestErrorData};
use crate::policy::types::{
    Alias, AliasWithPorts, Owner, Policy, PolicyTest, PortRange, Prefix, Protocol, Username,
};
use crate::policy::validate::is_address_range;

/// The cap on rendered failure lines (`maxTestFailureLines`, `test.go:221`).
const MAX_TEST_FAILURE_LINES: usize = 100;

/// The cap on a label's bytes (`maxTestLabelBytes`, `test.go:222`).
const MAX_TEST_LABEL_BYTES: usize = 256;

/// The result of one `tests` entry (`PolicyTestResult`, `test.go:143`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyTestResult {
    /// The source alias as written.
    pub src: String,
    /// The protocol restriction; `""` for none.
    pub proto: Protocol,
    /// Whether every assertion held and the entry could be evaluated.
    pub passed: bool,
    /// Non-assertion problems: source resolution, destination parse or
    /// evaluation errors, in order.
    pub errors: Vec<String>,
    /// Why `src` did not resolve, when that was the error.
    pub source_err: Option<String>,
    /// `accept` destinations that were allowed.
    pub accept_ok: Vec<String>,
    /// `accept` destinations that were denied.
    pub accept_fail: Vec<String>,
    /// `deny` destinations that were denied.
    pub deny_ok: Vec<String>,
    /// `deny` destinations that were allowed.
    pub deny_fail: Vec<String>,
}

/// The aggregate result of one `tests` run (`PolicyTestResults`,
/// `test.go:163`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyTestResults {
    /// Whether every entry passed.
    pub all_passed: bool,
    /// One result per entry, in the order written.
    pub results: Vec<PolicyTestResult>,
}

impl PolicyTestResults {
    /// `PolicyTestResults.Errors` (`test.go:175`): the failure breakdown, `""`
    /// when every test passed.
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
            let proto_suffix = if result.proto.as_str().is_empty() {
                String::new()
            } else {
                format!(" ({})", result.proto)
            };

            for error in &result.errors {
                failures.add(format!("{src}{proto_suffix}: {}", clip_test_label(error)));
            }

            for dst in &result.accept_fail {
                failures.add(format!(
                    "{src} -> {}{proto_suffix}: expected ALLOWED, got DENIED",
                    clip_test_label(dst)
                ));
            }

            for dst in &result.deny_fail {
                failures.add(format!(
                    "{src} -> {}{proto_suffix}: expected DENIED, got ALLOWED",
                    clip_test_label(dst)
                ));
            }
        }

        failures.render()
    }

    /// `wrapTestResult` (`test.go:293`) with `data` (`test.go:330`): the run
    /// as a `TestsFailedError` when an entry did not pass, with every failed
    /// assertion and every entry that could not run, for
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
                    Some(source_err) => source_sentence(&result.src, source_err),
                    None => error.clone(),
                };

                unevaluated.push(TestErrorData {
                    block: "tests",
                    index,
                    message,
                });
            }

            for dst in &result.accept_fail {
                failed.push(FailedTestData {
                    kind: "acl",
                    index,
                    src: result.src.clone(),
                    dst: dst.clone(),
                    user: String::new(),
                    want: "accept",
                    got: "deny",
                });
            }

            for dst in &result.deny_fail {
                failed.push(FailedTestData {
                    kind: "acl",
                    index,
                    src: result.src.clone(),
                    dst: dst.clone(),
                    user: String::new(),
                    want: "deny",
                    got: "accept",
                });
            }
        }

        Some(Failure::TestsFailed {
            failed,
            unevaluated,
            display: format!("test(s) failed:\n{}", self.errors()),
        })
    }
}

/// `testFailures` (`test.go:228`): a bounded list of failure lines, counting
/// the lines past the cap instead of rendering them.
#[derive(Debug, Default)]
pub(crate) struct TestFailures {
    lines: Vec<String>,
    omitted: usize,
}

impl TestFailures {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn full(&self) -> bool {
        self.lines.len() >= MAX_TEST_FAILURE_LINES
    }

    pub(crate) fn add(&mut self, line: String) {
        if self.full() {
            self.omitted += 1;
        } else {
            self.lines.push(line);
        }
    }

    pub(crate) fn render(self) -> String {
        let mut lines = self.lines;

        if self.omitted > 0 {
            lines.push(format!("... and {} more", self.omitted));
        }

        lines.join("\n")
    }
}

/// `clipTestLabel` (`test.go:257`): shorten a label to 256 bytes, cutting at a
/// character boundary and appending `...`.
pub(crate) fn clip_test_label(label: &str) -> String {
    if label.len() <= MAX_TEST_LABEL_BYTES {
        return label.to_owned();
    }

    let mut end = MAX_TEST_LABEL_BYTES;

    while !label.is_char_boundary(end) {
        end -= 1;
    }

    format!("{}...", &label[..end])
}

/// `types.Users.String()` (`users.go:49`): `[ 2: yala, 7: yala,  ]`.
pub(crate) fn users_string(users: &[&User]) -> String {
    let mut out = String::from("[ ");

    for user in users {
        let _ = write!(out, "{}: {}, ", user.id, user.name);
    }

    out.push_str(" ]");

    out
}

/// One destination of a compiled rule, its addresses parsed once.
#[derive(Debug)]
struct TestRuleDst {
    ips: IpSet,
    ports: PortRange,
}

/// A compiled rule with its addresses parsed (`testRule`, `test.go:628`).
#[derive(Debug)]
struct TestRule {
    srcs: IpSet,
    protos: Vec<u8>,
    dsts: Vec<TestRuleDst>,
}

/// The context one `tests` run evaluates against.
struct TestContext<'a> {
    policy: &'a Policy,
    rules: &'a [TestRule],
    users: &'a [User],
    nodes: &'a [Node],
}

/// `parseTestRules` (`test.go:665`): parse every rule's addresses once per run.
/// Unparseable entries are skipped, as in the original.
fn parse_test_rules(filter: &[FilterRule]) -> Vec<TestRule> {
    let mut rules = Vec::with_capacity(filter.len());

    for rule in filter {
        let mut srcs = IpSetBuilder::new();

        for raw in &rule.src_ips {
            if let Ok(set) = parse_ip_set(raw, None) {
                srcs.add_set(&set);
            }
        }

        let mut dsts: BTreeMap<(u16, u16), IpSetBuilder> = BTreeMap::new();

        for dst in &rule.dst_ports {
            let Ok(set) = parse_ip_set(&dst.ip, None) else {
                continue;
            };

            dsts.entry((dst.ports.first, dst.ports.last))
                .or_default()
                .add_set(&set);
        }

        let dsts = dsts
            .into_iter()
            .map(|((first, last), builder)| TestRuleDst {
                ips: builder.build(),
                ports: PortRange { first, last },
            })
            .collect();

        rules.push(TestRule {
            srcs: srcs.build(),
            protos: rule.ip_proto.clone(),
            dsts,
        });
    }

    rules
}

/// `runPolicyTests` (`test.go:399`): every test entry against the compiled
/// filter rules. Pure: it locks nothing and mutates no input.
///
/// # Panics
///
/// Never panics; every error is recorded on the entry's result.
#[must_use]
pub fn run_policy_tests(
    policy: &Policy,
    filter: &[FilterRule],
    users: &[User],
    nodes: &[Node],
) -> PolicyTestResults {
    let rules = parse_test_rules(filter);
    let context = TestContext {
        policy,
        rules: &rules,
        users,
        nodes,
    };

    let mut results = PolicyTestResults {
        all_passed: true,
        results: Vec::with_capacity(policy.tests.len()),
    };

    for test in &policy.tests {
        let result = run_policy_test(test, &context);

        if !result.passed {
            results.all_passed = false;
        }

        results.results.push(result);
    }

    results
}

/// `evaluateTests` (`test.go:375`): run the block against a fresh compile of
/// `policy`, without touching any manager state, as the original's error tree's error tree: the run's `TestsFailedError`
/// when any entry did not pass, for [`crate::policy::report::explain`].
pub(crate) fn evaluate_tests_failure(
    policy: Option<&Policy>,
    users: &[User],
    nodes: &[Node],
) -> Option<Failure> {
    let policy = policy?;

    if policy.tests.is_empty() {
        return None;
    }

    let filter = compile_filter_rules(policy, users, nodes);

    run_policy_tests(policy, &filter, users, nodes).failure()
}

/// `sourceSentence` (`test.go:1057`): why the source `src` of a test did not
/// resolve, without the steps that wrap the reason.
pub(crate) fn source_sentence(src: &str, err: &str) -> String {
    let quote = crate::policy::report::go_quote;

    let sentence = |what: &str| format!("the source {} {what}", quote(src));

    if err.starts_with("resolving: user not found:") {
        return sentence("matches no user");
    }

    if err.starts_with("resolving: multiple users found:") {
        return sentence("matches more than one user");
    }

    if err.starts_with("unknown user or host:") {
        return sentence("names no user or host");
    }

    let inner = err
        .strip_prefix("invalid alias: ")
        .or_else(|| err.strip_prefix("resolving: "))
        .unwrap_or(err);

    format!("the source {} cannot be resolved: {inner}", quote(src))
}

/// `runPolicyTest` (`test.go:420`): evaluate one entry.
fn run_policy_test(test: &PolicyTest, context: &TestContext<'_>) -> PolicyTestResult {
    let mut result = PolicyTestResult {
        src: test.src.clone(),
        proto: test.proto.clone(),
        passed: true,
        ..PolicyTestResult::default()
    };

    let src_prefixes =
        match resolve_test_source(&test.src, context.policy, context.users, context.nodes) {
            Ok(prefixes) => prefixes,
            Err(error) => {
                result.passed = false;
                result
                    .errors
                    .push(format!("failed to resolve source {:?}: {error}", test.src));
                result.source_err = Some(error);

                return result;
            }
        };

    if src_prefixes.is_empty() {
        result.passed = false;
        result
            .errors
            .push(format!("source {:?} resolved to no IP addresses", test.src));

        return result;
    }

    check_destinations(
        &test.accept,
        true,
        &src_prefixes,
        &test.proto,
        context,
        &mut result,
    );
    check_destinations(
        &test.deny,
        false,
        &src_prefixes,
        &test.proto,
        context,
        &mut result,
    );

    result
}

/// The accept or deny loop of `runPolicyTest`.
fn check_destinations(
    destinations: &[String],
    want_allowed: bool,
    src_prefixes: &[Prefix],
    proto: &Protocol,
    context: &TestContext<'_>,
    result: &mut PolicyTestResult,
) {
    for dst in destinations {
        match eval_reachability(src_prefixes, dst, proto, context, want_allowed) {
            Err(error) => {
                result.passed = false;
                result
                    .errors
                    .push(format!("error testing {dst:?}: {error}"));
            }
            Ok(allowed) => {
                let ok = allowed == want_allowed;

                if !ok {
                    result.passed = false;
                }

                if want_allowed {
                    if ok {
                        result.accept_ok.push(dst.clone());
                    } else {
                        result.accept_fail.push(dst.clone());
                    }
                } else if ok {
                    result.deny_ok.push(dst.clone());
                } else {
                    result.deny_fail.push(dst.clone());
                }
            }
        }
    }
}

/// `resolveTestSource` (`test.go:480`): parse and resolve an ACL test source.
fn resolve_test_source(
    src: &str,
    policy: &Policy,
    users: &[User],
    nodes: &[Node],
) -> Result<Vec<Prefix>, String> {
    let alias = Alias::parse(src).map_err(|error| format!("invalid alias: {}", error.message()))?;

    let unknown = is_address_range(policy, &alias)
        || matches!(alias, Alias::Wildcard)
        || matches!(
            &alias,
            Alias::AutoGroup(group)
                if matches!(group.as_str(), "autogroup:tagged" | "autogroup:member")
        );

    if unknown {
        return Err(format!("unknown user or host: {src:?}"));
    }

    if let Alias::User(username) = &alias {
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
    }

    let resolved = resolve_alias(policy, users, nodes, &alias)
        .map_err(|error| format!("resolving: {error}"))?;

    if resolved.set().is_empty() {
        return Ok(Vec::new());
    }

    Ok(resolved.prefixes())
}

/// `evalReachability` (`test.go:531`): whether every source prefix reaches
/// `dst` for the requested protocol. With `every_node` (an accept), every node
/// behind `dst` must be reached; otherwise (a deny) any address of `dst` will
/// do, so the assertion is answered `false` as soon as one address is reached.
fn eval_reachability(
    src_prefixes: &[Prefix],
    dst: &str,
    proto: &Protocol,
    context: &TestContext<'_>,
    every_node: bool,
) -> Result<bool, String> {
    let awp = AliasWithPorts::parse(dst)
        .map_err(|error| format!("invalid destination {dst:?}: {}", error.message()))?;

    let dst_addrs = resolve_alias(context.policy, context.users, context.nodes, &awp.alias)
        .map_err(|error| format!("resolving destination: {error}"))?;

    if dst_addrs.set().is_empty() {
        return Err(format!("destination resolved to no IP addresses: {dst:?}"));
    }

    let targets = if every_node {
        node_targets(&dst_addrs, context.nodes)
    } else {
        vec![dst_addrs.prefixes()]
    };

    for src in src_prefixes {
        for target in &targets {
            if !src_reaches_dst(*src, target, &awp.ports, proto, context.rules) {
                return Ok(false);
            }
        }
    }

    Ok(true)
}

/// `nodeTargets` (`test.go:575`): split `dst` into each node's own addresses
/// and, when any are left, the addresses no node holds.
fn node_targets(dst: &Resolved, nodes: &[Node]) -> Vec<Vec<Prefix>> {
    let mut rest = IpSetBuilder::new();

    for prefix in dst.prefixes() {
        rest.add_prefix(prefix.address(), prefix.bits());
    }

    let mut targets = Vec::new();

    for node in nodes {
        let mut own = Vec::new();

        for ip in node.ips() {
            if dst.contains(ip) {
                own.push(Prefix::from_parts(ip, prefix_width(ip)));
                rest.remove_prefix(ip, prefix_width(ip));
            }
        }

        if !own.is_empty() {
            targets.push(own);
        }
    }

    let left: Vec<Prefix> = rest
        .build()
        .prefixes()
        .into_iter()
        .map(|(address, bits)| Prefix::from_parts(address, bits))
        .collect();

    if !left.is_empty() {
        targets.push(left);
    }

    targets
}

/// `srcReachesDst` (`test.go:733`): whether any rule allows traffic from
/// `src` to at least one prefix of `dst_prefixes` on one of `ports` (any port
/// when empty) for `proto`.
fn src_reaches_dst(
    src: Prefix,
    dst_prefixes: &[Prefix],
    ports: &[PortRange],
    proto: &Protocol,
    rules: &[TestRule],
) -> bool {
    let mut requested = proto.iana_numbers();

    if requested.is_empty() {
        requested = vec![6, 17, 1, 58];
    }

    for rule in rules {
        if !rule.srcs.overlaps_prefix(src.address(), src.bits()) {
            continue;
        }

        if !rule_matches_proto(rule, &requested) {
            continue;
        }

        if rule_allows_any_dest(rule, dst_prefixes, ports) {
            return true;
        }
    }

    false
}

/// `ruleMatchesProto` (`test.go:767`): an unset `IPProto` matches everything;
/// otherwise any requested protocol present in the rule satisfies it.
fn rule_matches_proto(rule: &TestRule, requested: &[u8]) -> bool {
    if rule.protos.is_empty() {
        return true;
    }

    rule.protos.iter().any(|proto| requested.contains(proto))
}

/// `ruleAllowsAnyDest` (`test.go:784`).
fn rule_allows_any_dest(rule: &TestRule, dst_prefixes: &[Prefix], ports: &[PortRange]) -> bool {
    rule.dsts.iter().any(|dst| {
        ports_allowed(ports, dst.ports)
            && dst_prefixes
                .iter()
                .any(|prefix| dst.ips.overlaps_prefix(prefix.address(), prefix.bits()))
    })
}

/// `portsAllowed` (`test.go:804`): at least one requested range lies wholly
/// inside `allowed`; empty requested means any port.
fn ports_allowed(requested: &[PortRange], allowed: PortRange) -> bool {
    if requested.is_empty() {
        return true;
    }

    requested
        .iter()
        .any(|range| range.first >= allowed.first && range.last <= allowed.last)
}

/// The width of an address's family in bits.
fn prefix_width(address: IpAddr) -> u8 {
    if address.is_ipv4() { 32 } else { 128 }
}

/// `standInPrefix4`/`standInPrefix6` (`test.go:814`): the ranges headscale
/// allocates addresses from by default.
const STAND_IN_PREFIX4_BITS: u8 = 10;
const STAND_IN_PREFIX6_BITS: u8 = 48;

/// `CheckPolicy` (`test.go:828`): `ValidatePolicy` against the stand-ins
/// [`stand_ins`] builds from the policy instead of a tailnet.
///
/// `ParsePolicy` runs first (decode then `validate()`), and an error there is
/// wrapped `parsing policy: ...`, as in the original; empty input still parses
/// to no policy and then fails `ValidatePolicy` with
/// [`crate::policy::manager::ERR_POLICY_EMPTY`]. When the policy parses, the
/// tests run against the policy's own stand-in users and nodes, so what this
/// answers is exactly whether `headscale check policy` accepts the text.
///
/// # Errors
///
/// `parsing policy: ...` for a decode or validation refusal, or the
/// `ValidatePolicy` error as-is (including `test(s) failed:\n...` when the
/// policy's `tests`/`sshTests` fail against the stand-ins).
pub fn check_policy(bytes: &[u8]) -> Result<(), String> {
    check_policy_failure(bytes).map_err(|failure| failure.to_string())
}

/// [`check_policy`] as the original's error tree: `parsing policy: …` around a
/// refusal of the parse, a step that refuses the policy before its tests run,
/// so [`crate::policy::report::explain`] places it and counts the tests not
/// run.
///
/// # Errors
///
/// [`Failure`].
pub fn check_policy_failure(bytes: &[u8]) -> Result<(), Failure> {
    let policy = crate::policy::manager::unmarshal_policy_failure(bytes)
        .map_err(|failure| Failure::context("parsing policy", failure, true))?;

    let (users, nodes) = match &policy {
        Some(policy) => stand_ins(policy),
        None => (Vec::new(), Vec::new()),
    };

    validate_policy_failure(bytes, &users, &nodes)
}

/// `config.CheckPolicyText` and `CheckPolicyData` (`hscontrol/config/check.go`):
/// the CLI's `check policy` verdict and the number of `tests` and `sshTests`
/// entries it prints.
///
/// [`crate::policy::hujson::check_policy_text`] runs first, as
/// `config.CheckPolicyText` runs `policyv2.CheckPolicyText` (the NUL, empty
/// and not-an-object refusals); then [`check_policy`], whose verdict is the
/// one `ValidatePolicy` gives against stand-ins; the count is the parsed
/// policy's `len(tests) + len(sshTests)`, as `CheckPolicyData` counts it.
///
/// # Errors
///
/// The sentence of the original's error: a text refusal, or [`check_policy`]'s
/// error. [`check_policy_text_failure`] answers the same refusals as the
/// original's error tree, which `report.rs` places in the policy.
pub fn check_policy_text(bytes: &[u8]) -> Result<usize, String> {
    check_policy_text_failure(bytes).map_err(|failure| failure.to_string())
}

/// [`check_policy_text`] as the original's error tree: the three text
/// refusals of `CheckPolicyText` placed as the original places them, then
/// [`check_policy_failure`].
///
/// # Errors
///
/// [`Failure`].
pub fn check_policy_text_failure(bytes: &[u8]) -> Result<usize, Failure> {
    use crate::policy::hujson::PolicyTextError;

    let place = |line: usize, column: usize| {
        (
            i64::try_from(line).unwrap_or(i64::MAX),
            i64::try_from(column).unwrap_or(i64::MAX),
        )
    };

    crate::policy::hujson::check_policy_text(bytes).map_err(|error| match error {
        PolicyTextError::Nul { line, column } => {
            let (line, column) = place(line, column);

            Failure::Nul { line, column }
        }
        PolicyTextError::Empty => Failure::Empty,
        PolicyTextError::NotObject { line, column } => {
            let (line, column) = place(line, column);

            Failure::NotObject { line, column }
        }
    })?;

    check_policy_failure(bytes)?;

    let policy = crate::policy::manager::unmarshal_policy_failure(bytes)
        .map_err(|failure| Failure::context("parsing policy", failure, true))?;

    Ok(policy.map_or(0, |policy| policy.tests.len() + policy.ssh_tests.len()))
}

/// `ValidatePolicy` (`test.go:847`): the `PolicyManager.SetPolicy` write
/// boundary on a throwaway manager, `tests` and `sshTests` included.
///
/// # Errors
///
/// The [`crate::policy::manager::PolicyManager::prepare_policy`] error: the
/// throwaway manager's build error, the `set_policy` error as-is, or
/// `verifying SSH rules: ...`.
pub fn validate_policy(
    bytes: &[u8],
    users: &[User],
    nodes: &[Node],
) -> Result<(), String> {
    validate_policy_failure(bytes, users, nodes).map_err(|failure| failure.to_string())
}

/// [`validate_policy`] as the original's error tree.
///
/// # Errors
///
/// [`Failure`].
pub fn validate_policy_failure(
    bytes: &[u8],
    users: &[User],
    nodes: &[Node],
) -> Result<(), Failure> {
    crate::policy::manager::PolicyManager::prepare_policy_failure(bytes, users, nodes).map(|_| ())
}

/// `standIns` (`test.go:856`): the users and nodes `CheckPolicy` evaluates a
/// policy against.
///
/// One user, with one untagged node, for every user the policy names
/// (`user:` is dropped and a trailing `@` is trimmed, so `user:*@domain`
/// becomes a user named and mailed `*@domain` and `user:alice@` the user
/// `alice`); one tagged node for every tag in `tagOwners`; both sorted. Users
/// and nodes take addresses in order from the default allocation prefixes
/// `100.64.0.0/10` and `fd7a:115c:a1e0::/48` with their first address removed,
/// skipping every address inside a prefix narrower than those ranges that the
/// policy names, so a rule written with an IP never reaches a stand-in by
/// accident. Nodes take `None` for an address when the free range runs out.
#[allow(clippy::too_many_lines)] // the original's standIns walks every policy field in order
pub(crate) fn stand_ins(policy: &Policy) -> (Vec<User>, Vec<Node>) {
    let mut names = BTreeSet::new();
    let mut free4 = IpSetBuilder::new();
    let mut free6 = IpSetBuilder::new();

    let prefix4 = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0));
    let prefix6 = IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0));

    free4.add_prefix(prefix4, STAND_IN_PREFIX4_BITS);
    free4.remove_prefix(prefix4, 32);
    free6.add_prefix(prefix6, STAND_IN_PREFIX6_BITS);
    free6.remove_prefix(prefix6, 128);

    // `walkNames`: every user, alias, owner, auto approver and prefix the
    // policy names, tests included. The order is `walkNames`, though the
    // original's map walks make it unordered and the callback is a set
    // insertion.
    for (_, members) in &policy.groups {
        for member in members {
            add_stand_in_username(member, &mut names);
        }
    }

    for (_, host_prefix) in &policy.hosts {
        add_stand_in_prefix(*host_prefix, &mut free4, &mut free6);
    }

    for (_, owners) in &policy.tag_owners {
        for owner in owners {
            add_stand_in_owner(owner, &mut names);
        }
    }

    for (route, approvers) in &policy.auto_approvers.routes {
        if let Some(route) = route {
            add_stand_in_prefix(*route, &mut free4, &mut free6);
        }

        for approver in approvers {
            add_stand_in_owner(approver, &mut names);
        }
    }

    for approver in &policy.auto_approvers.exit_node {
        add_stand_in_owner(approver, &mut names);
    }

    for acl in &policy.acls {
        for source in &acl.sources {
            add_stand_in_alias(source, &mut names, &mut free4, &mut free6);
        }

        for destination in &acl.destinations {
            add_stand_in_alias(&destination.alias, &mut names, &mut free4, &mut free6);
        }
    }

    for grant in &policy.grants {
        for source in &grant.sources {
            add_stand_in_alias(source, &mut names, &mut free4, &mut free6);
        }

        for destination in &grant.destinations {
            add_stand_in_alias(destination, &mut names, &mut free4, &mut free6);
        }
    }

    for grant in &policy.node_attrs {
        for target in &grant.targets {
            add_stand_in_alias(target, &mut names, &mut free4, &mut free6);
        }
    }

    for rule in &policy.ssh {
        for source in &rule.sources {
            add_stand_in_alias(source, &mut names, &mut free4, &mut free6);
        }

        for destination in &rule.destinations {
            add_stand_in_alias(destination, &mut names, &mut free4, &mut free6);
        }
    }

    for test in &policy.tests {
        // A malformed entry names nothing here; running the tests reports it.
        if let Ok(alias) = Alias::parse(&test.src) {
            add_stand_in_alias(&alias, &mut names, &mut free4, &mut free6);
        }

        for destination in test.accept.iter().chain(test.deny.iter()) {
            if let Ok(destination) = AliasWithPorts::parse(destination) {
                add_stand_in_alias(&destination.alias, &mut names, &mut free4, &mut free6);
            }
        }
    }

    for test in &policy.ssh_tests {
        if let Some(source) = &test.src {
            add_stand_in_alias(source, &mut names, &mut free4, &mut free6);
        }

        for destination in &test.dst {
            add_stand_in_alias(destination, &mut names, &mut free4, &mut free6);
        }
    }

    let mut users = Vec::with_capacity(names.len());

    for (index, name) in names.into_iter().enumerate() {
        let id = i64::try_from(index + 1).expect("a policy cannot name more users than fit in i64");
        let email = if name.contains('@') {
            name.clone()
        } else {
            String::new()
        };

        users.push(User {
            id,
            name,
            email,
            provider_identifier: None,
        });
    }

    let set4 = free4.build();
    let set6 = free6.build();
    let mut next4 = StandInAddresses::new(&set4);
    let mut next6 = StandInAddresses::new(&set6);

    let mut tags: Vec<String> = policy
        .tag_owners
        .iter()
        .map(|(tag, _)| tag.as_str().to_owned())
        .collect();
    tags.sort();
    tags.dedup();

    let mut nodes = Vec::with_capacity(users.len() + tags.len());

    for user in &users {
        let id = i64::try_from(nodes.len() + 1)
            .expect("a policy cannot name more nodes than fit in i64");

        nodes.push(Node {
            id,
            given_name: user.name.clone(),
            ipv4: next4.next(),
            ipv6: next6.next(),
            tags: Vec::new(),
            user_id: Some(user.id),
            approved_routes: Vec::new(),
            announced_routes: Vec::new(),
            approved: false,
        });
    }

    for tag in tags {
        let id = i64::try_from(nodes.len() + 1)
            .expect("a policy cannot name more nodes than fit in i64");

        nodes.push(Node {
            id,
            given_name: tag.clone(),
            ipv4: next4.next(),
            ipv6: next6.next(),
            tags: vec![tag],
            user_id: None,
            approved_routes: Vec::new(),
            announced_routes: Vec::new(),
            approved: false,
        });
    }

    (users, nodes)
}

/// The username half of `standIns`' `add`.
fn add_stand_in_username(username: &Username, names: &mut BTreeSet<String>) {
    let text = username.as_str();
    let text = text.strip_prefix("user:").unwrap_or(text);
    let text = text.strip_suffix('@').unwrap_or(text);

    names.insert(text.to_owned());
}

/// The owner half of `standIns`' `add`: only a user token names a stand-in
/// user; groups and tags are not expanded.
fn add_stand_in_owner(owner: &Owner, names: &mut BTreeSet<String>) {
    if let Owner::User(username) = owner {
        add_stand_in_username(username, names);
    }
}

/// The prefix half of `standIns`' `add`: a prefix strictly narrower than the
/// default allocation range of its family is carved out of both free sets.
fn add_stand_in_prefix(prefix: Prefix, free4: &mut IpSetBuilder, free6: &mut IpSetBuilder) {
    let bits = prefix.bits();
    let address = prefix.address();

    if (bits > STAND_IN_PREFIX4_BITS && address.is_ipv4())
        || (bits > STAND_IN_PREFIX6_BITS && address.is_ipv6())
    {
        free4.remove_prefix(address, bits);
        free6.remove_prefix(address, bits);
    }
}

/// The alias half of `standIns`' `add`: a user alias names a user, a prefix
/// carves its addresses out; every other alias kind is ignored.
fn add_stand_in_alias(
    alias: &Alias,
    names: &mut BTreeSet<String>,
    free4: &mut IpSetBuilder,
    free6: &mut IpSetBuilder,
) {
    match alias {
        Alias::User(username) => add_stand_in_username(username, names),
        Alias::Prefix(prefix) => add_stand_in_prefix(*prefix, free4, free6),
        _ => {}
    }
}

/// `standInAddrs` (`test.go:949`): the addresses of a set in order, then
/// `None` once they run out.
struct StandInAddresses<'a> {
    ranges: &'a [IpRange],
    index: usize,
    current: Option<IpAddr>,
}

impl<'a> StandInAddresses<'a> {
    fn new(set: &'a IpSet) -> Self {
        Self {
            ranges: set.ranges(),
            index: 0,
            current: None,
        }
    }
}

impl Iterator for StandInAddresses<'_> {
    type Item = IpAddr;

    fn next(&mut self) -> Option<IpAddr> {
        loop {
            let range = *self.ranges.get(self.index)?;
            let candidate = self.current.unwrap_or_else(|| range.from());

            if candidate > range.to() {
                self.index += 1;
                self.current = None;

                continue;
            }

            if let Some(next) = next_address(candidate) {
                self.current = Some(next);
            } else {
                self.index += 1;
                self.current = None;
            }

            return Some(candidate);
        }
    }
}

/// The next address of the same family, or `None` at the family's last
/// address (`netip.Addr.Next` yields an invalid address there).
fn next_address(address: IpAddr) -> Option<IpAddr> {
    match address {
        IpAddr::V4(address) => u32::from(address)
            .checked_add(1)
            .map(|next| IpAddr::V4(Ipv4Addr::from(next))),
        IpAddr::V6(address) => u128::from(address)
            .checked_add(1)
            .map(|next| IpAddr::V6(Ipv6Addr::from(next))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::types::decode;

    fn prefix(text: &str) -> Prefix {
        let (address, bits) = text.split_once('/').expect("a prefix with a width");
        Prefix::from_parts(
            address.parse().expect("a prefix address"),
            bits.parse().expect("a prefix width"),
        )
    }

    fn contains(candidate: Prefix, address: IpAddr) -> bool {
        IpRange::of_prefix(candidate.address(), candidate.bits()).contains(address)
    }

    #[test]
    #[allow(clippy::too_many_lines)] // the table is the original's TestStandIns, one case per line
    fn stand_ins_follow_the_originals_table() {
        let policy = decode(
            br#"{
                "groups":    {"group:a": ["g@"]},
                "hosts":     {"h": "100.64.0.1", "net": "100.64.0.8/30"},
                "tagOwners": {"tag:t": ["o@"], "tag:u": ["group:a"]},
                "autoApprovers": {
                    "routes":   {"10.0.0.0/8": ["r@"]},
                    "exitNode": ["e@example.com"]
                },
                "acls": [
                    {"action": "accept", "src": ["as@", "user:*@example.com"], "dst": ["ad@:22", "100.64.0.2:22", "100.64.0.0/10:80", "h:22", "net:22"]}
                ],
                "grants":    [{"src": ["gs@"], "dst": ["gd@"], "ip": ["*"]}],
                "nodeAttrs": [{"target": ["na@"], "attr": ["randomize-client-port"]}],
                "ssh":       [{"action": "accept", "src": ["ss@"], "dst": ["autogroup:self"], "users": ["root"]}],
                "tests":     [{"src": "ts@", "accept": ["td@:22", "100.64.0.3:22"], "deny": ["tn@:80"]}],
                "sshTests":  [{"src": "xs@", "dst": ["tag:t"], "accept": ["root"]}]
            }"#,
        )
        .expect("the stand-in policy decodes");

        let (users, nodes) = stand_ins(&policy);

        let names: Vec<&str> = users.iter().map(|user| user.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "*@example.com",
                "ad",
                "as",
                "e@example.com",
                "g",
                "gd",
                "gs",
                "na",
                "o",
                "r",
                "ss",
                "td",
                "tn",
                "ts",
                "xs",
            ],
            "one user per user token and per user:*@ domain, sorted"
        );

        for (index, user) in users.iter().enumerate() {
            assert_eq!(user.id, i64::try_from(index + 1).expect("the id"));
        }

        assert_eq!(users[0].email, "*@example.com");
        assert_eq!(users[3].email, "e@example.com");
        assert_eq!(users[1].email, "");

        assert_eq!(
            nodes.len(),
            users.len() + 2,
            "one node per user and per tag"
        );

        let excluded = [
            prefix("100.64.0.0/32"),
            prefix("100.64.0.1/32"),
            prefix("100.64.0.2/32"),
            prefix("100.64.0.3/32"),
            prefix("100.64.0.8/30"),
        ];
        let range4 = prefix("100.64.0.0/10");
        let range6 = prefix("fd7a:115c:a1e0::/48");
        let first6: IpAddr = "fd7a:115c:a1e0::".parse().expect("the first IPv6");

        let expected4: Vec<IpAddr> = [
            "100.64.0.4",
            "100.64.0.5",
            "100.64.0.6",
            "100.64.0.7",
            "100.64.0.12",
            "100.64.0.13",
            "100.64.0.14",
            "100.64.0.15",
            "100.64.0.16",
            "100.64.0.17",
            "100.64.0.18",
            "100.64.0.19",
            "100.64.0.20",
            "100.64.0.21",
            "100.64.0.22",
            "100.64.0.23",
            "100.64.0.24",
        ]
        .iter()
        .map(|text| text.parse().expect("an address"))
        .collect();
        let expected6: Vec<IpAddr> = (1u128..=17)
            .map(|offset| {
                format!("fd7a:115c:a1e0::{offset:x}")
                    .parse()
                    .expect("an address")
            })
            .collect();

        let mut seen = BTreeSet::new();

        for (index, node) in nodes.iter().enumerate() {
            assert_eq!(
                node.id,
                i64::try_from(index + 1).expect("the node id"),
                "node ids count from 1"
            );

            if index < users.len() {
                assert_eq!(node.tags, Vec::<String>::new());
                assert_eq!(node.user_id, Some(users[index].id));
            } else {
                assert_eq!(
                    node.tags,
                    vec![["tag:t", "tag:u"][index - users.len()].to_owned()]
                );
                assert_eq!(node.user_id, None, "tags own a tagged node");
            }

            let ipv4 = node.ipv4.expect("a stand-in IPv4");
            let ipv6 = node.ipv6.expect("a stand-in IPv6");

            assert_eq!(ipv4, expected4[index], "the IPv4 of node {}", index + 1);
            assert_eq!(ipv6, expected6[index], "the IPv6 of node {}", index + 1);
            assert!(contains(range4, ipv4), "{ipv4} is in the IPv4 range");
            assert!(contains(range6, ipv6), "{ipv6} is in the IPv6 range");
            assert_ne!(ipv6, first6);
            assert!(
                !excluded
                    .iter()
                    .any(|excluded_prefix| contains(*excluded_prefix, ipv4)),
                "{ipv4} is named by the policy"
            );
            assert!(
                seen.insert(ipv4) && seen.insert(ipv6),
                "addresses are unique"
            );
        }

        let (again, again_nodes) = stand_ins(&policy);
        assert_eq!(users, again);
        assert_eq!(nodes, again_nodes, "stand-ins have stable addresses");
    }

    #[test]
    fn check_policy_reaches_the_domains_stand_in() {
        let bytes = br#"{
            "acls":  [{"action": "accept", "src": ["alice@"], "dst": ["user:*@example.com:22"]}],
            "tests": [{"src": "alice@", "accept": ["user:*@example.com:22"]}]
        }"#;
        let policy = decode(bytes).expect("the policy decodes");
        let (users, _) = stand_ins(&policy);

        let in_domain: Vec<&str> = users
            .iter()
            .filter(|user| user.email.ends_with("@example.com"))
            .map(|user| user.email.as_str())
            .collect();

        assert_eq!(in_domain.len(), 1, "one stand-in in the domain");
        assert_eq!(check_policy(bytes), Ok(()));
    }

    #[test]
    fn check_policy_follows_the_originals_table() {
        let base = r#""acls": [{"action": "accept", "src": ["alice@"], "dst": ["tag:web:22"]}], "tagOwners": {"tag:web": ["alice@"]}"#;
        let build = |extra: &str| format!("{{{base}{extra}}}");

        assert_eq!(
            check_policy(b"").unwrap_err(),
            crate::policy::manager::ERR_POLICY_EMPTY
        );
        assert_eq!(check_policy(build("").as_bytes()), Ok(()));
        assert_eq!(
            check_policy(
                build(
                    r#", "tests": [{"src": "alice@", "accept": ["tag:web:22"], "deny": ["tag:web:80"]}]"#
                )
                .as_bytes()
            ),
            Ok(())
        );

        let error = check_policy(
            build(r#", "tests": [{"src": "bob@", "accept": ["tag:web:22"]}]"#).as_bytes(),
        )
        .expect_err("a failing test refuses the policy");
        assert!(error.starts_with("test(s) failed:"), "{error}");
        assert!(error.contains("expected ALLOWED, got DENIED"), "{error}");

        assert_eq!(
            check_policy(
                build(
                    r#", "ssh": [{"action": "accept", "src": ["alice@"], "dst": ["tag:web"], "users": ["root"]}], "sshTests": [{"src": "alice@", "dst": ["tag:web"], "accept": ["root"]}]"#
                )
                .as_bytes()
            ),
            Ok(())
        );

        let error = check_policy(
            build(r#", "sshTests": [{"src": "alice@", "dst": ["tag:web"], "accept": ["root"]}]"#)
                .as_bytes(),
        )
        .expect_err("a failing SSH test refuses the policy");
        assert!(error.starts_with("test(s) failed:"), "{error}");

        let error = check_policy(
            br#"{"acls": [{"action": "accept", "src": ["group:x"], "dst": ["*:*"]}]}"#,
        )
        .expect_err("an undefined group is refused");
        assert!(error.starts_with("parsing policy: "), "{error}");
    }

    #[test]
    fn check_policy_text_counts_tests_and_ssh_tests() {
        let base = r#""acls": [{"action": "accept", "src": ["alice@"], "dst": ["tag:web:22"]}], "tagOwners": {"tag:web": ["alice@"]}"#;

        assert_eq!(check_policy_text(b"{}"), Ok(0));
        assert_eq!(
            check_policy_text(
                format!(r#"{{{base}, "tests": [{{"src": "alice@", "accept": ["tag:web:22"]}}]}}"#)
                    .as_bytes()
            ),
            Ok(1)
        );
        assert_eq!(
            check_policy_text(
                format!(
                    r#"{{{base}, "ssh": [{{"action": "accept", "src": ["alice@"], "dst": ["tag:web"], "users": ["root"]}}], "tests": [{{"src": "alice@", "accept": ["tag:web:22"]}}], "sshTests": [{{"src": "alice@", "dst": ["tag:web"], "accept": ["root"]}}]}}"#
                )
                .as_bytes()
            ),
            Ok(2)
        );
        assert_eq!(
            check_policy_text(b" \n\t"),
            Err(String::from(crate::policy::manager::ERR_POLICY_EMPTY))
        );
        assert_eq!(
            check_policy_text(b"[]"),
            Err(String::from("the policy must be an object, such as {}"))
        );
    }

    #[test]
    fn validate_policy_runs_the_write_boundary_including_tests() {
        assert_eq!(validate_policy(b"{}", &[], &[]), Ok(()));
        assert_eq!(
            validate_policy(b"", &[], &[]).unwrap_err(),
            crate::policy::manager::ERR_POLICY_EMPTY
        );

        let error = validate_policy(
            br#"{"acls":[{"action":"accept","src":["*"],"dst":["*:22"]}],"tests":[{"src":"alice@","accept":["*:22"]}]}"#,
            &[],
            &[],
        )
        .expect_err("a test that cannot resolve its source refuses the write");
        assert!(error.starts_with("test(s) failed:"), "{error}");
    }
}
