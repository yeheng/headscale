//! The compile step: a decoded policy to the filter rules one node is given.
//!
//! `filter.go`'s compile and `policyutil/reduce.go`'s `ReduceFilterRules`,
//! which together are what a `MapResponse` carries as `PacketFilter`: the
//! original compiles a policy into `tailcfg.FilterRule`s for the whole tailnet,
//! cuts them down to the destinations one node reaches, and sends that node the
//! result.
//!
//! # The path, in the original's order
//!
//! 1. An ACL becomes one grant per destination (`aclToGrants`, `types.go:2056`),
//!    the destinations that are not autogroups first when the rule names any of
//!    them. The order is visible: it is the order of the rules a node is sent.
//! 2. Each grant's sources resolve once (`resolveSources`), then its
//!    destination, into `DstPorts` — one entry per resolved address and port
//!    (`destinationsToNetPortRange`, `filter.go:139`).
//! 3. A grant whose destination is `autogroup:self` is not compiled until a
//!    node is known: `autogroup:self` names the node's user's own devices, so
//!    the rules differ per user (`compileSelfForUser`).
//! 4. Rules merge by `SrcIPs` and `IPProto` (`mergeKeyedRules`,
//!    `filter.go:766`), keeping first-appearance order and appending the later
//!    rule's destinations to the earlier one.
//! 5. `ReduceFilterRules` (`policyutil/reduce.go:23`) drops every destination
//!    that does not reach the node — one of its addresses, or a route it
//!    serves — and every rule left with none.
//!
//! # What is ported, and what is not
//!
//! The ACL family and the `grants` syntax, on the one compile path the original
//! uses (`compileGrants`): explicit `grants` first, then each ACL's grants;
//! `Grant.App` becomes `tailcfg.CapGrant` rules (with the repeated-destination
//! dedupe, the wildcard's approved routes and the reversed companion
//! capabilities), `Grant.Via` compiles into per-node rules for routed nodes
//! carrying a via tag, a via grant's non-empty `App` compiles as a grant of its
//! own right after it, and an `autogroup:self` grant's `ip` and `App` parts both
//! expand per user. `types::Grant`'s `app` keeps Go's nil map versus an
//! explicit `{}`, and each capability value keeps nil versus an empty slice.
//! `nodeAttrs` and SSH rules compile in their own modules
//! (`crate::policy::node_attrs`, `crate::policy::ssh`), not here.
//! `autogroup:nonroot` still has no resolution for a filter source.
//!
//! Two original behaviours are dropped rather than guessed at:
//!
//! - `precomputeSelfRules` only caches [`user_self_rules`] per user, so it is
//!   not ported; the rules are built per node instead, which is the same rules.
//! - A policy without an `acls` member compiles to [`no_rules_filter`], the
//!   literal allow-all ACL; an `acls` member that is an empty list compiles to
//!   no rules at all. The two are different policies, and capture `acl-n02` is
//!   exactly that difference.
//!
//! A capability value's raw JSON text is re-serialized compactly from the
//! parsed value rather than kept as the operator's source bytes: Go's
//! `tailcfg.RawMessage` holds the bytes the decoder read. The captures and
//! fixtures are compact JSON, so the two agree there; a policy with whitespace
//! or non-canonical escaping inside an `app` value would differ.
//!
//! The matcher layer (`crate::policy::matcher`) and the grant-derived
//! bookkeeping built on it are ported here too: `hasPerNodeGrants`,
//! `collectRelayTargetIPs`, `collectViaTargetTags`, `viaServes`, `viaSources`,
//! `siblingSelfSources`, `nodeOnlyMatchers`, and [`CompiledPolicy`], the pure
//! snapshot of a policy manager's compiled state that answers
//! `MatchersForNode`, `NodeNeedsPeerRecompute`, `NodeIsViaTarget` and
//! `BuildPeerMap`, alongside the [`Node`] access decisions those read
//! (`CanAccess*`, `CanAccessRoutes`, `RouteRanges`, `OfferedExitRoutes`,
//! `InIPSet`). `PolicyManager` itself — its caches and hashes,
//! `SSHCheckParams` and the nodeAttrs/SSH wiring — is
//! [`crate::policy::manager`].
//!
//! # The oracle
//!
//! `rust/harness/goread/cmd/huscan -filter` compiles the `full_policy` of each
//! captured ACL or grant policy with the original's own code, for every node of
//! the capture's topology, and dumps the reduced rules;
//! `rust/state-rs/tests/policy_filter.rs` compiles the same policy with this
//! module and dumps the same text. The dumps are compared as bytes: 207
//! accepted ACL policies and 1,678 nodes out of 231 captures, and 290 accepted
//! grant policies and 4,115 nodes out of 339 captures, with the 24 and 49
//! captures the hosted control plane refused skipped.
//!
//! `huscan -matchers` dumps the original's `MatchersForNode`,
//! `NodeNeedsPeerRecompute`, `NodeIsViaTarget` and `BuildPeerMap` for every
//! node of a topology; `tests/policy_matcher.rs` builds the same dump from
//! [`CompiledPolicy`] and compares it byte for byte on the ACL corpus (207
//! policies, 1,678 nodes), the grant corpus (290 policies, 4,115 nodes), the
//! routes corpus (152 policies, 1,707 nodes) and a fixture in
//! `tests/fixtures/policy-matcher/` (9 nodes).
//!
//! Two paths of this module are reached by no ACL capture, because the corpus
//! never puts them together: an approved exit route on a node of a policy that
//! also names a wildcard source (the one rule that keeps a default route out of
//! `SrcIPs`), and `autogroup:internet` as a destination of an *exit* node (so
//! `util.TheInternet`'s own text never lands in a filter). `autogroup:self`
//! capabilities, companion capabilities, an explicit empty `app: {}` with an
//! `ip` part, a repeated wildcard/destination capability and a via grant with an
//! `app` part or two merging via rules are unreached or invisible after
//! reduction in the grant corpus. Fixtures in `tests/fixtures/policy-filter/`
//! put all of these in front of the original, and are compared the same way.
//!
//! The capture's own `packet_filter_rules` cannot be compared as bytes: the
//! original's test compares them with a sorting comparer, because the capture
//! tool was not asked to keep an order. This port compares to the original's
//! compile instead, and the topology's node names are sorted on both sides
//! before anything is built, because `buildACLUsersAndNodes` iterates a Go map
//! and `autogroup:self` writes its destinations in node order.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::policy::ipset::{IpRange, IpSet, IpSetBuilder, the_internet};
use crate::policy::matcher::{
    Match, match_from_filter_rule_srcs, matches_from_filter_rules, parse_srcs,
};
use crate::policy::types::{
    Acl, Action, Alias, AliasWithPorts, Grant, Group, PeerCapMap, Policy, PortRange, Prefix,
    Protocol, ProtocolPort, Tag, Username, parse_prefix,
};

/// A user, the fields a policy reads of `types.User`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    /// `id`.
    pub id: i64,
    /// `name`.
    pub name: String,
    /// `email`.
    pub email: String,
    /// `provider_identifier`: `None` for a local user.
    pub provider_identifier: Option<String>,
}

/// A node, the fields a policy reads of `types.NodeView`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// `id`, the node's numeric identity (`types.NodeID` in the original).
    /// `NodeCapMap` is keyed by it, and SSH policies refer to nodes by it in
    /// the original's `check` URL template.
    pub id: i64,
    /// `given_name`, the name inside the tailnet.
    pub given_name: String,
    /// `ipv4`.
    pub ipv4: Option<IpAddr>,
    /// `ipv6`.
    pub ipv6: Option<IpAddr>,
    /// `tags`: a tagged node is owned by its tags, not by a user.
    pub tags: Vec<String>,
    /// `user_id`: `None` for a tagged node.
    pub user_id: Option<i64>,
    /// `approved_routes`, as stored.
    pub approved_routes: Vec<Prefix>,
    /// The routes the node announces, `Hostinfo.RoutableIPs`.
    pub announced_routes: Vec<Prefix>,
    /// `Node.Approved` (`node.go:201`): the machine is approved to be on the
    /// tailnet. Only an approved router is a candidate of the via election.
    pub approved: bool,
}

impl Node {
    /// `Node.IPs`: the addresses the node answers on.
    #[must_use]
    pub fn ips(&self) -> Vec<IpAddr> {
        [self.ipv4, self.ipv6].into_iter().flatten().collect()
    }

    /// `Node.IsTagged`: tags own the node.
    #[must_use]
    pub fn is_tagged(&self) -> bool {
        !self.tags.is_empty()
    }

    /// `Node.HasTag`.
    #[must_use]
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|own| own == tag)
    }

    /// Whether a user owns the node: not tagged, and with a user (`nodeHasUserIdentity`).
    #[must_use]
    pub fn has_user_identity(&self) -> bool {
        !self.is_tagged() && self.user_id.is_some()
    }

    /// `Node.SubnetRoutes`: the approved non-exit routes it announces.
    #[must_use]
    pub fn subnet_routes(&self) -> Vec<Prefix> {
        self.approved_routes_of(false)
    }

    /// `Node.ExitRoutes`: the approved exit routes it announces.
    #[must_use]
    pub fn exit_routes(&self) -> Vec<Prefix> {
        self.approved_routes_of(true)
    }

    /// `Node.AllApprovedRoutes`: the subnet routes then the exit routes.
    #[must_use]
    pub fn all_approved_routes(&self) -> Vec<Prefix> {
        let mut routes = self.subnet_routes();
        routes.extend(self.exit_routes());
        routes
    }

    /// `Node.IsExitNode`: any approved exit route.
    #[must_use]
    pub fn is_exit_node(&self) -> bool {
        !self.exit_routes().is_empty()
    }

    /// `Node.IsSubnetRouter`: any approved non-exit route.
    #[must_use]
    pub fn is_subnet_router(&self) -> bool {
        !self.subnet_routes().is_empty()
    }

    /// `Node.OfferedExitRoutes`: both default routes or none. A node approved
    /// for one address family only is offered to nobody as an exit node,
    /// though it still serves the rules its route covers.
    #[must_use]
    pub fn offered_exit_routes(&self) -> Vec<Prefix> {
        let routes = self.exit_routes();

        if routes.len() != 2 {
            return Vec::new();
        }

        routes
    }

    /// `Node.InIPSet`: one of the node's addresses is in the set.
    #[must_use]
    pub fn in_ip_set(&self, set: &IpSet) -> bool {
        self.ips().iter().any(|address| set.contains(*address))
    }

    /// `Node.CanAccess`: whether this node may reach `other` under the
    /// matchers. The node acts as source with its own addresses and approved
    /// subnet routes; `other` as destination with its addresses, subnet routes
    /// and, when an exit node, the internet.
    #[must_use]
    pub fn can_access(&self, matchers: &[Match], other: &Node) -> bool {
        self.can_access_with_routes(
            matchers,
            other,
            &route_ranges(&self.subnet_routes()),
            &route_ranges(&other.subnet_routes()),
            other.is_exit_node(),
        )
    }

    /// `Node.canAccess` with the route ranges supplied by the caller.
    #[must_use]
    pub fn can_access_with_routes(
        &self,
        matchers: &[Match],
        other: &Node,
        src_routes: &[IpRange],
        dst_routes: &[IpRange],
        dst_is_exit: bool,
    ) -> bool {
        let src = self.ips();
        let allowed_ips = other.ips();

        for matcher in matchers {
            let src_matches_ip = matcher.srcs_contains_ips(&src);
            let src_matches_routes =
                !src_routes.is_empty() && matcher.srcs_overlaps_ranges(src_routes);

            if !src_matches_ip && !src_matches_routes {
                continue;
            }

            if matcher.dests_contains_ip(&allowed_ips) {
                return true;
            }

            if !dst_routes.is_empty() && matcher.dests_overlaps_ranges(dst_routes) {
                return true;
            }

            if dst_is_exit && matcher.dests_is_the_internet() {
                return true;
            }
        }

        false
    }

    /// `Node.CanAccessRoute`: whether [`Node::can_access_routes`] keeps the
    /// route.
    #[must_use]
    pub fn can_access_route(&self, matchers: &[Match], route: Prefix) -> bool {
        !self.can_access_routes(matchers, &[route]).is_empty()
    }

    /// `Node.CanAccessRoutes`: the authorized routes in input order. An exit
    /// route is kept only for a rule that reaches the internet; any other
    /// route when the rule connects the node or its subnets to the route's
    /// addresses, in either direction.
    #[must_use]
    pub fn can_access_routes(&self, matchers: &[Match], routes: &[Prefix]) -> Vec<Prefix> {
        if routes.is_empty() || matchers.is_empty() {
            return Vec::new();
        }

        let ips = self.ips();
        let subnet_routes = self.subnet_routes();
        let is_exit = self.is_exit_node();
        let mut sides = Vec::with_capacity(matchers.len());

        for matcher in matchers {
            let is_src =
                matcher.srcs_contains_ips(&ips) || matcher.srcs_overlaps_prefixes(&subnet_routes);
            let is_dst = matcher.dests_contains_ip(&ips)
                || matcher.dests_overlaps_prefixes(&subnet_routes)
                || (is_exit && matcher.dests_is_the_internet());

            sides.push((is_src, is_dst));
        }

        let mut result = Vec::new();

        for route in routes {
            let exit = is_exit_route(*route);

            for (index, matcher) in matchers.iter().enumerate() {
                let (is_src, is_dst) = sides[index];

                if exit {
                    if is_src && matcher.dests_is_the_internet() {
                        result.push(*route);

                        break;
                    }

                    continue;
                }

                if (is_src && matcher.dests_overlaps_prefixes(&[*route]))
                    || (is_dst && matcher.srcs_overlaps_prefixes(&[*route]))
                {
                    result.push(*route);

                    break;
                }
            }
        }

        result
    }

    /// `Node.approvedRoutes(exit)` (`node.go:707`): of the `approved_routes` of
    /// the requested kind, those the node also announces, in announced order
    /// and without repeats. Both kinds are deduplicated through a set first, as
    /// the original does, so an approved route it no longer announces is left
    /// out.
    fn approved_routes_of(&self, exit: bool) -> Vec<Prefix> {
        let mut approved: BTreeSet<(IpAddr, u8)> = BTreeSet::new();

        for route in &self.approved_routes {
            if is_exit_route(*route) == exit {
                approved.insert((route.address(), route.bits()));
            }
        }

        if approved.is_empty() {
            return Vec::new();
        }

        let mut routes = Vec::new();

        for route in &self.announced_routes {
            if approved.remove(&(route.address(), route.bits())) {
                routes.push(*route);
            }
        }

        routes
    }

    /// `Node.AppendToIPSet`: both addresses, each on its own.
    pub(crate) fn append_to(&self, builder: &mut IpSetBuilder) {
        for address in self.ips() {
            builder.add_address(address);
        }
    }

    /// `Node.HasPolicyChange` (`types/node.go:1444`): whether `other` differs
    /// in a way policy evaluation reads.
    ///
    /// User ownership, tags in order, addresses in order, then the announced
    /// and approved route slices exactly first; when either slice differs,
    /// the derived subnet and exit routes are compared without order, so an
    /// announcement that approves nothing is not a change. The original also
    /// compares the hydrated `User` association alongside `UserID`; this port's
    /// `user_id` stands for both (see the module's notes).
    #[must_use]
    pub fn has_policy_change(&self, other: &Self) -> bool {
        if self.user_id != other.user_id {
            return true;
        }

        if self.tags != other.tags {
            return true;
        }

        if self.ips() != other.ips() {
            return true;
        }

        if self.announced_routes == other.announced_routes
            && self.approved_routes == other.approved_routes
        {
            return false;
        }

        if !equal_prefixes_unordered(&self.subnet_routes(), &other.subnet_routes()) {
            return true;
        }

        if !equal_prefixes_unordered(&self.exit_routes(), &other.exit_routes()) {
            return true;
        }

        false
    }
}

/// `equalPrefixesUnordered` (`types/node.go:1411`): the same prefixes in any
/// order.
fn equal_prefixes_unordered(a: &[Prefix], b: &[Prefix]) -> bool {
    if a.len() != b.len() {
        return false;
    }

    let mut a = a.to_vec();
    let mut b = b.to_vec();
    let key = |prefix: &Prefix| (prefix.address(), prefix.bits());

    a.sort_by_key(key);
    b.sort_by_key(key);

    a == b
}

/// One destination of a rule: an address and its ports, `tailcfg.NetPortRange`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetPortRange {
    /// The address as text: a node address, a prefix, a range, or `*`.
    pub ip: String,
    /// The ports.
    pub ports: PortRange,
}

/// One capability entry of a rule, `tailcfg.CapGrant`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapGrant {
    /// The destinations, as prefixes.
    pub dsts: Vec<Prefix>,
    /// The capabilities and their raw JSON values, `tailcfg.PeerCapMap`.
    /// A value's `None` is Go's nil `[]RawMessage` slice (`null`).
    pub cap_map: PeerCapMap,
}

/// One rule of a node's packet filter, `tailcfg.FilterRule`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilterRule {
    /// `SrcIPs`: who may open the connection, as text.
    pub src_ips: Vec<String>,
    /// `DstPorts`: what they may reach, empty for a `CapGrant` rule.
    pub dst_ports: Vec<NetPortRange>,
    /// `IPProto`: the IP protocol numbers, empty for the client's defaults.
    pub ip_proto: Vec<u8>,
    /// `CapGrant`: capabilities rather than ports.
    pub cap_grant: Vec<CapGrant>,
}

impl FilterRule {
    /// The merge key (`filterRuleKey`, `filter.go:720`): `SrcIPs` and `IPProto`,
    /// as the original's `fmt.Sprintf("%s|%v")` writes them. A `CapGrant` rule
    /// is never merged, so its key is empty.
    #[must_use]
    pub fn key(&self) -> String {
        format!("{}|{}", self.src_ips.join(","), proto_key(&self.ip_proto))
    }
}

/// The IP protocols as the original prints them in a merge key:
/// `fmt.Sprint(rule.IPProto)` is `[]` for none and `[6]` for TCP.
#[must_use]
pub fn proto_key(numbers: &[u8]) -> String {
    let numbers: Vec<String> = numbers.iter().map(u8::to_string).collect();

    format!("[{}]", numbers.join(" "))
}

/// The filter rules one node is given: `compileFilterRulesForNode` and then
/// `ReduceFilterRules`, the pair the original's ACL test compares for each node.
#[must_use]
pub fn filter_for_node(
    pol: &Policy,
    users: &[User],
    nodes: &[Node],
    node: &Node,
) -> Vec<FilterRule> {
    reduce_filter_rules(
        node,
        &compile_filter_rules_for_node(pol, users, nodes, node),
    )
}

/// `compileFilterRulesForNode` (`filter.go:194`): the rules for one node, before
/// they are reduced to it.
#[must_use]
pub fn compile_filter_rules_for_node(
    pol: &Policy,
    users: &[User],
    nodes: &[Node],
    node: &Node,
) -> Vec<FilterRule> {
    if !pol.has_acls && !pol.has_grants {
        return no_rules_filter(users, nodes);
    }

    let grants = compile_grants(pol, users, nodes);
    let user_index = build_user_node_index(nodes);
    let owner_index = OwnerIndex::build(&user_index, nodes);

    filter_rules_for_node(&grants, nodes, node, &user_index, &owner_index)
}

/// `compileFilterRules` (`filter.go:111`): the rules of the whole tailnet, before
/// they are reduced to a node.
#[must_use]
pub fn compile_filter_rules(pol: &Policy, users: &[User], nodes: &[Node]) -> Vec<FilterRule> {
    if !pol.has_acls && !pol.has_grants {
        return no_rules_filter(users, nodes);
    }

    global_filter_rules(&compile_grants(pol, users, nodes))
}

/// `noRulesFilter` (`filter.go:135`): what a policy without `acls` means — the
/// literal allow-all rule compiled like any other, so its sources are the
/// tailnet's own ranges and approved routes rather than every address. On
/// `SaaS` a host on an exit node's network could otherwise open connections to that
/// node's clients.
#[must_use]
pub fn no_rules_filter(users: &[User], nodes: &[Node]) -> Vec<FilterRule> {
    global_filter_rules(&compile_grants(&allow_all_policy(), users, nodes))
}

/// `allowAllPolicy`: `{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`.
fn allow_all_policy() -> Policy {
    Policy {
        acls: vec![Acl {
            action: Some(Action::Accept),
            protocol: Protocol::default(),
            sources: vec![Alias::Wildcard],
            destinations: vec![AliasWithPorts {
                alias: Alias::Wildcard,
                ports: vec![PortRange::ANY],
            }],
        }],
        has_acls: true,
        ..Policy::default()
    }
}

/// What a grant needs beyond its pre-compiled rules, `grantCategory`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Category {
    /// `grantCategoryRegular`: the rules are complete.
    Regular,
    /// `grantCategorySelf`: an `autogroup:self` destination, expanded per node.
    SelfDevice,
    /// `grantCategoryVia`: the `via` tags route the grant to tagged routers.
    Via,
}

/// A grant with its sources and, when it is not `autogroup:self`, its
/// destination resolved: `compiledGrant`.
#[derive(Clone, Debug)]
struct CompiledGrant {
    category: Category,
    rules: Vec<FilterRule>,
    rule_keys: Vec<String>,
    self_data: Option<SelfData>,
    via_data: Option<ViaData>,
}

/// `selfGrantData`, the part of a compiled grant that waits for a node.
#[derive(Clone, Debug)]
struct SelfData {
    resolved_srcs: Vec<Resolved>,
    internet_protocols: Vec<ProtocolPort>,
    app: Option<PeerCapMap>,
}

/// `viaGrantData`, the part of a via grant that waits for a node: the resolved
/// destinations, and the source set the original parses once for the matchers.
#[derive(Clone, Debug)]
struct ViaData {
    via_tags: Vec<Tag>,
    resolved_dsts: Vec<Prefix>,
    has_autogroup_internet: bool,
    internet_protocols: Vec<ProtocolPort>,
    src_ip_strings: Vec<String>,
    src_set: IpSet,
    key_prefix: String,
    keys: BTreeMap<String, String>,
}

/// A resolved alias: the set, and how the original writes it, `resolved`.
#[derive(Clone, Debug)]
pub(crate) struct Resolved {
    set: IpSet,
    /// `wire`: the addresses as the alias names them, `None` to write the set as
    /// ranges and prefixes.
    wire: Option<Vec<String>>,
}

impl Resolved {
    /// `newNodeAddresses`: one address at a time, never merged into a range,
    /// because a filter rule names node addresses one by one.
    fn node_addresses(set: IpSet) -> Self {
        let wire = set.addresses().iter().map(ToString::to_string).collect();

        Self {
            set,
            wire: Some(wire),
        }
    }

    /// `newResolvedAddresses`: written as ranges and prefixes.
    fn addresses(set: IpSet) -> Self {
        Self { set, wire: None }
    }

    /// `ResolvedAddresses.Strings`.
    fn strings(&self) -> Vec<String> {
        self.wire.clone().unwrap_or_else(|| self.set.to_strings())
    }

    /// `ResolvedAddresses.Contains`.
    pub(crate) fn contains(&self, address: IpAddr) -> bool {
        self.set.contains(address)
    }

    /// The address set, for callers that only need membership or prefixes
    /// (the node-attribute and SSH compilers).
    pub(crate) fn set(&self) -> &IpSet {
        &self.set
    }

    /// `ResolvedAddresses.Prefixes`: the set's ranges as the minimal prefixes
    /// covering them, in the original's order — the form `CapGrant.Dsts` and
    /// the companion rules use.
    pub(crate) fn prefixes(&self) -> Vec<Prefix> {
        self.set
            .prefixes()
            .into_iter()
            .map(|(address, bits)| Prefix::from_parts(address, bits))
            .collect()
    }
}

/// An address the original hard-codes (`tsaddr`, `util.TheInternet`).
fn literal(text: &str) -> IpAddr {
    text.parse()
        .expect("a literal address of the original's own ranges")
}

/// The set one prefix covers.
fn prefix_set(prefix: &Prefix) -> IpSet {
    let mut builder = IpSetBuilder::new();
    builder.add_prefix(prefix.address(), prefix.bits());

    builder.build()
}

/// `tsaddr.IsExitRoute` (`tsaddr.go:271`): the default route of either family,
/// as written.
pub(crate) fn is_exit_route(prefix: Prefix) -> bool {
    prefix == Prefix::from_parts(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        || prefix == Prefix::from_parts(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
}

/// The addresses of the nodes the iterator names, as a set.
fn node_set<'a>(nodes: impl Iterator<Item = &'a Node>) -> IpSet {
    let mut builder = IpSetBuilder::new();

    for node in nodes {
        node.append_to(&mut builder);
    }

    builder.build()
}

/// `asterixResolved`: the tailnet's own ranges, without the `ChromeOS` VM range
/// that Tailscale reserves and never hands a client.
fn wildcard_set() -> IpSet {
    let mut builder = IpSetBuilder::new();
    builder.add_prefix(literal("fd7a:115c:a1e0::"), 48);
    builder.add_prefix(literal("100.64.0.0"), 10);
    builder.remove_prefix(literal("100.115.92.0"), 23);

    builder.build()
}

/// `internetStrings` (`types.go:253`): the internet as one text range per span,
/// never as a prefix, because a span is what the original writes for it.
fn internet_strings() -> Vec<String> {
    the_internet()
        .ranges()
        .iter()
        .map(IpRange::to_text)
        .collect()
}

/// `len(internetStrings())`: the number of spans `minDstPrefixes` counts for
/// one `autogroup:internet` destination.
pub(crate) fn internet_span_count() -> i64 {
    i64::try_from(internet_strings().len()).unwrap_or(i64::MAX)
}

/// `Alias.Resolve`: the addresses one alias names, with the original's error
/// for an alias that cannot resolve (`host.resolve`, `AutoGroup.resolve`).
///
/// The filter compiler ignores the error and skips the alias; the node-attribute
/// compiler propagates it and the SSH compiler skips just that alias while using
/// what the others resolved to — the three callers of the original behave
/// differently, and this is the one shared answer they each read.
pub(crate) fn resolve_alias(
    pol: &Policy,
    users: &[User],
    nodes: &[Node],
    alias: &Alias,
) -> Result<Resolved, String> {
    match alias {
        Alias::Wildcard => Ok(Resolved::addresses(wildcard_set())),
        Alias::Prefix(prefix) => Ok(Resolved::addresses(prefix_set(prefix))),
        // A host is its literal prefix, not the addresses of a node of that
        // name: `Host.resolve` (`types.go:789`).
        Alias::Host(host) => pol
            .hosts
            .iter()
            .rev()
            .find(|(name, _)| name == host)
            .map(|(_, prefix)| Resolved::addresses(prefix_set(prefix)))
            .ok_or_else(|| format!("error resolving host: {:?}", host.as_str())),
        Alias::Tag(tag) => Ok(Resolved::node_addresses(tag_set(nodes, tag))),
        Alias::User(username) => Ok(Resolved::node_addresses(user_set(users, nodes, username))),
        Alias::Group(group) => Ok(Resolved::node_addresses(group_set(
            pol, users, nodes, group,
        ))),
        Alias::AutoGroup(group) => match group.as_str() {
            "autogroup:internet" => Ok(Resolved {
                set: the_internet().clone(),
                wire: Some(internet_strings()),
            }),
            "autogroup:member" => Ok(Resolved::node_addresses(node_set(
                nodes.iter().filter(|node| !node.is_tagged()),
            ))),
            "autogroup:tagged" => Ok(Resolved::node_addresses(node_set(
                nodes.iter().filter(|node| node.is_tagged()),
            ))),
            "autogroup:danger-all" => {
                let mut builder = IpSetBuilder::new();
                builder.add_prefix(literal("0.0.0.0"), 0);
                builder.add_prefix(literal("::"), 0);

                Ok(Resolved::addresses(builder.build()))
            }
            // `autogroup:self` needs the node it is compiled for,
            // `autogroup:nonroot` needs OS-level users the server cannot see,
            // and an unknown autogroup has no resolution; the original returns
            // a nil result and an error for each.
            "autogroup:self" => Err(String::from(
                "autogroup:self requires per-node resolution and cannot be resolved in this context",
            )),
            other => Err(format!("unknown autogroup: {other:?}")),
        },
    }
}

/// `Alias.Resolve` for the ACL compiler, which skips what does not resolve.
fn resolve(pol: &Policy, users: &[User], nodes: &[Node], alias: &Alias) -> Option<Resolved> {
    resolve_alias(pol, users, nodes, alias).ok()
}

/// `Tag.resolve` (`types.go:725`): the addresses of the nodes carrying the tag.
pub(crate) fn tag_set(nodes: &[Node], tag: &Tag) -> IpSet {
    node_set(nodes.iter().filter(|node| node.has_tag(tag.as_str())))
}

/// `Group.resolve` (`types.go:659`): the union of its members' node addresses.
/// A group the policy does not declare resolves to the empty set, as in the
/// original.
pub(crate) fn group_set(policy: &Policy, users: &[User], nodes: &[Node], group: &Group) -> IpSet {
    let mut builder = IpSetBuilder::new();

    if let Some((_, members)) = policy.groups.iter().rev().find(|(name, _)| name == group) {
        for member in members {
            builder.add_set(&user_set(users, nodes, member));
        }
    }

    builder.build()
}

/// `Username.resolve` (`types.go:552`): the untagged nodes of the users the
/// token names.
pub(crate) fn user_set(users: &[User], nodes: &[Node], username: &Username) -> IpSet {
    // `user:*@domain` names every user of that email domain, matched without
    // case.
    if let Some(domain) = username.as_str().strip_prefix("user:*@") {
        let matching: BTreeSet<i64> = users
            .iter()
            .filter(|user| {
                user.email
                    .rsplit_once('@')
                    .is_some_and(|(_, theirs)| theirs.eq_ignore_ascii_case(domain))
            })
            .map(|user| user.id)
            .collect();

        return node_set(nodes.iter().filter(|node| {
            !node.is_tagged() && node.user_id.is_some_and(|id| matching.contains(&id))
        }));
    }

    let Some(user) = resolve_user(users, username.as_str()) else {
        return IpSet::empty();
    };

    node_set(
        nodes
            .iter()
            .filter(|node| !node.is_tagged() && node.user_id == Some(user)),
    )
}

/// `Username.matches` (`types.go:514`): every user `token` names — the one
/// whose provider identifier it is, else every user with it as email, else
/// every user with it as name. A trailing `@` is the original's way of naming
/// a user without an email address, and is stripped before matching.
pub(crate) fn matching_users<'a>(users: &'a [User], token: &str) -> Vec<&'a User> {
    let token = token.strip_suffix('@').unwrap_or(token);

    if token.is_empty() {
        return Vec::new();
    }

    let mut email_matches = Vec::new();
    let mut name_matches = Vec::new();

    for user in users {
        if user.provider_identifier.as_deref() == Some(token) {
            // Provider identifier wins outright and ends the scan, as it does
            // in the original.
            return vec![user];
        }

        if user.email == token {
            email_matches.push(user);
        }

        if user.name == token {
            name_matches.push(user);
        }
    }

    if email_matches.is_empty() {
        name_matches
    } else {
        email_matches
    }
}

/// `Username.resolveUser` (`types.go:498`): a token naming exactly one user
/// resolves to it; one that names none, or several, resolves to none — which
/// the original answers as an empty set rather than an error, so that one
/// missing user cannot empty a whole group.
pub(crate) fn resolve_user(users: &[User], token: &str) -> Option<i64> {
    let matches = matching_users(users, token);

    (matches.len() == 1).then(|| matches[0].id)
}

/// `sourcesHaveWildcard` (`filter.go:85`).
fn sources_have_wildcard(sources: &[Alias]) -> bool {
    sources
        .iter()
        .any(|source| matches!(source, Alias::Wildcard))
}

/// `sourcesHaveDangerAll` (`filter.go:98`).
fn sources_have_danger_all(sources: &[Alias]) -> bool {
    sources.iter().any(|source| {
        matches!(source, Alias::AutoGroup(group) if group.as_str() == "autogroup:danger-all")
    })
}

/// Whether the alias is `autogroup:self`.
pub(crate) fn is_self(alias: &Alias) -> bool {
    matches!(alias, Alias::AutoGroup(group) if group.as_str() == "autogroup:self")
}

/// `approvedSubnetRoutes` (`types.go:410`): every approved non-exit route of
/// every node, advertised or not, deduplicated and sorted — a wildcard source
/// names them, and `SaaS` keeps a route named after its node stops announcing it.
///
/// They are collected apart from the wildcard set because a set merges
/// overlapping ranges (`10.0.0.0/8` would absorb `10.33.0.0/16`) while the
/// routes must stay as written.
fn approved_subnet_routes(nodes: &[Node]) -> Vec<String> {
    let mut routes: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for node in nodes {
        for route in &node.approved_routes {
            if is_exit_route(*route) {
                continue;
            }

            let text = route.to_string();

            if seen.insert(text.clone()) {
                routes.push(text);
            }
        }
    }

    routes.sort();

    routes
}

/// `approvedSubnetPrefixes` (`types.go:437`): [`approved_subnet_routes`] as
/// prefixes, in the same sorted text order.
fn approved_subnet_prefixes(nodes: &[Node]) -> Vec<Prefix> {
    approved_subnet_routes(nodes)
        .into_iter()
        .map(|route| {
            parse_prefix(&route).unwrap_or_else(|error| panic!("approved route {route}: {error}"))
        })
        .collect()
}

/// `filterIP` (`filter.go:174`): a destination prefix as Tailscale `SaaS` writes
/// it — a single address bare, any other prefix with its bits.
pub(crate) fn filter_ip(prefix: &Prefix) -> String {
    let width = if prefix.address().is_ipv4() { 32 } else { 128 };

    if prefix.bits() == width {
        prefix.address().to_string()
    } else {
        prefix.to_string()
    }
}

/// `buildSrcIPStrings` (`compiled.go:611`): each alias on its own, a wildcard's
/// approved subnet routes appended, `*` for `autogroup:danger-all`, and the
/// result sorted and deduplicated as text.
fn build_src_ip_strings(
    resolved: &[Resolved],
    has_wildcard: bool,
    has_danger_all: bool,
    nodes: &[Node],
) -> Vec<String> {
    let mut strings: Vec<String> = resolved.iter().flat_map(Resolved::strings).collect();

    if strings.is_empty() {
        return Vec::new();
    }

    if has_danger_all {
        return vec![String::from("*")];
    }

    if has_wildcard {
        strings.extend(approved_subnet_routes(nodes));
    }

    strings.sort();
    strings.dedup();

    strings
}

/// `uniqueDestinations` (`types.go:2127`): the same alias with the same port
/// once, keeping the order of what is left.
fn unique_destinations(destinations: &[AliasWithPorts]) -> Vec<AliasWithPorts> {
    let mut seen: BTreeSet<(String, u16, u16)> = BTreeSet::new();
    let mut out = Vec::new();

    for destination in destinations {
        let alias = destination.alias.to_string();
        let mut ports = Vec::new();

        for port in &destination.ports {
            if seen.insert((alias.clone(), port.first, port.last)) {
                ports.push(*port);
            }
        }

        if !ports.is_empty() || destination.ports.is_empty() {
            out.push(AliasWithPorts {
                alias: destination.alias.clone(),
                ports,
            });
        }
    }

    out
}

/// `Grant.HasVia` (`types.go:2024`): only a grant's ip part is steered; a
/// capability-only grant keeps its `via` ignored.
pub(crate) fn grant_has_via(grant: &Grant) -> bool {
    !grant.via.is_empty() && !grant.internet_protocols.is_empty()
}

/// `Grant.appPart` (`types.go:2034`): the capabilities of a via grant as a
/// grant of their own, since `via` does not apply to them. An empty map is no
/// capability.
pub(crate) fn grant_app_part(grant: &Grant) -> Option<Grant> {
    if !grant_has_via(grant) || grant.app.as_ref().is_none_or(PeerCapMap::is_empty) {
        return None;
    }

    Some(Grant {
        sources: grant.sources.clone(),
        destinations: grant.destinations.clone(),
        internet_protocols: Vec::new(),
        app: grant.app.clone(),
        via: Vec::new(),
    })
}

/// `aclToGrants` (`types.go:2056`): one grant per destination, the destinations
/// that are not autogroups before those that are — on `SaaS` an ACL naming a
/// group, a user, a tag or a host emits its non-self rules first. Each grant
/// holds the destination's ports as one `ProtocolPort` under the ACL's
/// protocol.
fn acl_to_grants(acl: &Acl) -> Vec<Grant> {
    let destinations = unique_destinations(&acl.destinations);
    let has_non_autogroup = destinations
        .iter()
        .any(|destination| !matches!(destination.alias, Alias::AutoGroup(_)));

    let mut ordered: Vec<&AliasWithPorts> = destinations
        .iter()
        .filter(|destination| !has_non_autogroup || !is_self(&destination.alias))
        .collect();

    if has_non_autogroup {
        ordered.extend(
            destinations
                .iter()
                .filter(|destination| is_self(&destination.alias)),
        );
    }

    ordered
        .into_iter()
        .map(|destination| Grant {
            sources: acl.sources.clone(),
            destinations: vec![destination.alias.clone()],
            internet_protocols: vec![ProtocolPort {
                protocol: acl.protocol.clone(),
                ports: destination.ports.clone(),
            }],
            app: None,
            via: Vec::new(),
        })
        .collect()
}

/// `compileGrants` (`compiled.go:337`): every grant of the policy, in policy
/// order — the explicit `grants` first, then each ACL's grants — with a via
/// grant's capability part compiled right after it as a grant of its own.
fn compile_grants(pol: &Policy, users: &[User], nodes: &[Node]) -> Vec<CompiledGrant> {
    if !pol.has_acls && !pol.has_grants {
        return Vec::new();
    }

    let mut grants: Vec<Grant> = pol.grants.clone();

    for acl in &pol.acls {
        grants.extend(acl_to_grants(acl));
    }

    let mut compiled = Vec::new();

    for grant in &grants {
        if let Some(compiled_grant) = compile_one_grant(pol, users, nodes, grant) {
            compiled.push(compiled_grant);
        }

        if let Some(app_grant) = grant_app_part(grant)
            && let Some(compiled_grant) = compile_one_grant(pol, users, nodes, &app_grant)
        {
            compiled.push(compiled_grant);
        }
    }

    compiled
}

/// `resolveSources` (`compiled.go:577`): every source that resolves, with
/// nothing for one that does not. A source that is `autogroup:self` is the
/// original's `errSelfInSources`: it fails the whole grant.
fn resolve_sources(
    pol: &Policy,
    users: &[User],
    nodes: &[Node],
    sources: &[Alias],
) -> Option<Vec<Resolved>> {
    if sources.iter().any(is_self) {
        return None;
    }

    Some(
        sources
            .iter()
            .filter_map(|source| resolve(pol, users, nodes, source))
            .collect(),
    )
}

/// `compileOneGrant` (`compiled.go:384`): the sources resolved once, the
/// non-self destinations compiled here, the self destinations stored for the
/// node, and a via grant resolved into its per-node data.
fn compile_one_grant(
    pol: &Policy,
    users: &[User],
    nodes: &[Node],
    grant: &Grant,
) -> Option<CompiledGrant> {
    if grant_has_via(grant) {
        return compile_one_via_grant(pol, users, nodes, grant);
    }

    let mut self_dests = 0_usize;
    let mut other_dests = Vec::new();

    for destination in &grant.destinations {
        if is_self(destination) {
            self_dests += 1;
        } else {
            other_dests.push(destination.clone());
        }
    }

    let resolved_srcs = resolve_sources(pol, users, nodes, &grant.sources)?;

    // Literally empty `src` or `dst` produces no rules. A grant whose sources
    // resolve to nothing is dropped too, unless it has an `App` map — a nil map
    // is no capability, an explicit `{}` is kept (`compiled.go:421`).
    if grant.sources.is_empty() || grant.destinations.is_empty() {
        return None;
    }

    if resolved_srcs.is_empty() && grant.app.is_none() {
        return None;
    }

    let src_ip_strings = build_src_ip_strings(
        &resolved_srcs,
        sources_have_wildcard(&grant.sources),
        sources_have_danger_all(&grant.sources),
        nodes,
    );

    let mut compiled = CompiledGrant {
        category: Category::Regular,
        rules: Vec::new(),
        rule_keys: Vec::new(),
        self_data: None,
        via_data: None,
    };

    if !other_dests.is_empty() {
        compiled.rules = compile_other_dests(
            pol,
            users,
            nodes,
            grant,
            &other_dests,
            &resolved_srcs,
            &src_ip_strings,
        );
    }

    if self_dests > 0 {
        compiled.category = Category::SelfDevice;
        compiled.self_data = Some(SelfData {
            resolved_srcs,
            internet_protocols: grant.internet_protocols.clone(),
            app: grant.app.clone(),
        });
    }

    compiled.rule_keys = rule_keys(&compiled.rules);

    Some(compiled)
}

/// `compileOneViaGrant` (`compiled.go:517`): sources and destinations resolved
/// once, stored for [`compile_via_for_node`] to intersect with the routes a
/// routed node advertises.
fn compile_one_via_grant(
    pol: &Policy,
    users: &[User],
    nodes: &[Node],
    grant: &Grant,
) -> Option<CompiledGrant> {
    let resolved_srcs = resolve_sources(pol, users, nodes, &grant.sources)?;
    let has_wildcard = sources_have_wildcard(&grant.sources);
    let has_danger_all = sources_have_danger_all(&grant.sources);
    let src_ip_strings = build_src_ip_strings(&resolved_srcs, has_wildcard, has_danger_all, nodes);

    if src_ip_strings.is_empty() {
        return None;
    }

    let (resolved_dsts, has_autogroup_internet) =
        resolve_via_destinations(pol, users, nodes, &grant.destinations);

    let key_prefix = format!(
        "via:{}|{}|",
        tag_list_text(&grant.via),
        src_ip_strings.join(",")
    );

    let mut keys = BTreeMap::new();
    keys.insert(String::from("[]"), format!("{key_prefix}[]"));

    for entry in &grant.internet_protocols {
        let proto = proto_key(&entry.protocol.iana_numbers());
        keys.insert(proto.clone(), format!("{key_prefix}{proto}"));
    }

    let src_set = parse_srcs(&src_ip_strings);

    Some(CompiledGrant {
        category: Category::Via,
        rules: Vec::new(),
        rule_keys: Vec::new(),
        self_data: None,
        via_data: Some(ViaData {
            via_tags: grant.via.clone(),
            resolved_dsts,
            has_autogroup_internet,
            internet_protocols: grant.internet_protocols.clone(),
            src_ip_strings,
            src_set,
            key_prefix,
            keys,
        }),
    })
}

/// `fmt.Sprintf("%v", []Tag)`: `[tag:a tag:b]`, the merge key's spelling of
/// the via tags.
fn tag_list_text(tags: &[Tag]) -> String {
    let items: Vec<&str> = tags.iter().map(Tag::as_str).collect();

    format!("[{}]", items.join(" "))
}

/// `resolveViaDestinations` (`compiled.go:123`): every destination alias
/// resolved to prefixes, and whether `autogroup:internet` is present (which is
/// handled separately as the internet spans).
pub(crate) fn resolve_via_destinations(
    pol: &Policy,
    users: &[User],
    nodes: &[Node],
    destinations: &[Alias],
) -> (Vec<Prefix>, bool) {
    let mut prefixes = Vec::new();
    let mut has_autogroup_internet = false;

    for destination in destinations {
        if matches!(destination, Alias::AutoGroup(group) if group.as_str() == "autogroup:internet")
        {
            has_autogroup_internet = true;

            continue;
        }

        if let Ok(resolved) = resolve_alias(pol, users, nodes, destination) {
            prefixes.extend(resolved.prefixes());
        }
    }

    (prefixes, has_autogroup_internet)
}

/// `compileOtherDests` (`compiled.go:657`): the port rules from a grant's
/// `ip` entries and the capability rules from its `App` map, including the
/// reversed companion rules of well-known capabilities.
fn compile_other_dests(
    pol: &Policy,
    users: &[User],
    nodes: &[Node],
    grant: &Grant,
    other_dests: &[Alias],
    resolved_srcs: &[Resolved],
    src_ip_strings: &[String],
) -> Vec<FilterRule> {
    let mut rules = Vec::new();

    // DstPorts rules from InternetProtocols.
    for entry in &grant.internet_protocols {
        let dest_ports =
            destinations_to_net_port_range(pol, users, nodes, other_dests, &entry.ports);

        if !dest_ports.is_empty() && !src_ip_strings.is_empty() {
            rules.push(FilterRule {
                src_ips: src_ip_strings.to_vec(),
                dst_ports: dest_ports,
                ip_proto: entry.protocol.iana_numbers(),
                cap_grant: Vec::new(),
            });
        }
    }

    // CapGrant rules from App. A nil map is no capability; an explicit `{}`
    // still emits a rule whose capability map is empty.
    if let Some(app) = &grant.app {
        // When sources resolved to empty but App is set, Tailscale still
        // produces the CapGrant rule with empty SrcIPs.
        let cap_src_ip_strings: Vec<String> = src_ip_strings.to_vec();

        let mut cap_grants = Vec::new();
        let mut dst_ip_strings: Vec<String> = Vec::new();

        for (index, destination) in other_dests.iter().enumerate() {
            // Tailscale writes a destination the document repeats once.
            let text = destination.to_string();

            if other_dests[..index]
                .iter()
                .any(|earlier| earlier.to_string() == text)
            {
                continue;
            }

            let Ok(ips) = resolve_alias(pol, users, nodes, destination) else {
                continue;
            };

            let mut prefixes = ips.prefixes();

            // The wildcard takes in every approved subnet route, as it does in
            // a source. No route keeps the capability once the rule is reduced
            // to a node, but its sources are given the route.
            if matches!(destination, Alias::Wildcard) {
                prefixes.extend(approved_subnet_prefixes(nodes));
            }

            cap_grants.push(CapGrant {
                dsts: prefixes,
                cap_map: app.clone(),
            });

            dst_ip_strings.extend(ips.strings());
        }

        if !cap_grants.is_empty() {
            let mut src_prefixes = Vec::with_capacity(resolved_srcs.len() * 2);

            for ips in resolved_srcs {
                src_prefixes.extend(ips.prefixes());
            }

            rules.push(FilterRule {
                src_ips: cap_src_ip_strings,
                dst_ports: Vec::new(),
                ip_proto: Vec::new(),
                cap_grant: cap_grants,
            });

            if sources_have_wildcard(other_dests) {
                dst_ip_strings.extend(approved_subnet_routes(nodes));
            }

            rules.extend(companion_cap_grant_rules(
                &dst_ip_strings,
                &src_prefixes,
                app,
            ));
        }
    }

    rules
}

/// `companionCaps` (`filter.go:34`): the well-known capabilities that have a
/// companion, ordered by the original name so the extra rules are
/// deterministic.
const COMPANION_CAPS: &[(&str, &str)] = &[
    ("tailscale.com/cap/drive", "tailscale.com/cap/drive-sharer"),
    ("tailscale.com/cap/relay", "tailscale.com/cap/relay-target"),
];

/// `companionCapGrantRules` (`filter.go:49`): the reversed companion rules of
/// the well-known capabilities an `App` map carries — sources are the original
/// destinations and the capability's destinations are the original sources,
/// with a nil value.
fn companion_cap_grant_rules(
    dst_ip_strings: &[String],
    src_prefixes: &[Prefix],
    cap_map: &PeerCapMap,
) -> Vec<FilterRule> {
    let mut rules = Vec::new();

    for (original, companion) in COMPANION_CAPS {
        if !cap_map.contains_key(*original) {
            continue;
        }

        let mut companions = PeerCapMap::new();
        companions.insert((*companion).to_owned(), None);

        rules.push(FilterRule {
            src_ips: dst_ip_strings.to_vec(),
            dst_ports: Vec::new(),
            ip_proto: Vec::new(),
            cap_grant: vec![CapGrant {
                dsts: src_prefixes.to_vec(),
                cap_map: companions,
            }],
        });
    }

    rules
}

/// `destinationsToNetPortRange` (`filter.go:139`): a wildcard destination is the
/// literal `*`, every other alias one entry per resolved address and port, in
/// destination order and with duplicates kept.
fn destinations_to_net_port_range(
    pol: &Policy,
    users: &[User],
    nodes: &[Node],
    destinations: &[Alias],
    ports: &[PortRange],
) -> Vec<NetPortRange> {
    let mut out = Vec::new();

    for destination in destinations {
        if matches!(destination, Alias::Wildcard) {
            for port in ports {
                out.push(NetPortRange {
                    ip: String::from("*"),
                    ports: *port,
                });
            }

            continue;
        }

        let Ok(addresses) = resolve_alias(pol, users, nodes, destination) else {
            continue;
        };

        for address in addresses.strings() {
            for port in ports {
                out.push(NetPortRange {
                    ip: address.clone(),
                    ports: *port,
                });
            }
        }
    }

    out
}

/// `ruleKeys` (`filter.go:727`): each rule's merge key, empty for a `CapGrant`
/// rule.
fn rule_keys(rules: &[FilterRule]) -> Vec<String> {
    rules
        .iter()
        .map(|rule| {
            if rule.cap_grant.is_empty() {
                rule.key()
            } else {
                String::new()
            }
        })
        .collect()
}

/// `mergeKeyedRules` (`filter.go:766`): rules with equal keys merge into the
/// first of them, which keeps the order and collects their destinations.
fn merge_keyed_rules(rules: Vec<FilterRule>, keys: &[String]) -> Vec<FilterRule> {
    if rules.len() <= 1 {
        return rules;
    }

    let mut merged: BTreeMap<&str, usize> = BTreeMap::new();
    let mut out: Vec<FilterRule> = Vec::with_capacity(rules.len());

    for (rule, key) in rules.into_iter().zip(keys) {
        if !rule.cap_grant.is_empty() {
            out.push(rule);

            continue;
        }

        if let Some(index) = merged.get(key.as_str()) {
            if let Some(existing) = out.get_mut(*index) {
                existing.dst_ports.extend(rule.dst_ports);
            }

            continue;
        }

        merged.insert(key, out.len());
        out.push(FilterRule {
            src_ips: rule.src_ips,
            dst_ports: rule.dst_ports,
            ip_proto: rule.ip_proto,
            cap_grant: Vec::new(),
        });
    }

    out
}

/// `globalFilterRules` (`compiled.go:849`): every grant's rules, merged. Via
/// grants produce no global rules; they are per-node only.
fn global_filter_rules(grants: &[CompiledGrant]) -> Vec<FilterRule> {
    let mut rules = Vec::new();
    let mut keys = Vec::new();

    for grant in grants {
        if grant.category == Category::Via {
            continue;
        }

        rules.extend(grant.rules.iter().cloned());
        keys.extend(grant.rule_keys.iter().cloned());
    }

    merge_keyed_rules(rules, &keys)
}

/// `buildUserNodeIndex` (`compiled.go:158`): each user's untagged nodes, in node
/// order.
fn build_user_node_index(nodes: &[Node]) -> BTreeMap<i64, Vec<usize>> {
    let mut index: BTreeMap<i64, Vec<usize>> = BTreeMap::new();

    for (position, node) in nodes.iter().enumerate() {
        if node.has_user_identity() {
            index
                .entry(node.user_id.unwrap_or_default())
                .or_default()
                .push(position);
        }
    }

    index
}

/// `ownerIndex` (`compiled.go:173`): every untagged node's address with its
/// user, sorted by address, and per family the users with a node of it. A
/// route is looked up in it rather than walked against every user's nodes.
#[derive(Clone, Debug)]
struct OwnerIndex {
    addrs: Vec<OwnerAddr>,
    fams: [Vec<i64>; 2],
}

/// One address of the owner index: its user and its node's position.
#[derive(Clone, Debug)]
struct OwnerAddr {
    addr: IpAddr,
    uid: i64,
    node: usize,
}

impl OwnerIndex {
    /// `buildOwnerIndex`: index the user index's nodes' addresses.
    fn build(user_index: &BTreeMap<i64, Vec<usize>>, nodes: &[Node]) -> Self {
        let mut addrs = Vec::new();
        let mut fams: [BTreeSet<i64>; 2] = [BTreeSet::new(), BTreeSet::new()];

        for (uid, positions) in user_index {
            for position in positions {
                let Some(node) = nodes.get(*position) else {
                    continue;
                };

                for address in node.ips() {
                    addrs.push(OwnerAddr {
                        addr: address,
                        uid: *uid,
                        node: *position,
                    });

                    let family = usize::from(address.is_ipv6());
                    fams[family].insert(*uid);
                }
            }
        }

        addrs.sort_by(|a, b| {
            a.addr
                .cmp(&b.addr)
                .then_with(|| a.uid.cmp(&b.uid))
                .then_with(|| a.node.cmp(&b.node))
        });

        let fams = [
            fams[0].iter().copied().collect(),
            fams[1].iter().copied().collect(),
        ];

        Self { addrs, fams }
    }

    /// `ownerIndex.in`: call `visit` with each indexed address inside `prefix`;
    /// an exit route (width 0) visits every user of its family once, with no
    /// node.
    fn in_prefix<'a>(
        &self,
        prefix: Prefix,
        nodes: &'a [Node],
        mut visit: impl FnMut(i64, Option<&'a Node>),
    ) {
        if prefix.bits() == 0 {
            let family = usize::from(prefix.address().is_ipv6());

            for uid in &self.fams[family] {
                visit(*uid, None);
            }

            return;
        }

        let masked = prefix.masked();
        let range = IpRange::of_prefix(masked.address(), masked.bits());
        let start = self
            .addrs
            .partition_point(|owner| owner.addr < masked.address());
        let mut index = start;

        while let Some(owner) = self.addrs.get(index) {
            if !range.contains(owner.addr) {
                break;
            }

            visit(owner.uid, nodes.get(owner.node));
            index += 1;
        }
    }
}

/// `rulesForNode` (`compiled.go:913`): every grant's pre-compiled rules, plus
/// what the node itself adds, merged.
fn filter_rules_for_node(
    grants: &[CompiledGrant],
    nodes: &[Node],
    node: &Node,
    user_index: &BTreeMap<i64, Vec<usize>>,
    owner_index: &OwnerIndex,
) -> Vec<FilterRule> {
    let mut rules = Vec::new();
    let mut keys = Vec::new();

    for grant in grants {
        rules.extend(grant.rules.iter().cloned());
        keys.extend(grant.rule_keys.iter().cloned());

        match grant.category {
            Category::Regular => {}
            Category::SelfDevice => {
                let (theirs, their_keys) =
                    filter_self_rules(grant, nodes, node, user_index, owner_index);
                rules.extend(theirs);
                keys.extend(their_keys);
            }
            Category::Via => {
                for rule in compile_via_for_node(grant, node) {
                    keys.push(via_rule_key(grant, &rule));
                    rules.push(rule);
                }
            }
        }
    }

    merge_keyed_rules(rules, &keys)
}

/// `viaDstsForNode` (`compiled.go:1172`): the destinations of a via grant the
/// node holds — only when it carries one of the via tags — as the resolved
/// prefixes that overlap a route it advertises, and whether
/// `autogroup:internet` applies because it is an exit node.
fn via_dsts_for_node(grant: &CompiledGrant, node: &Node) -> (Vec<Prefix>, bool) {
    let Some(via) = grant.via_data.as_ref() else {
        return (Vec::new(), false);
    };

    if !via.via_tags.iter().any(|tag| node.has_tag(tag.as_str())) {
        return (Vec::new(), false);
    }

    let routes = node.all_approved_routes();
    let mut via_dst_prefixes = Vec::new();

    for destination in &via.resolved_dsts {
        let destination_range = IpRange::of_prefix(destination.address(), destination.bits());
        let overlaps = routes.iter().any(|route| {
            destination_range.overlaps(&IpRange::of_prefix(route.address(), route.bits()))
        });

        if overlaps {
            via_dst_prefixes.push(*destination);
        }
    }

    (
        via_dst_prefixes,
        via.has_autogroup_internet && node.is_exit_node(),
    )
}

/// `viaRuleKey` (`compiled.go:555`): a via rule merges only with via rules
/// through the same tags; keys of the protocols the grant lists are built
/// once.
fn via_rule_key(grant: &CompiledGrant, rule: &FilterRule) -> String {
    let Some(via) = grant.via_data.as_ref() else {
        return rule.key();
    };

    let proto = proto_key(&rule.ip_proto);

    via.keys
        .get(&proto)
        .cloned()
        .unwrap_or_else(|| format!("{}{proto}", via.key_prefix))
}

/// `compileViaForNode` (`compiled.go:1234`): the rules a routed via node
/// receives — the resolved destinations that overlap its routes (and the
/// internet spans when it is an exit node) against the grant's protocols and
/// ports.
fn compile_via_for_node(grant: &CompiledGrant, node: &Node) -> Vec<FilterRule> {
    let Some(via) = grant.via_data.as_ref() else {
        return Vec::new();
    };

    let (via_dst_prefixes, internet) = via_dsts_for_node(grant, node);

    if via_dst_prefixes.is_empty() && !internet {
        return Vec::new();
    }

    let mut dsts: Vec<String> = via_dst_prefixes.iter().map(filter_ip).collect();

    if internet {
        dsts.extend(internet_strings());
    }

    let mut rules = Vec::new();

    for entry in &via.internet_protocols {
        let mut dest_ports = Vec::new();

        for ip in &dsts {
            for port in &entry.ports {
                dest_ports.push(NetPortRange {
                    ip: ip.clone(),
                    ports: *port,
                });
            }
        }

        if !dest_ports.is_empty() {
            rules.push(FilterRule {
                src_ips: via.src_ip_strings.clone(),
                dst_ports: dest_ports,
                ip_proto: entry.protocol.iana_numbers(),
                cap_grant: Vec::new(),
            });
        }
    }

    rules
}

/// `filterSelfRules` (`compiled.go:973`): the `autogroup:self` rules a node's
/// filter holds — its own user's, and those of every user with a device one of
/// the node's approved routes covers, which on an exit node is every user, in
/// user order as the original sends them.
fn filter_self_rules(
    grant: &CompiledGrant,
    nodes: &[Node],
    node: &Node,
    user_index: &BTreeMap<i64, Vec<usize>>,
    owner_index: &OwnerIndex,
) -> (Vec<FilterRule>, Vec<String>) {
    let mut routes = node.subnet_routes();
    routes.extend(node.exit_routes());

    if routes.is_empty() {
        return own_self_rules(grant, node, nodes, user_index);
    }

    if grant.self_data.is_none() {
        return (Vec::new(), Vec::new());
    }

    let mut users: BTreeSet<i64> = BTreeSet::new();

    if node.has_user_identity()
        && let Some(user_id) = node.user_id
    {
        users.insert(user_id);
    }

    for route in &routes {
        owner_index.in_prefix(*route, nodes, |uid, _| {
            users.insert(uid);
        });
    }

    let mut rules = Vec::new();
    let mut keys = Vec::new();

    for user_id in users {
        let (theirs, their_keys) = user_self_rules(grant, user_id, nodes, user_index);
        rules.extend(theirs);
        keys.extend(their_keys);
    }

    (rules, keys)
}

/// `ownSelfRules` (`compiled.go:954`): the `autogroup:self` rules of the node's
/// own user.
fn own_self_rules(
    grant: &CompiledGrant,
    node: &Node,
    nodes: &[Node],
    user_index: &BTreeMap<i64, Vec<usize>>,
) -> (Vec<FilterRule>, Vec<String>) {
    if node.is_tagged() || grant.self_data.is_none() {
        return (Vec::new(), Vec::new());
    }

    let Some(user_id) = node.user_id else {
        return (Vec::new(), Vec::new());
    };

    user_self_rules(grant, user_id, nodes, user_index)
}

/// `userSelfRules` (`compiled.go:1010`): one user's `autogroup:self` rules. The
/// original's per-user cache, `precomputeSelfRules`, is a cache of this call.
fn user_self_rules(
    grant: &CompiledGrant,
    user_id: i64,
    nodes: &[Node],
    user_index: &BTreeMap<i64, Vec<usize>>,
) -> (Vec<FilterRule>, Vec<String>) {
    let same_user: Vec<&Node> = user_index
        .get(&user_id)
        .map(|positions| {
            positions
                .iter()
                .filter_map(|position| nodes.get(*position))
                .collect()
        })
        .unwrap_or_default();

    let rules = compile_self_for_user(grant, &same_user);
    let keys = rule_keys(&rules);

    (rules, keys)
}

/// `compileSelfForUser` (`compiled.go:1038`): the `autogroup:self` rules for one
/// user's untagged devices — one rule per source alias that names any of them,
/// every same-user address and port as the destination, in node order, then
/// the `App` capability rules and their companions.
fn compile_self_for_user(grant: &CompiledGrant, same_user_nodes: &[&Node]) -> Vec<FilterRule> {
    let Some(self_data) = grant.self_data.as_ref() else {
        return Vec::new();
    };

    let (per_source, all_sources) = same_user_sources(&self_data.resolved_srcs, same_user_nodes);

    if per_source.is_empty() {
        return Vec::new();
    }

    let mut rules = Vec::new();

    // DstPorts rules from InternetProtocols.
    for entry in &self_data.internet_protocols {
        let mut dest_ports = Vec::new();

        for node in same_user_nodes {
            for port in &entry.ports {
                for address in node.ips() {
                    dest_ports.push(NetPortRange {
                        ip: address.to_string(),
                        ports: *port,
                    });
                }
            }
        }

        if !dest_ports.is_empty() {
            for source in &per_source {
                rules.push(FilterRule {
                    src_ips: source.strings(),
                    dst_ports: dest_ports.clone(),
                    ip_proto: entry.protocol.iana_numbers(),
                    cap_grant: Vec::new(),
                });
            }
        }
    }

    // CapGrant rules from App.
    if let Some(app) = &self_data.app {
        let mut cap_grants = Vec::new();
        let mut dst_ip_strings = Vec::new();

        for node in same_user_nodes {
            let mut dsts = Vec::new();

            for address in node.ips() {
                let bits = if address.is_ipv4() { 32 } else { 128 };
                dsts.push(Prefix::from_parts(address, bits));
                dst_ip_strings.push(address.to_string());
            }

            cap_grants.push(CapGrant {
                dsts,
                cap_map: app.clone(),
            });
        }

        if !cap_grants.is_empty() {
            rules.push(FilterRule {
                src_ips: all_sources.strings(),
                dst_ports: Vec::new(),
                ip_proto: Vec::new(),
                cap_grant: cap_grants,
            });

            rules.extend(companion_cap_grant_rules(
                &dst_ip_strings,
                &all_sources.prefixes(),
                app,
            ));
        }
    }

    rules
}

/// `sameUserSources` (`compiled.go:1131`): per source alias, the same-user
/// devices it names, and all of them together.
fn same_user_sources(
    resolved_srcs: &[Resolved],
    same_user_nodes: &[&Node],
) -> (Vec<Resolved>, Resolved) {
    let mut per_source = Vec::new();
    let mut all = IpSetBuilder::new();

    for source in resolved_srcs {
        let mut named = IpSetBuilder::new();

        for node in same_user_nodes {
            if node.ips().iter().any(|address| source.contains(*address)) {
                node.append_to(&mut named);
                node.append_to(&mut all);
            }
        }

        let set = named.build();

        if set.is_empty() {
            continue;
        }

        per_source.push(Resolved::node_addresses(set));
    }

    (per_source, Resolved::node_addresses(all.build()))
}

/// `ReduceFilterRules` (`policyutil/reduce.go:23`): the rules one node keeps,
/// and the destinations it keeps of them.
///
/// A node keeps a destination that names one of its addresses or a route it
/// serves. Without routes only its own addresses are kept, compared as text,
/// which is the original's fast path; with routes every destination is parsed as
/// one range and compared, and an entry that does not parse is dropped.
#[must_use]
pub fn reduce_filter_rules(node: &Node, rules: &[FilterRule]) -> Vec<FilterRule> {
    let node_ips = node.ips();
    let own_ips: Vec<String> = node_ips.iter().map(ToString::to_string).collect();
    let subnet_routes = node.subnet_routes();
    let exit_routes = node.exit_routes();
    let routed = !subnet_routes.is_empty() || !exit_routes.is_empty();

    let mut out = Vec::new();

    for rule in rules {
        if !rule.cap_grant.is_empty() {
            if let Some(reduced) = reduce_cap_grant(node, rule) {
                out.push(reduced);
            }

            continue;
        }

        let mut destinations = Vec::new();

        for destination in &rule.dst_ports {
            // The text a destination is written as says whether it can name more
            // than one address; when it cannot, comparing text is the whole
            // test.
            if !routed && !destination.ip.contains(['/', '-', '*']) {
                if own_ips.contains(&destination.ip) {
                    destinations.push(destination.clone());
                }

                continue;
            }

            if dest_reaches_node(&destination.ip, &node_ips, &subnet_routes, &exit_routes) {
                destinations.push(destination.clone());
            }
        }

        if destinations.is_empty() {
            continue;
        }

        out.push(FilterRule {
            src_ips: rule.src_ips.clone(),
            dst_ports: destinations,
            ip_proto: rule.ip_proto.clone(),
            cap_grant: Vec::new(),
        });
    }

    out
}

/// `destReachesNode` (`reduce.go:88`): whether a destination names the node —
/// one of its addresses, or a route it serves.
fn dest_reaches_node(
    destination: &str,
    node_ips: &[IpAddr],
    subnet_routes: &[Prefix],
    exit_routes: &[Prefix],
) -> bool {
    // The one form that spans both families, and so the one that is not a range.
    if destination == "*" {
        return !node_ips.is_empty() || !subnet_routes.is_empty() || !exit_routes.is_empty();
    }

    let Some(range) = parse_ip_range(destination) else {
        return false;
    };

    let overlaps =
        |route: &Prefix| range.overlaps(&IpRange::of_prefix(route.address(), route.bits()));

    node_ips.iter().any(|address| range.contains(*address))
        || subnet_routes.iter().any(overlaps)
        || exit_routes.iter().any(overlaps)
}

/// `util.ParseIPRange` (`hscontrol/util/addr.go:97`): a masked prefix, an
/// address, or the `from-to` text the original writes for a range.
fn parse_ip_range(text: &str) -> Option<IpRange> {
    if text.contains('/') {
        let (address, bits) = text.split_once('/')?;
        let address: IpAddr = address.parse().ok()?;
        let bits: u8 = bits.parse().ok()?;
        let prefix = Prefix::from_parts(address, bits);

        // A prefix with host bits set is refused rather than masked: the
        // original refuses what it could not have written itself.
        if prefix.masked() != prefix {
            return None;
        }

        let range = IpRange::of_prefix(address, bits);

        return IpRange::between(range.from(), range.to());
    }

    if text.matches('-').count() == 1 {
        let (from, to) = text.split_once('-')?;

        return IpRange::between(from.parse().ok()?, to.parse().ok()?);
    }

    let address: IpAddr = text.parse().ok()?;

    Some(IpRange::of_address(address))
}

/// `reduceCapGrantRule` (`reduce.go:118`): the capabilities a node holds, a broad
/// prefix narrowed to the node's own address. A destination the node only
/// routes is not relevant: `SaaS` sends a router no capability for its subnet.
fn reduce_cap_grant(node: &Node, rule: &FilterRule) -> Option<FilterRule> {
    let node_ips = node.ips();
    let mut grants = Vec::new();

    for grant in &rule.cap_grant {
        let mut matching: Vec<Prefix> = Vec::new();

        for destination in &grant.dsts {
            let width = if destination.address().is_ipv4() {
                32
            } else {
                128
            };

            if destination.bits() == width {
                if node_ips.contains(&destination.address()) {
                    matching.push(*destination);
                }

                continue;
            }

            let range = IpRange::of_prefix(destination.address(), destination.bits());

            for address in &node_ips {
                if range.contains(*address) {
                    let bits = if address.is_ipv4() { 32 } else { 128 };
                    matching.push(Prefix::from_parts(*address, bits));
                }
            }
        }

        if matching.is_empty() {
            continue;
        }

        matching.sort_by_key(|prefix| (prefix.address(), prefix.bits()));
        matching.dedup();

        grants.push(CapGrant {
            dsts: matching,
            cap_map: grant.cap_map.clone(),
        });
    }

    if grants.is_empty() {
        return None;
    }

    Some(FilterRule {
        src_ips: rule.src_ips.clone(),
        dst_ports: Vec::new(),
        ip_proto: Vec::new(),
        cap_grant: grants,
    })
}

/// `types.RouteRanges` (`hscontrol/types/node.go:460`): sorted, disjoint ranges
/// covering the valid route prefixes.
#[must_use]
pub fn route_ranges(prefixes: &[Prefix]) -> Vec<IpRange> {
    if prefixes.is_empty() {
        return Vec::new();
    }

    let mut builder = IpSetBuilder::new();

    for prefix in prefixes {
        let width = if prefix.address().is_ipv4() { 32 } else { 128 };

        if u32::from(prefix.bits()) > width {
            continue;
        }

        builder.add_prefix(prefix.address(), prefix.bits());
    }

    builder.build().ranges().to_vec()
}

/// `peercap.Relay`: the capability whose grant marks a relay target.
const RELAY_CAP: &str = "tailscale.com/cap/relay";

/// `hasPerNodeGrants` (`compiled.go:783`): whether any compiled grant needs
/// per-node work (`autogroup:self` or a via grant).
fn has_per_node_grants(grants: &[CompiledGrant]) -> bool {
    grants
        .iter()
        .any(|grant| grant.category != Category::Regular)
}

/// `collectRelayTargetIPs` (`compiled.go:801`): the destinations of a
/// `tailscale.com/cap/relay` grant. The reversed companion rule carries
/// `tailscale.com/cap/relay-target` instead and is skipped. The original's
/// builder error is unreachable here: every `Prefix` is valid.
fn collect_relay_target_ips(grants: &[CompiledGrant]) -> IpSet {
    let mut builder = IpSetBuilder::new();

    for grant in grants {
        for rule in &grant.rules {
            for cap_grant in &rule.cap_grant {
                if !cap_grant.cap_map.contains_key(RELAY_CAP) {
                    continue;
                }

                for dst in &cap_grant.dsts {
                    builder.add_prefix(dst.address(), dst.bits());
                }
            }
        }
    }

    builder.build()
}

/// `collectViaTargetTags` (`compiled.go:825`): every tag used as a via target
/// across the grants that carry a via part. None when there is no via grant.
fn collect_via_target_tags(grants: &[CompiledGrant]) -> Option<BTreeSet<Tag>> {
    let mut tags = BTreeSet::new();

    for grant in grants {
        let Some(via) = grant.via_data.as_ref() else {
            continue;
        };

        for tag in &via.via_tags {
            tags.insert(tag.clone());
        }
    }

    if tags.is_empty() { None } else { Some(tags) }
}

/// `viaServes` (`compiled.go:1218`): whether the node carries the sources'
/// traffic for a via grant, through a subnet route for any destination or
/// through an exit route for a destination on the internet.
fn via_serves(grant: &CompiledGrant, node: &Node) -> bool {
    let (prefixes, internet) = via_dsts_for_node(grant, node);

    if internet {
        return true;
    }

    let subnets = node.subnet_routes();

    prefixes.iter().any(|dst| {
        let dst_range = IpRange::of_prefix(dst.address(), dst.bits());
        let overlaps_subnet = subnets
            .iter()
            .any(|subnet| dst_range.overlaps(&IpRange::of_prefix(subnet.address(), subnet.bits())));

        overlaps_subnet || the_internet().overlaps_prefix(dst.address(), dst.bits())
    })
}

/// `viaSources` (`compiled.go:1287`): the sources of every via grant the node
/// serves. They link the router to those sources only.
fn via_sources(grants: &[CompiledGrant], node: &Node) -> Vec<Match> {
    let mut srcs = Vec::new();

    for grant in grants {
        if let Some(via) = grant.via_data.as_ref()
            && via_serves(grant, node)
        {
            srcs.push(match_from_filter_rule_srcs(
                &FilterRule::default(),
                &via.src_set,
            ));
        }
    }

    srcs
}

/// `selfSource` (`compiled.go:1345`): whether `node` is a source of an
/// `autogroup:self` rule of its user `uid`.
fn self_source(
    grants: &[CompiledGrant],
    uid: i64,
    node: &Node,
    nodes: &[Node],
    user_index: &BTreeMap<i64, Vec<usize>>,
) -> bool {
    let ips = node.ips();

    grants.iter().any(|grant| {
        if grant.self_data.is_none() {
            return false;
        }

        let (rules, _) = user_self_rules(grant, uid, nodes, user_index);

        matches_from_filter_rules(&rules)
            .iter()
            .any(|matcher| matcher.srcs_contains_ips(&ips))
    })
}

/// `siblingSelfSources` (`compiled.go:1306`): per user, the devices of other
/// users that a subnet route of a device of the user covers and that are
/// sources of their own user's `autogroup:self` rules.
///
/// `router_nodes` is the list walked for routers — the nodes passed to
/// `BuildPeerMap` — while `indexed_nodes`, `user_index` and `owner_index` are
/// the manager's own compiled topology, as in the original where the callback
/// yields views from `pm.nodes`.
fn sibling_self_sources(
    grants: &[CompiledGrant],
    router_nodes: &[Node],
    indexed_nodes: &[Node],
    user_index: &BTreeMap<i64, Vec<usize>>,
    owner_index: &OwnerIndex,
) -> BTreeMap<i64, BTreeSet<i64>> {
    let mut out: BTreeMap<i64, BTreeSet<i64>> = BTreeMap::new();

    if !grants.iter().any(|grant| grant.self_data.is_some()) {
        return out;
    }

    for router in router_nodes {
        if !router.has_user_identity() {
            continue;
        }

        let Some(owner) = router.user_id else {
            continue;
        };

        for route in router.subnet_routes() {
            owner_index.in_prefix(route, indexed_nodes, |uid, candidate| {
                let Some(candidate) = candidate else {
                    return;
                };

                if uid == owner
                    || out
                        .get(&owner)
                        .is_some_and(|siblings| siblings.contains(&candidate.id))
                    || !self_source(grants, uid, candidate, indexed_nodes, user_index)
                {
                    return;
                }

                out.entry(owner).or_default().insert(candidate.id);
            });
        }
    }

    out
}

/// `nodeOnlyMatchers` (`compiled.go:888`): the matchers of the self and via
/// rules a node adds to the shared global matchers. `include_via` is false
/// where the peer-map build stands the via sources in for the via rules
/// (`noViaRules`).
fn node_only_matchers(
    grants: &[CompiledGrant],
    node: &Node,
    nodes: &[Node],
    user_index: &BTreeMap<i64, Vec<usize>>,
    include_via: bool,
) -> Vec<Match> {
    let mut matchers = Vec::new();

    for grant in grants {
        match grant.category {
            Category::Regular => {}
            Category::SelfDevice => {
                let (rules, _) = own_self_rules(grant, node, nodes, user_index);
                matchers.extend(matches_from_filter_rules(&rules));
            }
            Category::Via => {
                if !include_via {
                    continue;
                }

                let Some(via) = grant.via_data.as_ref() else {
                    continue;
                };

                for rule in compile_via_for_node(grant, node) {
                    matchers.push(match_from_filter_rule_srcs(&rule, &via.src_set));
                }
            }
        }
    }

    matchers
}

/// A policy compiled once for a topology: the pure part of
/// `PolicyManager.updateLocked` (`policy.go:352`) — the compiled grants, the
/// global filter and its matchers, and the grant-derived bookkeeping
/// (`hasPerNodeGrants`, `collectRelayTargetIPs`, `collectViaTargetTags`) —
/// without the manager's caches, hashes, SSH rules or node attributes.
#[derive(Clone, Debug)]
pub struct CompiledPolicy {
    grants: Vec<CompiledGrant>,
    user_index: BTreeMap<i64, Vec<usize>>,
    owner_index: OwnerIndex,
    nodes: Vec<Node>,
    filter: Vec<FilterRule>,
    matchers: Vec<Match>,
    needs_per_node_filter: bool,
    relay_target_ips: IpSet,
    via_target_tags: Option<BTreeSet<Tag>>,
}

/// A node's routes, precomputed once for the peer-map build.
struct NodeRoutes {
    subnet: Vec<IpRange>,
    lone_exit: Vec<IpRange>,
    is_exit: bool,
}

impl CompiledPolicy {
    /// Compile `pol` for the topology the way `updateLocked` does, without the
    /// manager's caches, hashes, SSH rules or node attributes.
    #[must_use]
    pub fn compile(pol: &Policy, users: &[User], nodes: &[Node]) -> Self {
        let grants = compile_grants(pol, users, nodes);
        let user_index = build_user_node_index(nodes);
        let owner_index = OwnerIndex::build(&user_index, nodes);
        let needs_per_node_filter = has_per_node_grants(&grants);
        let relay_target_ips = collect_relay_target_ips(&grants);
        let via_target_tags = collect_via_target_tags(&grants);
        let filter = if !pol.has_acls && !pol.has_grants {
            no_rules_filter(users, nodes)
        } else {
            global_filter_rules(&grants)
        };
        let matchers = matches_from_filter_rules(&filter);

        Self {
            grants,
            user_index,
            owner_index,
            nodes: nodes.to_vec(),
            filter,
            matchers,
            needs_per_node_filter,
            relay_target_ips,
            via_target_tags,
        }
    }

    /// The global filter: `Filter()` without the manager's lock.
    #[must_use]
    pub fn filter(&self) -> &[FilterRule] {
        &self.filter
    }

    /// The global matchers: `Filter()` without the manager's lock.
    #[must_use]
    pub fn matchers(&self) -> &[Match] {
        &self.matchers
    }

    /// `hasPerNodeGrants`: whether any grant needs per-node compilation.
    #[must_use]
    pub fn needs_per_node_filter(&self) -> bool {
        self.needs_per_node_filter
    }

    /// `collectRelayTargetIPs`: the relay capability's destinations.
    #[must_use]
    pub fn relay_target_ips(&self) -> &IpSet {
        &self.relay_target_ips
    }

    /// `collectViaTargetTags`: the via tags, none when there is no via grant.
    #[must_use]
    pub fn via_target_tags(&self) -> Option<&BTreeSet<Tag>> {
        self.via_target_tags.as_ref()
    }

    /// `FilterForNode`: the reduced packet filter for `node`.
    #[must_use]
    pub fn filter_for_node(&self, node: &Node) -> Vec<FilterRule> {
        if !self.needs_per_node_filter {
            return reduce_filter_rules(node, &self.filter);
        }

        let rules = filter_rules_for_node(
            &self.grants,
            &self.nodes,
            node,
            &self.user_index,
            &self.owner_index,
        );

        reduce_filter_rules(node, &rules)
    }

    /// `MatchersForNode`: the shared global matchers for an ordinary policy,
    /// otherwise the global matchers plus the self and via matchers the node
    /// adds.
    #[must_use]
    pub fn matchers_for_node(&self, node: &Node) -> Vec<Match> {
        if !self.needs_per_node_filter {
            return self.matchers.clone();
        }

        let mut matchers = self.matchers.clone();
        matchers.extend(node_only_matchers(
            &self.grants,
            node,
            &self.nodes,
            &self.user_index,
            true,
        ));

        matchers
    }

    /// `NodeNeedsPeerRecompute`: whether peers must recompute their netmap
    /// when this node's online state changes — a subnet router, a relay
    /// target or a via target.
    #[must_use]
    pub fn node_needs_peer_recompute(&self, node: &Node) -> bool {
        if node.is_subnet_router() {
            return true;
        }

        if node.in_ip_set(&self.relay_target_ips) {
            return true;
        }

        self.node_is_via_target(node)
    }

    /// `NodeIsViaTarget`: whether a via grant steers traffic through `node`.
    #[must_use]
    pub fn node_is_via_target(&self, node: &Node) -> bool {
        self.via_target_tags
            .as_ref()
            .is_some_and(|tags| tags.iter().any(|tag| node.has_tag(tag.as_str())))
    }

    /// `viaSources`: the sources of the via grants the node serves.
    #[must_use]
    pub fn via_sources(&self, node: &Node) -> Vec<Match> {
        via_sources(&self.grants, node)
    }

    /// `siblingSelfSources`: per user, the other users' devices behind a
    /// subnet route of that user's device that are sources of their own
    /// user's `autogroup:self` rules.
    #[must_use]
    pub fn sibling_self_sources(&self) -> BTreeMap<i64, BTreeSet<i64>> {
        sibling_self_sources(
            &self.grants,
            &self.nodes,
            &self.nodes,
            &self.user_index,
            &self.owner_index,
        )
    }

    /// `PolicyManager.BuildPeerMap`: for each node ID, the peers it lists.
    ///
    /// The fast path (no grant needs per-node work) evaluates the shared
    /// matchers; the slow path (self or via grants) evaluates each node's
    /// matchers, via sources, sibling self sources and lone exit routes.
    #[must_use]
    pub fn build_peer_map(&self) -> BTreeMap<i64, Vec<i64>> {
        self.build_peer_map_for(&self.nodes)
    }

    /// `PolicyManager.BuildPeerMap` over the nodes passed to the manager's
    /// method. The original accepts a node list other than the manager's own;
    /// the compiled self rules and owner index still come from the topology
    /// the policy was compiled against.
    #[must_use]
    pub fn build_peer_map_for(&self, nodes: &[Node]) -> BTreeMap<i64, Vec<i64>> {
        let route_info: BTreeMap<i64, NodeRoutes> = nodes
            .iter()
            .map(|node| {
                (
                    node.id,
                    NodeRoutes {
                        subnet: route_ranges(&node.subnet_routes()),
                        is_exit: node.is_exit_node(),
                        lone_exit: lone_exit_ranges(node),
                    },
                )
            })
            .collect();

        if !self.needs_per_node_filter {
            return self.build_peer_map_global(nodes, &route_info);
        }

        self.build_peer_map_per_node(nodes, &route_info)
    }

    fn build_peer_map_global(
        &self,
        nodes: &[Node],
        route_info: &BTreeMap<i64, NodeRoutes>,
    ) -> BTreeMap<i64, Vec<i64>> {
        let mut peers: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
        let mut cap_src = vec![false; nodes.len()];

        for (index, node) in nodes.iter().enumerate() {
            let Some(routes) = route_info.get(&node.id) else {
                continue;
            };

            let ips = node.ips();
            cap_src[index] = self.matchers.iter().any(|matcher| {
                matcher.cap_dests_is_the_internet()
                    && matcher_reaches_source(matcher, &ips, &routes.subnet)
            });
        }

        for i in 0..nodes.len() {
            let node_i = &nodes[i];
            let Some(ri_i) = route_info.get(&node_i.id) else {
                continue;
            };

            for j in (i + 1)..nodes.len() {
                let node_j = &nodes[j];

                if node_i.id == node_j.id {
                    continue;
                }

                let Some(ri_j) = route_info.get(&node_j.id) else {
                    continue;
                };

                let linked = node_i.can_access_with_routes(
                    &self.matchers,
                    node_j,
                    &ri_i.subnet,
                    &ri_j.subnet,
                    ri_j.is_exit,
                ) || node_j.can_access_with_routes(
                    &self.matchers,
                    node_i,
                    &ri_j.subnet,
                    &ri_i.subnet,
                    ri_i.is_exit,
                );

                if linked || same_user(node_i, node_j) {
                    peers.entry(node_i.id).or_default().push(node_j.id);
                    peers.entry(node_j.id).or_default().push(node_i.id);

                    continue;
                }

                if cap_src[j] && ri_i.is_exit {
                    peers.entry(node_i.id).or_default().push(node_j.id);
                }

                if cap_src[i] && ri_j.is_exit {
                    peers.entry(node_j.id).or_default().push(node_i.id);
                }
            }
        }

        peers
    }

    #[allow(clippy::too_many_lines)] // the original's BuildPeerMap slow path is one loop
    fn build_peer_map_per_node(
        &self,
        nodes: &[Node],
        route_info: &BTreeMap<i64, NodeRoutes>,
    ) -> BTreeMap<i64, Vec<i64>> {
        let mut peers: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
        let sibling_srcs = sibling_self_sources(
            &self.grants,
            nodes,
            &self.nodes,
            &self.user_index,
            &self.owner_index,
        );

        let mut via_srcs: BTreeMap<i64, Vec<Match>> = BTreeMap::new();
        let mut node_matchers: BTreeMap<i64, Vec<Match>> = BTreeMap::new();
        let mut cap_src: BTreeMap<i64, bool> = BTreeMap::new();

        for node in nodes {
            let srcs = via_sources(&self.grants, node);

            if !srcs.is_empty() {
                via_srcs.insert(node.id, srcs);
            }

            let mut matchers = self.matchers.clone();
            matchers.extend(node_only_matchers(
                &self.grants,
                node,
                &self.nodes,
                &self.user_index,
                false,
            ));

            let cap = route_info.get(&node.id).is_some_and(|routes| {
                let ips = node.ips();
                matchers.iter().any(|matcher| {
                    matcher.cap_dests_is_the_internet()
                        && matcher_reaches_source(matcher, &ips, &routes.subnet)
                })
            });

            node_matchers.insert(node.id, matchers);
            cap_src.insert(node.id, cap);
        }

        for i in 0..nodes.len() {
            let node_i = &nodes[i];
            let Some(ri_i) = route_info.get(&node_i.id) else {
                continue;
            };

            for node_j in &nodes[i + 1..] {
                let Some(ri_j) = route_info.get(&node_j.id) else {
                    continue;
                };

                let matchers_i = node_matchers.get(&node_i.id);
                let matchers_j = node_matchers.get(&node_j.id);

                let can_i_access_j = matchers_i.is_some_and(|matchers| {
                    node_i.can_access_with_routes(
                        matchers,
                        node_j,
                        &ri_i.subnet,
                        &ri_j.subnet,
                        ri_j.is_exit,
                    )
                });
                let can_j_access_i = matchers_j.is_some_and(|matchers| {
                    node_j.can_access_with_routes(
                        matchers,
                        node_i,
                        &ri_j.subnet,
                        &ri_i.subnet,
                        ri_i.is_exit,
                    )
                });
                let can_j_reach_i = matchers_i.is_some_and(|matchers| {
                    node_j.can_access_with_routes(
                        matchers,
                        node_i,
                        &ri_j.subnet,
                        &ri_i.subnet,
                        ri_i.is_exit,
                    )
                });
                let can_i_reach_j = matchers_j.is_some_and(|matchers| {
                    node_i.can_access_with_routes(
                        matchers,
                        node_j,
                        &ri_i.subnet,
                        &ri_j.subnet,
                        ri_j.is_exit,
                    )
                });

                let linked = can_i_access_j
                    || can_j_access_i
                    || can_j_reach_i
                    || can_i_reach_j
                    || is_via_source(via_srcs.get(&node_i.id), node_j, &ri_j.subnet)
                    || is_via_source(via_srcs.get(&node_j.id), node_i, &ri_i.subnet);

                if linked || same_user(node_i, node_j) {
                    peers.entry(node_i.id).or_default().push(node_j.id);
                    peers.entry(node_j.id).or_default().push(node_i.id);

                    continue;
                }

                if (cap_src.get(&node_j.id).copied().unwrap_or(false) && ri_i.is_exit)
                    || self_source_of_sibling(&sibling_srcs, node_i, node_j)
                    || lone_exit_source(via_srcs.get(&node_i.id), &ri_j.lone_exit)
                {
                    peers.entry(node_i.id).or_default().push(node_j.id);
                }

                if (cap_src.get(&node_i.id).copied().unwrap_or(false) && ri_j.is_exit)
                    || self_source_of_sibling(&sibling_srcs, node_j, node_i)
                    || lone_exit_source(via_srcs.get(&node_j.id), &ri_i.lone_exit)
                {
                    peers.entry(node_j.id).or_default().push(node_i.id);
                }
            }
        }

        peers
    }
}

/// `loneExitRanges` (`policy.go:1198`): a node's exit route when it is
/// approved for one address family only. `SaaS` offers such a node to nobody
/// as an exit node and reads it as a route over the sources it covers.
fn lone_exit_ranges(node: &Node) -> Vec<IpRange> {
    if !node.offered_exit_routes().is_empty() {
        return Vec::new();
    }

    route_ranges(&node.exit_routes())
}

/// `loneExitSource` (`policy.go:1212`): whether a lone exit route covers a
/// source of a via grant the viewer serves.
fn lone_exit_source(via: Option<&Vec<Match>>, lone: &[IpRange]) -> bool {
    if lone.is_empty() {
        return false;
    }

    let Some(via) = via else {
        return false;
    };

    via.iter().any(|matcher| matcher.srcs_overlaps_ranges(lone))
}

/// `selfSourceOfSibling` (`policy.go:1225`): whether `peer` is another
/// user's device a subnet route of `viewer`'s user covers and a source of its
/// own user's `autogroup:self` rules.
fn self_source_of_sibling(srcs: &BTreeMap<i64, BTreeSet<i64>>, viewer: &Node, peer: &Node) -> bool {
    viewer.has_user_identity()
        && viewer.user_id.is_some_and(|uid| {
            srcs.get(&uid)
                .is_some_and(|siblings| siblings.contains(&peer.id))
        })
}

/// `isViaSource` (`policy.go:1231`): whether `node`, or a subnet it routes, is
/// a source of one of a router's via grants.
fn is_via_source(srcs: Option<&Vec<Match>>, node: &Node, routes: &[IpRange]) -> bool {
    let Some(srcs) = srcs else {
        return false;
    };

    let ips = node.ips();

    srcs.iter()
        .any(|matcher| matcher_reaches_source(matcher, &ips, routes))
}

/// `matcherReachesSource` (`policy.go:1237`): the node's addresses or a
/// subnet it routes match the matcher's sources.
fn matcher_reaches_source(matcher: &Match, ips: &[IpAddr], routes: &[IpRange]) -> bool {
    matcher.srcs_contains_ips(ips) || (!routes.is_empty() && matcher.srcs_overlaps_ranges(routes))
}

/// `sameUser` (`policy.go:1255`): whether two nodes belong to one user. A
/// user's own devices are always each other's peers; this grants no access.
fn same_user(a: &Node, b: &Node) -> bool {
    if a.is_tagged() || b.is_tagged() {
        return false;
    }

    match (a.user_id, b.user_id) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(id: i64, name: &str, email: &str, provider: Option<&str>) -> User {
        User {
            id,
            name: name.to_owned(),
            email: email.to_owned(),
            provider_identifier: provider.map(ToOwned::to_owned),
        }
    }

    /// The order is the original's (`Username.matches`, `types.go:514`): the
    /// provider identifier wins outright, then an email, and a name only when no
    /// email matched. Two matches of the same kind name no user at all, which
    /// keeps a group from resolving through an ambiguous member.
    ///
    /// Read off the original's source, not off a capture: the captures have no
    /// user whose name and email both match, no two users sharing either, and no
    /// provider identifier.
    #[test]
    fn a_username_resolves_by_provider_identifier_then_email_then_name() {
        let users = vec![
            user(1, "odin", "odin@example.com", None),
            user(2, "thor", "thor@example.org", Some("provider-thor")),
            user(3, "freya", "freya@example.com", None),
            user(4, "freya", "freya@example.org", None),
        ];

        assert_eq!(resolve_user(&users, "provider-thor"), Some(2));
        assert_eq!(resolve_user(&users, "odin@example.com"), Some(1));
        assert_eq!(resolve_user(&users, "odin"), Some(1));
        // A trailing `@` is the original's way of naming a user without an
        // email address, and is stripped before matching.
        assert_eq!(resolve_user(&users, "odin@"), Some(1));
        // Two users of that name, and no email to choose: no user.
        assert_eq!(resolve_user(&users, "freya"), None);
        assert_eq!(resolve_user(&users, "nobody@example.com"), None);
    }

    /// `util.ParseIPRange`: a masked prefix, a bare address, or the `from-to`
    /// text the original writes for a range; a prefix with host bits set is
    /// refused rather than masked, and so is anything else.
    ///
    /// Read off the original's source (`hscontrol/util/addr.go:97`); the corpus
    /// reaches this through `ReduceFilterRules` but never with a bad entry.
    #[test]
    fn a_destination_is_read_as_the_original_reads_it() {
        let range = parse_ip_range("100.64.0.0/10").expect("a prefix");
        assert_eq!(range.to_text(), "100.64.0.0-100.127.255.255");

        let single = parse_ip_range("100.64.0.1").expect("an address");
        assert_eq!(single.to_text(), "100.64.0.1-100.64.0.1");

        let written = parse_ip_range("100.64.0.1-100.64.0.3").expect("a range");
        assert_eq!(written.to_text(), "100.64.0.1-100.64.0.3");

        // Host bits set, a reversed range, mixed families, nonsense.
        assert!(parse_ip_range("100.64.0.1/10").is_none());
        assert!(parse_ip_range("100.64.0.3-100.64.0.1").is_none());
        assert!(parse_ip_range("100.64.0.1-fd7a::1").is_none());
        assert!(parse_ip_range("not an address").is_none());
    }

    /// A via grant's `App` part is compiled as a grant of its own, right after
    /// the via grant (`Grant.appPart`, `types.go:2034`), while an empty `{}`
    /// map is no capability and adds nothing. An explicit `{}` on a regular
    /// grant still produces a `CapGrant` rule with an empty map, and the via
    /// merge key spells its tags as Go's `%v` does.
    ///
    /// Read off the original's source; the grant corpus covers `appPart` on
    /// non-empty maps and an empty map ignored, and the fixture covers the
    /// empty-map `CapGrant` after reduction.
    #[test]
    fn a_via_grant_splits_its_app_part_and_an_empty_app_still_compiles() {
        let policy = crate::policy::types::decode(
            br#"{
                "tagOwners": {"tag:router": ["odin@example.com"], "tag:exit": ["odin@example.com"]},
                "hosts": {"lan": "10.0.0.0/8"},
                "grants": [
                    {"src": ["odin@example.com"], "dst": ["lan"], "ip": ["tcp:443"],
                     "via": ["tag:router"], "app": {"example.com/cap/x": ["v"]}},
                    {"src": ["odin@example.com"], "dst": ["lan"], "ip": ["tcp:443"],
                     "via": ["tag:router"], "app": {}},
                    {"src": ["odin@example.com"], "dst": ["lan"], "ip": ["tcp:80"],
                     "app": {}},
                    {"src": ["odin@example.com"], "dst": ["lan"], "ip": ["tcp:80"],
                     "via": ["tag:router", "tag:exit"]}
                ]
            }"#,
        )
        .expect("a policy with grant shapes");
        let users = vec![user(1, "odin", "odin@example.com", None)];
        let address: IpAddr = "100.64.0.1".parse().expect("an address");
        let nodes = vec![Node {
            id: 1,
            given_name: String::from("alpha"),
            ipv4: Some(address),
            ipv6: None,
            tags: Vec::new(),
            user_id: Some(1),
            approved_routes: vec![parse_prefix("10.0.0.0/8").expect("a prefix")],
            announced_routes: vec![parse_prefix("10.0.0.0/8").expect("a prefix")],
            approved: false,
        }];

        let grants = compile_grants(&policy, &users, &nodes);

        // Four grants plus the one app part that is not empty.
        assert_eq!(grants.len(), 5);
        assert_eq!(grants[0].category, Category::Via);
        assert_eq!(grants[0].rules.len(), 0);
        let via = grants[0].via_data.as_ref().expect("via data");
        assert_eq!(via.via_tags.len(), 1);
        assert_eq!(via.via_tags[0].as_str(), "tag:router");
        assert_eq!(via.key_prefix, "via:[tag:router]|100.64.0.1|");
        assert_eq!(
            via.keys.get("[]").map(String::as_str),
            Some("via:[tag:router]|100.64.0.1|[]")
        );
        assert_eq!(
            via.keys.get("[6]").map(String::as_str),
            Some("via:[tag:router]|100.64.0.1|[6]")
        );

        let app_part = &grants[1];
        assert_eq!(app_part.category, Category::Regular);
        assert_eq!(app_part.rules.len(), 1);
        assert_eq!(
            app_part.rules[0].cap_grant[0]
                .cap_map
                .get("example.com/cap/x"),
            Some(&Some(vec![String::from("\"v\"")]))
        );

        // The empty app part is not compiled; the empty map on a regular grant
        // is a capability rule with nothing in its map.
        assert_eq!(grants[2].category, Category::Via);
        assert_eq!(grants[3].category, Category::Regular);
        let empty_app_rule = grants[3]
            .rules
            .iter()
            .find(|rule| !rule.cap_grant.is_empty())
            .expect("an empty capability rule");
        assert!(empty_app_rule.cap_grant[0].cap_map.is_empty());
        assert_eq!(
            empty_app_rule.cap_grant[0]
                .dsts
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec![String::from("10.0.0.0/8")]
        );

        assert_eq!(grants[4].category, Category::Via);
        assert_eq!(
            tag_list_text(&grants[4].via_data.as_ref().unwrap().via_tags),
            "[tag:router tag:exit]"
        );

        let via_rule = FilterRule {
            src_ips: vec![String::from("100.64.0.1")],
            dst_ports: Vec::new(),
            ip_proto: vec![6],
            cap_grant: Vec::new(),
        };
        assert_eq!(
            via_rule_key(&grants[0], &via_rule),
            "via:[tag:router]|100.64.0.1|[6]"
        );
    }

    /// `companionCapGrantRules` (`filter.go:49`): the well-known capabilities
    /// in the original's order, each a reversed rule whose map holds only the
    /// companion with a nil value.
    #[test]
    fn companion_capabilities_make_reversed_rules_with_a_nil_value() {
        let mut cap_map = PeerCapMap::new();
        cap_map.insert(String::from("tailscale.com/cap/relay"), None);
        cap_map.insert(String::from("tailscale.com/cap/drive"), Some(Vec::new()));
        cap_map.insert(String::from("example.com/cap/x"), Some(Vec::new()));

        let sources = vec![parse_prefix("100.64.0.1/32").expect("a prefix")];
        let rules = companion_cap_grant_rules(&[String::from("100.64.0.3")], &sources, &cap_map);

        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].src_ips, vec![String::from("100.64.0.3")]);
        assert_eq!(
            rules[0].cap_grant[0]
                .cap_map
                .get("tailscale.com/cap/drive-sharer"),
            Some(&None)
        );
        assert_eq!(rules[0].cap_grant[0].cap_map.len(), 1);
        assert_eq!(
            rules[1].cap_grant[0]
                .cap_map
                .get("tailscale.com/cap/relay-target"),
            Some(&None)
        );
        assert_eq!(rules[1].cap_grant[0].dsts, sources);
    }

    /// `mergeKeyedRules` keeps first-appearance order and appends the later
    /// rule's destinations to the earlier one; a `CapGrant` rule is never
    /// merged, which is why its key is empty.
    #[test]
    fn rules_merge_only_by_their_key() {
        let port = |first| NetPortRange {
            ip: String::from("100.64.0.1"),
            ports: PortRange { first, last: first },
        };

        let rules = vec![
            FilterRule {
                src_ips: vec![String::from("100.64.0.1")],
                dst_ports: vec![port(22)],
                ip_proto: Vec::new(),
                cap_grant: Vec::new(),
            },
            FilterRule {
                src_ips: vec![String::from("100.64.0.1")],
                dst_ports: vec![port(80)],
                ip_proto: Vec::new(),
                cap_grant: Vec::new(),
            },
            FilterRule {
                src_ips: vec![String::from("100.64.0.1")],
                dst_ports: Vec::new(),
                ip_proto: vec![6],
                cap_grant: Vec::new(),
            },
        ];
        let keys: Vec<String> = rules.iter().map(FilterRule::key).collect();

        let merged = merge_keyed_rules(rules, &keys);

        assert_eq!(merged.len(), 2, "TCP is a different rule from no protocol");
        assert_eq!(
            merged[0]
                .dst_ports
                .iter()
                .map(|destination| destination.ports.first)
                .collect::<Vec<_>>(),
            vec![22, 80]
        );
        assert_eq!(merged[1].ip_proto, vec![6]);
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("a literal address")
    }

    fn test_node(
        id: i64,
        name: &str,
        ipv4: Option<&str>,
        ipv6: Option<&str>,
        tags: &[&str],
        user_id: Option<i64>,
        routes: &[&str],
    ) -> Node {
        let address = |text: Option<&str>| {
            text.map(|text| text.parse::<IpAddr>().expect("a literal address"))
        };
        let prefixes: Vec<Prefix> = routes
            .iter()
            .map(|route| parse_prefix(route).expect("a route prefix"))
            .collect();

        Node {
            id,
            given_name: name.to_owned(),
            ipv4: address(ipv4),
            ipv6: address(ipv6),
            tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
            user_id,
            approved_routes: prefixes.clone(),
            announced_routes: prefixes,
            approved: false,
        }
    }

    fn test_users() -> Vec<User> {
        vec![
            user(1, "user1", "user1@headscale.net", None),
            user(2, "user2", "user2@headscale.net", None),
        ]
    }

    /// `TestNodeNeedsPeerRecompute` (`node_recompute_test.go:19`): only the
    /// node's own role — subnet router, relay target or via target — makes
    /// peers recompute; an ordinary node in a tailnet using relay or via is
    /// not one.
    #[test]
    #[allow(clippy::too_many_lines)] // the table is the original's, one case per line
    fn nodes_need_recompute_only_for_their_own_roles() {
        let users = test_users();
        let parse = |text: &str| {
            crate::policy::types::decode(text.as_bytes()).expect("a test policy decodes")
        };

        let allow_all = parse(r#"{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}"#);
        let relay = parse(
            r#"{
                "tagOwners": {"tag:relay": ["user1@"]},
                "grants": [
                    {"src": ["*"], "dst": ["tag:relay"], "app": {"tailscale.com/cap/relay": [{}]}}
                ]
            }"#,
        );
        let via = parse(
            r#"{
                "tagOwners": {"tag:via": ["user1@"]},
                "grants": [
                    {"src": ["*"], "dst": ["10.0.0.0/24"], "ip": ["*"], "via": ["tag:via"]}
                ]
            }"#,
        );
        let via_app = parse(
            r#"{
                "tagOwners": {"tag:via": ["user1@"]},
                "grants": [
                    {"src": ["*"], "dst": ["10.0.0.0/24"], "app": {"example.com/cap/test": [{}]}, "via": ["tag:via"]}
                ]
            }"#,
        );
        let taildrive = parse(
            r#"{
                "tagOwners": {"tag:drive": ["user1@"]},
                "grants": [
                    {"src": ["*"], "dst": ["tag:drive"], "app": {"tailscale.com/cap/drive": [{}]}}
                ]
            }"#,
        );

        let ordinary = test_node(
            1,
            "ordinary",
            Some("100.64.0.1"),
            Some("fd7a:115c:a1e0::1"),
            &[],
            Some(1),
            &[],
        );
        let subnet_router = test_node(
            2,
            "subnet",
            Some("100.64.0.2"),
            Some("fd7a:115c:a1e0::2"),
            &[],
            Some(1),
            &["10.0.0.0/24"],
        );
        let relay_target = test_node(
            3,
            "relay",
            Some("100.64.0.3"),
            Some("fd7a:115c:a1e0::3"),
            &["tag:relay"],
            None,
            &[],
        );
        let via_target = test_node(
            4,
            "via",
            Some("100.64.0.4"),
            Some("fd7a:115c:a1e0::4"),
            &["tag:via"],
            None,
            &[],
        );
        let drive_target = test_node(
            5,
            "drive",
            Some("100.64.0.5"),
            Some("fd7a:115c:a1e0::5"),
            &["tag:drive"],
            None,
            &[],
        );

        let cases: Vec<(&Policy, Vec<Node>, Node, bool)> = vec![
            (&allow_all, vec![ordinary.clone()], ordinary.clone(), false),
            (
                &allow_all,
                vec![subnet_router.clone()],
                subnet_router.clone(),
                true,
            ),
            (
                &relay,
                vec![relay_target.clone(), ordinary.clone()],
                relay_target.clone(),
                true,
            ),
            (
                &relay,
                vec![relay_target.clone(), ordinary.clone()],
                ordinary.clone(),
                false,
            ),
            (
                &via,
                vec![via_target.clone(), ordinary.clone()],
                via_target.clone(),
                true,
            ),
            (
                &via_app,
                vec![via_target.clone(), ordinary.clone()],
                via_target.clone(),
                false,
            ),
            (
                &via,
                vec![via_target.clone(), ordinary.clone()],
                ordinary.clone(),
                false,
            ),
            (
                &taildrive,
                vec![drive_target.clone(), ordinary.clone()],
                drive_target.clone(),
                false,
            ),
        ];

        for (policy, nodes, subject, want) in cases {
            let compiled = CompiledPolicy::compile(policy, &users, &nodes);

            assert_eq!(
                compiled.node_needs_peer_recompute(&subject),
                want,
                "node {}",
                subject.given_name
            );
        }
    }

    /// The grant-derived bookkeeping read off the original's source
    /// (`compiled.go:783-1341`), on a policy and topology that exercise each
    /// collection: relay destinations with the companion skipped, via target
    /// tags (and a capability-only via tag that is not one), via sources
    /// through subnet routes and internet, agent-less via tags, and sibling
    /// self sources through a user's subnet route.
    #[test]
    #[allow(clippy::too_many_lines)] // one policy and topology, each collection read in turn
    fn grant_bookkeeping_collects_relay_via_and_sibling_sources() {
        let policy = crate::policy::types::decode(
            br#"{
                "tagOwners": {
                    "tag:router": ["odin@example.com"],
                    "tag:relay": ["odin@example.com"]
                },
                "groups": {"group:dev": ["odin@example.com", "thor@example.org"]},
                "grants": [
                    {"src": ["*"], "dst": ["tag:relay"], "app": {"tailscale.com/cap/relay": [{}]}},
                    {"src": ["group:dev"], "dst": ["10.0.0.0/24"], "ip": ["tcp:443"], "via": ["tag:router"]},
                    {"src": ["group:dev"], "dst": ["autogroup:internet"], "ip": ["udp:53"], "via": ["tag:router"]},
                    {"src": ["thor@example.org"], "dst": ["autogroup:self"], "ip": ["tcp:22"]}
                ]
            }"#,
        )
        .expect("a policy with relay, via and self grants");
        let users = vec![
            user(1, "odin", "odin@example.com", None),
            user(2, "thor", "thor@example.org", None),
        ];
        let odin_device = test_node(
            1,
            "odin-device",
            Some("100.64.0.1"),
            None,
            &[],
            Some(1),
            &[],
        );
        let via_router = test_node(
            2,
            "via-router",
            Some("100.64.0.2"),
            None,
            &["tag:router"],
            None,
            &["10.0.0.0/24", "0.0.0.0/0", "::/0"],
        );
        let thor_device = test_node(
            3,
            "thor-device",
            Some("100.64.0.3"),
            None,
            &[],
            Some(2),
            &[],
        );
        let odin_router = test_node(
            4,
            "odin-router",
            Some("100.64.0.4"),
            None,
            &[],
            Some(1),
            &["100.64.0.0/24"],
        );
        let relay_node = test_node(
            5,
            "relay-node",
            Some("100.64.0.5"),
            None,
            &["tag:relay"],
            None,
            &[],
        );
        let via_only = test_node(
            6,
            "via-only",
            Some("100.64.0.6"),
            None,
            &["tag:router"],
            None,
            &[],
        );
        let nodes = vec![
            odin_device.clone(),
            via_router.clone(),
            thor_device.clone(),
            odin_router.clone(),
            relay_node.clone(),
            via_only.clone(),
        ];

        let compiled = CompiledPolicy::compile(&policy, &users, &nodes);

        assert!(compiled.needs_per_node_filter());
        assert_eq!(
            compiled
                .via_target_tags()
                .map(|tags| tags.iter().map(Tag::as_str).collect::<Vec<_>>()),
            Some(vec!["tag:router"])
        );

        // Only the capability key `tailscale.com/cap/relay` contributes: the
        // reversed `relay-target` companion would otherwise add the wildcard
        // source spans (which hold the tailnet addresses).
        assert!(compiled.relay_target_ips().contains(ip("100.64.0.5")));
        assert!(!compiled.relay_target_ips().contains(ip("100.64.0.1")));

        // The via router serves both via grants (subnet overlap and exit
        // internet); a node carrying the tag with no route or exit serves none.
        assert_eq!(compiled.via_sources(&via_router).len(), 2);
        assert!(compiled.via_sources(&via_only).is_empty());
        assert!(compiled.via_sources(&odin_router).is_empty());

        for source in compiled.via_sources(&via_router) {
            assert!(source.srcs_contains_ips(&[ip("100.64.0.1")]));
            assert!(source.srcs_contains_ips(&[ip("100.64.0.3")]));
            assert!(!source.dests_is_the_internet());
            assert!(!source.cap_dests_is_the_internet());
        }

        // The node's own matchers include the via rules: one to the subnet
        // destination and one to the internet.
        let matchers = compiled.matchers_for_node(&via_router);
        assert!(matchers.iter().any(|matcher| {
            matcher.srcs_contains_ips(&[ip("100.64.0.1")])
                && matcher.dests_contains_ip(&[ip("10.0.0.5")])
        }));
        assert!(matchers.iter().any(|matcher| {
            matcher.srcs_contains_ips(&[ip("100.64.0.1")]) && matcher.dests_is_the_internet()
        }));

        // Only thor's device is another user's self-rule source behind odin's
        // router route; odin's own device is skipped and tagged nodes are not
        // in the owner index.
        let siblings = compiled.sibling_self_sources();
        assert_eq!(
            siblings
                .get(&1)
                .map(|set| set.iter().copied().collect::<Vec<_>>()),
            Some(vec![3])
        );

        assert!(compiled.node_is_via_target(&via_router));
        assert!(compiled.node_is_via_target(&via_only));
        assert!(!compiled.node_is_via_target(&odin_device));
        assert!(compiled.node_needs_peer_recompute(&relay_node));
        assert!(compiled.node_needs_peer_recompute(&via_only));
        assert!(compiled.node_needs_peer_recompute(&odin_router));
        assert!(!compiled.node_needs_peer_recompute(&odin_device));

        // The via router links its sources (through viaSources) and the slow
        // path keeps the ordinary local access rules.
        let peers = compiled.build_peer_map();
        assert!(
            peers
                .get(&via_router.id)
                .is_some_and(|ids| ids.contains(&odin_device.id) && ids.contains(&thor_device.id))
        );
        assert!(
            peers
                .get(&odin_device.id)
                .is_some_and(|ids| ids.contains(&via_router.id))
        );
    }

    /// `Node.CanAccessRoutes` and the exit-route helpers: a single-family exit
    /// is not an offered exit route (`OfferedExitRoutes`) and becomes a lone
    /// route for peer visibility; `CanAccessRoutes` offers an exit route only
    /// for a rule that reaches the internet, while a subnet route is kept in
    /// either direction of a rule.
    #[test]
    fn access_routes_keep_exit_only_for_internet_rules() {
        let forward = crate::policy::types::decode(
            br#"{
                "acls": [{"action": "accept", "src": ["tag:client"], "dst": ["10.1.0.0/24:443"]}]
            }"#,
        )
        .expect("a forward policy");
        let reverse = crate::policy::types::decode(
            br#"{
                "acls": [{"action": "accept", "src": ["10.1.0.0/24"], "dst": ["tag:client:443"]}]
            }"#,
        )
        .expect("a reverse policy");
        let internet = crate::policy::types::decode(
            br#"{
                "acls": [{"action": "accept", "src": ["tag:client"], "dst": ["autogroup:internet:443"]}]
            }"#,
        )
        .expect("an internet policy");
        let users = Vec::new();
        let client = test_node(
            1,
            "client",
            Some("100.64.0.1"),
            None,
            &["tag:client"],
            None,
            &[],
        );
        let nodes = vec![client.clone()];
        let route = parse_prefix("10.1.0.0/24").expect("a route");
        let exit4 = parse_prefix("0.0.0.0/0").expect("an exit route");
        let exit6 = parse_prefix("::/0").expect("an exit route");

        let compiled = CompiledPolicy::compile(&forward, &users, &nodes);
        let matchers = compiled.matchers_for_node(&client);
        assert_eq!(
            client.can_access_routes(&matchers, &[route, exit4]),
            vec![route]
        );

        let compiled = CompiledPolicy::compile(&reverse, &users, &nodes);
        let matchers = compiled.matchers_for_node(&client);
        assert_eq!(
            client.can_access_routes(&matchers, &[route, exit4]),
            vec![route]
        );

        let compiled = CompiledPolicy::compile(&internet, &users, &nodes);
        let matchers = compiled.matchers_for_node(&client);
        assert_eq!(
            client.can_access_routes(&matchers, &[route, exit4, exit6]),
            vec![exit4, exit6]
        );

        let full_exit = test_node(
            2,
            "full-exit",
            Some("100.64.0.2"),
            None,
            &["tag:client"],
            None,
            &["0.0.0.0/0", "::/0"],
        );
        assert_eq!(full_exit.offered_exit_routes().len(), 2);
        assert_eq!(lone_exit_ranges(&full_exit), Vec::<IpRange>::new());

        let lone_exit = test_node(
            3,
            "lone-exit",
            Some("100.64.0.3"),
            None,
            &["tag:client"],
            None,
            &["0.0.0.0/0"],
        );
        assert_eq!(lone_exit.offered_exit_routes(), Vec::<Prefix>::new());
        assert_eq!(
            lone_exit_ranges(&lone_exit)
                .iter()
                .map(IpRange::to_text)
                .collect::<Vec<_>>(),
            vec![String::from("0.0.0.0-255.255.255.255")]
        );
        assert!(lone_exit.is_exit_node());
        assert!(!lone_exit.is_subnet_router());
    }
}
