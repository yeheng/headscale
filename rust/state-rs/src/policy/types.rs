//! The policy types: `hscontrol/policy/v2/types.go`, the ACL family.
//!
//! What a policy text *is* before anything is compiled: the users, groups,
//! tags, hosts, prefixes, autogroups, ports, grants, node attributes, SSH
//! rules, `tests`, `sshTests` and DERP map of `groups`, `hosts`, `tagOwners`,
//! `acls`, `grants`, `nodeAttrs`, `ssh`, `autoApprovers`,
//! `randomizeClientPort`, `tests`, `sshTests` and `derpMap`, decoded with the
//! original's rules.
//!
//! The rules are not obvious, and they are not uniform: a value is a prefix
//! before it is a host, `tag:` is checked for its first letter when it is a
//! `tagOwners` key or a destination but not when it is a source, and a group
//! member must be a username while a tag owner may be a user, a group or a
//! tag. Every one of those is the original's, because a policy that is accepted
//! here and refused there (or the other way round) is a divergence an operator
//! sees as "it loaded yesterday".
//!
//! # The oracle
//!
//! `rust/harness/goread/cmd/huscan -policy` decodes the `full_policy` of the
//! captured policies in `hscontrol/policy/v2/testdata/` with the original's own
//! types, section by section, and prints them; `tests/policy_types.rs` decodes
//! the same texts here and prints the same. 231 ACL captures are the corpus.
//!
//! # What a capture never exercises
//!
//! The captures were written by the `SaaS` control plane, so they are all
//! well-formed and exactly spelled: a member named in another case or with
//! `-`/`_` in it, a field named twice, an unknown member, a value of the
//! wrong type. Those are proved against the original directly instead:
//! `tests/policy_report.rs` asks `huscan -explain -text` for every refusal
//! of the probe corpus (`tests/fixtures/policy-report/`) and of the documents
//! of `report_test.go`, and compares what this port's decode refuses, where
//! and in whose words.
//!
//! `stripMetadataMembers` — the original's drop of object members whose name
//! starts with `#` before decoding, recursively except inside an `app` value —
//! is part of the walk, and held by fixtures in `tests/fixtures/policy-validate/`.
//! The original's cross-field `validate()` (undefined tags and groups,
//! autogroup rules, protocol/port compatibility, the SSH, grants, nodeAttrs
//! and DERP map rules) runs after a decode and is ported separately in
//! [`crate::policy::validate`]; `tests/policy_types.rs` compares only the decode.
//!
//! `tests/policy_validate.rs` holds decode and validate to the original's
//! `ParsePolicy` decision over the ACL, grant, nodeAttrs, SSH, `tests` and
//! `sshTests` captures. `tests/policy_nodeattrs.rs` and `tests/policy_ssh.rs`
//! hold the compiled node capabilities and SSH policies to the original's
//! output byte for byte. `tests/policy_tests.rs` holds the parsed test blocks'
//! evaluation to the original's `PolicyManager` answers.
//!
//! The refusals are the original's sentences at the original's places, held
//! to it by `tests/policy_report.rs` over the probe corpus; the legacy
//! [`Error`] of [`decode`] is the same sentence behind a path.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use tailcfg_rs::DERPMap;

#[path = "decode.rs"]
mod decode;

pub use decode::decode_policy;
pub(crate) use decode::{parse_alias_with_ports, parse_string_prefix};


/// A policy text that does not decode, with the place in the document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    path: String,
    message: String,
}

impl Error {
    /// The path of the value the refusal is about, as the decode reached it.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// What is wrong, in this crate's words.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    pub(crate) fn at(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for Error {}

/// A user, as a policy names one: an `@`, which is all the original asks
/// (`isUser`, `versioncheck`'s sibling in `types.go:1188`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Username(String);

impl Username {
    /// The text, as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Username {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A group: `group:` and anything after it, which is all the original checks
/// when the name is decoded.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Group(String);

impl Group {
    /// The text, as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A tag: `tag:` then an ASCII letter (`Tag.Validate`, `types.go:696`). The
/// letter rule is the original's "`SaaS`" one, and it is asked of a `tagOwners`
/// key and of a destination, not of a source.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tag(String);

impl Tag {
    /// The text, as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A hostname: no `@` and no `:` (`isHost`, `types.go:1204`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Host(String);

impl Host {
    /// The text, as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An address or a prefix, in the original's `netip` terms.
///
/// A bare address is the prefix of its whole width: `parseString` asks
/// `Addr.Prefix(BitLen)`, so `100.64.0.1` is `100.64.0.1/32`. The text is kept
/// as the address and the width the original holds, not masked: `10.0.0.1/8`
/// prints as it was written, as `netip.Prefix` does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    address: IpAddr,
    bits: u8,
}

impl Prefix {
    /// The address, as written.
    #[must_use]
    pub fn address(&self) -> IpAddr {
        self.address
    }

    /// The width in bits.
    #[must_use]
    pub fn bits(&self) -> u8 {
        self.bits
    }

    /// The address and the width, as [`fmt::Display`] prints them.
    #[must_use]
    pub fn to_text(self) -> String {
        format!("{}/{}", self.address, self.bits)
    }

    /// A prefix from its parts, as `netip.PrefixFrom` builds one. Not masked:
    /// the original keeps `10.0.0.1/8` as it was written, and only
    /// [`Prefix::masked`] clears the host bits.
    #[must_use]
    pub fn from_parts(address: IpAddr, bits: u8) -> Self {
        Self { address, bits }
    }

    /// `Prefix.Masked`: the same width, with the host bits cleared.
    #[must_use]
    pub fn masked(self) -> Self {
        Self {
            address: crate::policy::ipset::IpRange::of_prefix(self.address, self.bits).from(),
            bits: self.bits,
        }
    }

    /// `netip.Prefix.Overlaps`: whether the two prefixes name a common
    /// address. Two prefixes of one family overlap when their addresses
    /// agree on their common width; an invalid width (greater than the
    /// family's own) overlaps nothing. An unmasked prefix compares by its
    /// masked form, as `Overlaps` trims both prefixes to their smaller width.
    #[must_use]
    pub fn overlaps(self, other: Self) -> bool {
        let width = |address: IpAddr| if address.is_ipv4() { 32 } else { 128 };

        if self.bits > width(self.address) || other.bits > width(other.address) {
            return false;
        }

        if self == other {
            return true;
        }

        if self.address.is_ipv4() != other.address.is_ipv4() {
            return false;
        }

        let common = self.bits.min(other.bits);

        if common == 0 {
            return true;
        }

        crate::policy::ipset::IpRange::of_prefix(self.address, common).from()
            == crate::policy::ipset::IpRange::of_prefix(other.address, common).from()
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.bits)
    }
}

/// `autogroup:` and a name, kept unvalidated where the original keeps it
/// unvalidated: [`Alias::parse`] accepts any of them, and only a destination
/// asks which ones exist.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AutoGroup(String);

impl AutoGroup {
    /// The text, as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The six names the original knows (`autogroups`, `types.go:905`).
    #[must_use]
    pub fn is_known(&self) -> bool {
        matches!(
            self.0.as_str(),
            "autogroup:internet"
                | "autogroup:member"
                | "autogroup:nonroot"
                | "autogroup:tagged"
                | "autogroup:self"
                | "autogroup:danger-all"
        )
    }
}

impl fmt::Display for AutoGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One alias of a policy: what a `src` or a `dst` names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Alias {
    /// An address or a prefix.
    Prefix(Prefix),
    /// `*`.
    Wildcard,
    /// A user.
    User(Username),
    /// A group.
    Group(Group),
    /// A tag.
    Tag(Tag),
    /// An autogroup.
    AutoGroup(AutoGroup),
    /// A host named in `hosts`.
    Host(Host),
}

impl Alias {
    /// `parseAlias` (`types.go:1208`), in the original's order: a prefix first,
    /// so a bare address is never read as a host.
    ///
    /// # Errors
    ///
    /// [`Error`] when the text is none of the seven.
    pub fn parse(text: &str) -> Result<Self, Error> {
        if let Ok(prefix) = parse_prefix(text) {
            return Ok(Self::Prefix(prefix));
        }
        if text == "*" {
            return Ok(Self::Wildcard);
        }
        if is_user(text) {
            return Ok(Self::User(Username(text.to_owned())));
        }
        if is_group(text) {
            return Ok(Self::Group(Group(text.to_owned())));
        }
        if is_tag(text) {
            return Ok(Self::Tag(Tag(text.to_owned())));
        }
        if is_autogroup(text) {
            return Ok(Self::AutoGroup(AutoGroup(text.to_owned())));
        }
        if is_host(text) {
            return Ok(Self::Host(Host(text.to_owned())));
        }

        Err(Error::at(
            "alias",
            format!("invalid alias format: {text:?}"),
        ))
    }

}

impl fmt::Display for Alias {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prefix(prefix) => prefix.fmt(f),
            Self::Wildcard => f.write_str("*"),
            Self::User(user) => user.fmt(f),
            Self::Group(group) => group.fmt(f),
            Self::Tag(tag) => tag.fmt(f),
            Self::AutoGroup(autogroup) => autogroup.fmt(f),
            Self::Host(host) => host.fmt(f),
        }
    }
}

/// A destination: an alias and the ports it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AliasWithPorts {
    /// What the destination names.
    pub alias: Alias,
    /// The ports, one entry per range.
    pub ports: Vec<PortRange>,
}

impl AliasWithPorts {
    /// `AliasWithPorts.UnmarshalJSON` (`types.go:1044`): a destination always
    /// names its ports, so a string without a colon is refused.
    ///
    /// # Errors
    ///
    /// [`Error`] when the text has no ports, when a port range is not one, or
    /// when the destination is not an alias or does not validate itself.
    pub fn parse(text: &str) -> Result<Self, Error> {
        parse_alias_with_ports(text).map_err(|message| Error::at("dst", message))
    }
}

impl fmt::Display for AliasWithPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:", self.alias)?;

        if self.ports.len() == 1 && self.ports[0] == PortRange::ANY {
            return f.write_str("*");
        }

        for (index, port) in self.ports.iter().enumerate() {
            if index > 0 {
                f.write_str(",")?;
            }

            if port.first == port.last {
                write!(f, "{}", port.first)?;
            } else {
                write!(f, "{}-{}", port.first, port.last)?;
            }
        }

        Ok(())
    }
}

/// One port range of a destination, `tailcfg.PortRange`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRange {
    /// The first port.
    pub first: u16,
    /// The last port.
    pub last: u16,
}

impl PortRange {
    /// `*`: the whole range.
    pub const ANY: Self = Self {
        first: 0,
        last: 65535,
    };
}

/// One internet-protocol-and-port entry of a [`Grant`], `ProtocolPort`
/// (`types.go:1101`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolPort {
    /// The protocol, as written: a known lowercase name, a number 0-255, `""`
    /// (for `":22"`) or `"*"` for the wildcard entry.
    pub protocol: Protocol,
    /// The port ranges; decoding refuses an entry naming more than one.
    pub ports: Vec<PortRange>,
}

/// `tailcfg.PeerCapMap`: capability names and their raw JSON values, as
/// `Grant.App` holds them.
///
/// Each value is `tailcfg.RawMessage`'s text; `None` is Go's nil slice
/// (JSON `null`), `Some` a slice (an empty one included). The map itself is
/// wrapped in `Option` by [`Grant::app`]: `None` is Go's nil map (absent or
/// `null`) and `Some` an object, an empty one included.
pub type PeerCapMap = BTreeMap<String, Option<Vec<String>>>;

/// One `grants` entry (`Grant`, `types.go:2012`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Grant {
    /// `src`: the sources.
    pub sources: Vec<Alias>,
    /// `dst`: the destinations.
    pub destinations: Vec<Alias>,
    /// `ip`: the protocol and port entries.
    pub internet_protocols: Vec<ProtocolPort>,
    /// `app`: capability names and their raw JSON values. `None` is Go's
    /// nil map; `Some(empty)` an explicit `{}` that compile distinguishes.
    pub app: Option<PeerCapMap>,
    /// `via`: the tags traffic is steered through.
    pub via: Vec<Tag>,
}

/// One `nodeAttrs` entry (`NodeAttrGrant`, `types.go:2049`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeAttrGrant {
    /// `target`: the aliases naming nodes.
    pub targets: Vec<Alias>,
    /// `attr`: the capabilities to stamp on the targeted nodes.
    pub attrs: Vec<String>,
    /// `ipPool`: the allocator prefixes. `None` is Go's zero, invalid
    /// `netip.Prefix`, which a JSON `null` element decodes to.
    pub ip_pool: Vec<Option<Prefix>>,
}

/// The action of an SSH rule (`SSHAction`, `types.go:1800`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SshAction {
    /// `""`, the absent action: decoded and refused by `validate()`.
    #[default]
    Unspecified,
    /// `accept`.
    Accept,
    /// `check`.
    Check,
}

/// The `checkPeriod` of an SSH rule (`SSHCheckPeriod`, `types.go:3174`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SshCheckPeriod {
    /// `"always"`.
    Always,
    /// A duration in nanoseconds, from `time.ParseDuration`.
    Duration(i64),
}

/// One `ssh` rule (`SSH`, `types.go:3226`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ssh {
    /// `action`.
    pub action: SshAction,
    /// `src`: the source aliases.
    pub sources: Vec<Alias>,
    /// `dst`: the destination aliases.
    pub destinations: Vec<Alias>,
    /// `users`: the SSH login names, each trimmed.
    pub users: Vec<String>,
    /// `checkPeriod`: absent or `None` for `null`.
    pub check_period: Option<SshCheckPeriod>,
    /// `acceptEnv`: the accepted environment variables.
    pub accept_env: Vec<String>,
}

/// One entry of `tests`: the ACL reachability assertions (`PolicyTest`,
/// `test.go:43`).
///
/// `src` is kept exactly as written (the plain Go struct field is not trimmed
/// and is parsed when the test runs); `accept` and `deny` hold the destination
/// strings as written, each `alias:port`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyTest {
    /// `src`: the source alias, parsed when the test runs.
    pub src: String,
    /// `proto`: the protocol restriction; absent is `""`.
    pub proto: Protocol,
    /// `accept`: destinations that must be reachable.
    pub accept: Vec<String>,
    /// `deny`: destinations that must not be reachable.
    pub deny: Vec<String>,
}

/// One entry of `sshTests`: the SSH reachability assertions
/// (`SSHPolicyTest`, `sshtest.go:64`).
///
/// `src` and `dst` are aliases parsed at decode; an empty `src` is `None`
/// (the original's nil alias, which validation refuses). The assertion lists
/// are login names, trimmed like `SSHUsers`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SshPolicyTest {
    /// `src`: the source alias; `None` when absent, `null` or empty.
    pub src: Option<Alias>,
    /// `dst`: the destination aliases, in the order written.
    pub dst: Vec<Alias>,
    /// `accept`: login names that must reach every destination.
    pub accept: Vec<String>,
    /// `deny`: login names that must not reach any destination.
    pub deny: Vec<String>,
    /// `check`: login names that must reach every destination via a
    /// check-action rule.
    pub check: Vec<String>,
}

/// The action of an ACL rule. The original knows one (`ActionAccept`); the
/// decoder refuses every other word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// `accept`.
    Accept,
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accept => f.write_str("accept"),
        }
    }
}

/// The protocol of an ACL rule, kept as the original keeps it: the lowercased
/// name, a name the original knows, or a number 0-255 written without a leading
/// zero. An absent `proto` is `""`, which the original accepts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Protocol(String);

impl Protocol {
    /// The text, as the original normalized it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

}

impl Protocol {
    /// `Protocol.toIANAProtocolNumbers` (`types.go:1861`): the IP protocol
    /// numbers a rule of this protocol compiles to. None for an absent
    /// protocol, which the client reads as its defaults.
    #[must_use]
    pub fn iana_numbers(&self) -> Vec<u8> {
        match self.0.as_str() {
            "" => Vec::new(),
            "icmp" => vec![1],
            "igmp" => vec![2],
            // `ipv4` and `ip-in-ip` are both IP protocol 4.
            "ipv4" | "ip-in-ip" => vec![4],
            "tcp" => vec![6],
            "egp" => vec![8],
            "igp" => vec![9],
            "udp" => vec![17],
            "gre" => vec![47],
            "esp" => vec![50],
            "ah" => vec![51],
            "ipv6-icmp" => vec![58],
            "sctp" => vec![132],
            "fc" => vec![133],
            // A number, which [`Protocol::is_valid`] already held to 0-255.
            // The original calls `strconv.Atoi` and trusts the earlier
            // validation, so `+6` and `-0` reach this arm too.
            number => parse_go_atoi(number)
                .and_then(|number| u8::try_from(number).ok())
                .map_or_else(Vec::new, |number| vec![number]),
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One ACL rule: `action`, `proto`, `src` and `dst`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acl {
    /// The action; absent is the empty action, which the original accepts at
    /// decode time and `validate()` does not reject either.
    pub action: Option<Action>,
    /// The protocol; absent is `""`.
    pub protocol: Protocol,
    /// The sources, in the order written.
    pub sources: Vec<Alias>,
    /// The destinations, in the order written, each with its ports.
    pub destinations: Vec<AliasWithPorts>,
}

/// The owners of a tag, or the approvers of a route: a user, a group or a tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owner {
    /// A user.
    User(Username),
    /// A group.
    Group(Group),
    /// A tag.
    Tag(Tag),
    /// `autogroup:member` or `autogroup:tagged`, which may own a tag and
    /// names no address of its own.
    AutoGroup(AutoGroup),
}

impl fmt::Display for Owner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::User(user) => user.fmt(f),
            Self::Group(group) => group.fmt(f),
            Self::Tag(tag) => tag.fmt(f),
            Self::AutoGroup(autogroup) => autogroup.fmt(f),
        }
    }
}

/// `autoApprovers`: the routes and the exit nodes a member may approve.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AutoApproverPolicy {
    /// The route prefixes and their approvers.
    ///
    /// '+t+'None'+t+' is the original'+chr(39)+'s zero '+t+'netip.Prefix'+t+', which an empty key
    /// decodes to and the original keeps: it passes validation unchanged and
    /// resolves no route, so nothing reads it.
    pub routes: Vec<(Option<Prefix>, Vec<Owner>)>,
    /// The exit nodes' approvers, in the order written.
    pub exit_node: Vec<Owner>,
}

/// A decoded policy.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Policy {
    /// `groups`: the members of each group, in the order written.
    pub groups: Vec<(Group, Vec<Username>)>,
    /// `hosts`: the address or prefix of each host.
    pub hosts: Vec<(Host, Prefix)>,
    /// `tagOwners`: the owners of each tag.
    pub tag_owners: Vec<(Tag, Vec<Owner>)>,
    /// `acls`: the rules, in the order written.
    pub acls: Vec<Acl>,
    /// `grants`: the newer rule form, in the order written.
    pub grants: Vec<Grant>,
    /// `nodeAttrs`: the node capability grants, in the order written.
    pub node_attrs: Vec<NodeAttrGrant>,
    /// `autoApprovers`: the routes and the exit nodes a member may approve.
    pub auto_approvers: AutoApproverPolicy,
    /// `ssh`: the SSH rules, in the order written.
    pub ssh: Vec<Ssh>,
    /// `tests`: the ACL reachability assertions, in the order written.
    pub tests: Vec<PolicyTest>,
    /// `sshTests`: the SSH reachability assertions, in the order written.
    pub ssh_tests: Vec<SshPolicyTest>,
    /// `randomizeClientPort`: stamp every node with the capability.
    pub randomize_client_port: bool,
    /// `derpMap`: the custom DERP map, `None` when absent or `null`.
    pub derp_map: Option<DERPMap>,
    /// Whether the document held an `acls` member that was not `null`. An
    /// absent or null `acls` and an empty one are different policies: the
    /// original's `pol.ACLs == nil` decides whether a policy compiles to the
    /// allow-all default (`noRulesFilter`) or to no rules at all, and the
    /// capture `acl-n02` ("acl explicit empty acls list") is that difference.
    pub has_acls: bool,
    /// Whether the document held a `grants` member that was not `null`, the
    /// other half of the original's `pol.ACLs == nil && pol.Grants == nil`.
    pub has_grants: bool,
}

/// The policy fields the original reads.
const POLICY_FIELDS: &[&str] = &[
    "groups",
    "hosts",
    "tagowners",
    "acls",
    "grants",
    "nodeattrs",
    "autoapprovers",
    "ssh",
    "tests",
    "sshtests",
    "randomizeclientport",
    "derpmap",
];

/// A policy text as a [`Policy`]: `HuJSON`, then the same shapes the original
/// decodes, by [`decode_policy`] over the text's AST.
///
/// # Errors
///
/// [`Error`] when the text is not `HuJSON`, when a member is not one of the
/// policy's, or when a value does not have the shape its field requires; the
/// path is where the decode reached and the message the original's words.
pub fn decode(text: &[u8]) -> Result<Policy, Error> {
    decode::decode(text)
        .map(|policy| policy.unwrap_or_default())
        .map_err(decode::Refusal::legacy)
}

/// `isUser` (`types.go:1188`).
fn is_user(text: &str) -> bool {
    text.contains('@')
}

/// `isGroup`.
fn is_group(text: &str) -> bool {
    text.starts_with("group:")
}

/// `isTag`.
fn is_tag(text: &str) -> bool {
    text.starts_with("tag:")
}

/// `isAutoGroup`.
fn is_autogroup(text: &str) -> bool {
    text.starts_with("autogroup:")
}

/// `isHost`: not a user and no colon.
fn is_host(text: &str) -> bool {
    !is_user(text) && !text.contains(':')
}

/// `Prefix.parseString` (`types.go:827`): a prefix, or an address taken at its
/// whole width, read as the original reads one (`netip`): an IPv6 zone on an address
/// is dropped, as '+t+'Addr.Prefix'+t+' drops it, and refused in a prefix.
///
/// # Errors
///
/// The original'+chr(39)+'s words when the text is neither.
pub fn parse_prefix(text: &str) -> Result<Prefix, String> {
    parse_string_prefix(text)
}

/// ``strconv.Atoi``: an optional `+` or `-`, then one or more ASCII digits.
fn parse_go_atoi(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    let digits = match bytes.first() {
        Some(b'+' | b'-') => &bytes[1..],
        _ => bytes,
    };

    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }

    text.parse::<i64>().ok()
}

/// `time.ParseDuration` (`time/format.go:1634`), returning nanoseconds.
///
/// The original's arithmetic is kept exactly, including the overflow limits
/// and the two micro signs (U+00B5, U+03BC): a duration the original refuses
/// must not become a positive one here, and the negative edge `-1<<63` is
/// `i64::MIN`. The refusals are Go's, quoted as Go quotes them.
#[allow(clippy::too_many_lines)]
fn parse_go_duration(text: &str) -> Result<i64, String> {
    let quote = crate::policy::report::go_quote;
    let invalid = || format!("time: invalid duration {}", quote(text));

    let mut rest = text;
    let mut negative = false;

    if let Some(first) = rest.as_bytes().first()
        && (*first == b'-' || *first == b'+')
    {
        negative = *first == b'-';
        rest = &rest[1..];
    }

    if rest == "0" {
        return Ok(0);
    }

    if rest.is_empty() {
        return Err(invalid());
    }

    let mut total: u64 = 0;

    while !rest.is_empty() {
        let bytes = rest.as_bytes();

        // The next character must be [0-9.].
        if !(bytes[0] == b'.' || bytes[0].is_ascii_digit()) {
            return Err(invalid());
        }

        // Consume [0-9]* with `leadingInt`'s overflow checks.
        let mut value: u64 = 0;
        let mut index = 0;

        while index < bytes.len() && bytes[index].is_ascii_digit() {
            if value > (1_u64 << 63) / 10 {
                return Err(invalid());
            }

            value = value * 10 + u64::from(bytes[index] - b'0');

            if value > 1_u64 << 63 {
                return Err(invalid());
            }

            index += 1;
        }

        let had_pre = index > 0;

        // Consume (\.[0-9]*)?, `leadingFraction`'s saturating accumulation.
        let mut fraction: u64 = 0;
        let mut scale: f64 = 1.0;
        let mut had_post = false;

        if index < bytes.len() && bytes[index] == b'.' {
            index += 1;
            let start = index;
            let mut overflow = false;

            while index < bytes.len() && bytes[index].is_ascii_digit() {
                if overflow {
                    index += 1;

                    continue;
                }

                if fraction > ((1_u64 << 63) - 1) / 10 {
                    overflow = true;
                    index += 1;

                    continue;
                }

                let next = fraction * 10 + u64::from(bytes[index] - b'0');

                if next > 1_u64 << 63 {
                    overflow = true;
                    index += 1;

                    continue;
                }

                fraction = next;
                scale *= 10.0;
                index += 1;
            }

            had_post = index > start;
        }

        if !had_pre && !had_post {
            return Err(invalid());
        }

        // Consume the unit, up to the next `.` or digit.
        let unit_start = index;

        while index < bytes.len() && bytes[index] != b'.' && !bytes[index].is_ascii_digit() {
            index += 1;
        }

        if index == unit_start {
            return Err(format!("time: missing unit in duration {}", quote(text)));
        }

        let unit_text = &rest[unit_start..index];
        let unit: u64 = match unit_text {
            "ns" => 1,
            "us" | "\u{b5}s" | "\u{3bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3_600 * 1_000_000_000,
            _ => {
                return Err(format!(
                    "time: unknown unit {} in duration {}",
                    quote(unit_text),
                    quote(text)
                ));
            }
        };

        if value > (1_u64 << 63) / unit {
            return Err(invalid());
        }

        value *= unit;

        if fraction > 0 {
            #[allow(
                clippy::cast_precision_loss,
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss
            )]
            {
                value += (fraction as f64 * (unit as f64 / scale)) as u64;
            }

            if value > 1_u64 << 63 {
                return Err(invalid());
            }
        }

        total = total.wrapping_add(value);

        if total > 1_u64 << 63 {
            return Err(invalid());
        }

        rest = &rest[index..];
    }

    if negative {
        return Ok(total.cast_signed().wrapping_neg());
    }

    if total > (1_u64 << 63) - 1 {
        return Err(invalid());
    }

    i64::try_from(total).map_err(|_| invalid())
}

/// `parsePortRange` (`utils.go:80`).
fn parse_port_range(text: &str) -> Result<Vec<PortRange>, Error> {
    if text == "*" {
        return Ok(vec![PortRange::ANY]);
    }

    let mut ranges = Vec::new();

    for part in text.split(',') {
        if part.contains('-') {
            let parts: Vec<&str> = part.split('-').collect();

            if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
                return Err(Error::at("ports", "invalid port range format"));
            }

            let first = parse_port(parts[0])?;
            let last = parse_port(parts[1])?;
            if first > last {
                return Err(Error::at(
                    "ports",
                    "invalid port range: first port is greater than last port",
                ));
            }

            ranges.push(PortRange { first, last });
        } else {
            let port = parse_port(part)?;
            if port < 1 {
                return Err(Error::at(
                    "ports",
                    "first port must be >0, or use '*' for wildcard",
                ));
            }

            ranges.push(PortRange {
                first: port,
                last: port,
            });
        }
    }

    Ok(ranges)
}

/// `parsePort` (`utils.go:131`): `strconv.Atoi`, then 0-65535.
fn parse_port(text: &str) -> Result<u16, Error> {
    let number: i64 = text
        .parse()
        .map_err(|_| Error::at("ports", "invalid first integer"))?;

    if !(0..=65535).contains(&number) {
        return Err(Error::at("ports", "port number out of range"));
    }

    u16::try_from(number).map_err(|_| Error::at("ports", "port number out of range"))
}
