//! `Policy.validate()` (`types.go:2876`): the cross-field checks the original runs
//! after a decode and before any compile, each refusal a [`Failure`] in the
//! original's words, so [`report::explain`] places it and the older APIs print
//! it as they always have.
//!
//! In the original's order: ACLs, SSH rules, grants, the destination-port
//! budget, nodeAttrs, tagOwners, autoApprovers, the DERP map, then the shape
//! of every `tests` and `sshTests` entry, each block as one
//! [`Failure::TestsBlock`] around its entries. Every error is collected and
//! answered together, as Go's `multierr.New` does; an undefined host, tag or
//! group keeps its kind for the report ([`Failure::Undefined`]).
//!
//! [`report::explain`]: crate::policy::report::explain

use std::fmt;
use std::net::IpAddr;

use crate::policy::compile;
use crate::policy::ipset::IpRange;
use crate::policy::report::{Failure, go_duration, go_quote};
use crate::policy::types::{
    Alias, AliasWithPorts, AutoGroup, Owner, Policy, Prefix, Protocol, SshAction, SshCheckPeriod,
};

/// Which side of a rule names an undefined name, as `report.go`'s
/// `undefinedName` reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameKind {
    /// A host of `hosts`.
    Host,
    /// A tag of `tagOwners`.
    Tag,
    /// A group of `groups`.
    Group,
}

impl NameKind {
    /// The word `report.go`'s `undefinedName` gives the sentinel.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Tag => "tag",
            Self::Group => "group",
        }
    }
}

/// One refusal of `validate()` for the older APIs: the sentence as the
/// original prints it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    inner: Failure,
}

impl Error {
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

impl std::error::Error for Error {}

/// The limit `maxDstPorts` (`types.go:95`).
const MAX_DST_PORTS: i64 = 100_000;

/// The inclusive maximum `checkPeriod`, 168h in nanoseconds.
const MAX_CHECK_PERIOD_NS: i64 = 168 * 3_600_000_000_000;

/// `autogroupForSrc` (`types.go:2258`), as Go prints the slice.
const AUTOGROUPS_FOR_SRC: &str = "[autogroup:member autogroup:tagged autogroup:danger-all]";

/// `autogroupForDst` (`types.go:2259`).
const AUTOGROUPS_FOR_DST: &str =
    "[autogroup:internet autogroup:member autogroup:tagged autogroup:self]";

/// `autogroupForNodeAttrs` (`types.go:2262`).
const AUTOGROUPS_FOR_NODE_ATTRS: &str = "[autogroup:member autogroup:tagged]";

/// `tailscaleCapAllowlist` (`types.go:2507`).
const TAILSCALE_CAP_ALLOWLIST: &[&str] = &[
    "tailscale.com/cap/drive",
    "tailscale.com/cap/relay",
    "tailscale.com/cap/webui",
    "tailscale.com/cap/kubernetes",
    "tailscale.com/cap/tsidp",
    "tailscale.com/cap/secrets",
    "tailscale.com/cap/tailsql",
];

/// `Policy.validate()`, as the older APIs print it.
///
/// # Errors
///
/// Every inconsistency found, in the original's order of checking.
pub fn validate(policy: &Policy) -> Result<(), Vec<Error>> {
    let failures = validate_failures(policy);

    let Some(failure) = failures else {
        return Ok(());
    };

    let children = match failure {
        Failure::Multiple { children } => children,
        inner => vec![inner],
    };

    Err(children
        .into_iter()
        .map(|inner| Error { inner })
        .collect())
}

/// `Policy.validate()`: every refusal as one tree, or `None` when the
/// policy is consistent.
#[must_use]
pub fn validate_failures(policy: &Policy) -> Option<Failure> {
    let mut errors = Vec::new();
    let mut dst_ports: i64 = 0;

    validate_acls(policy, &mut errors, &mut dst_ports);
    validate_ssh(policy, &mut errors);
    validate_grants(policy, &mut errors, &mut dst_ports);

    if dst_ports > MAX_DST_PORTS {
        errors.push(Failure::plain(format!(
            "too many combinations of destination and port range: {dst_ports}, limit {MAX_DST_PORTS}"
        )));
    }

    validate_node_attrs(policy, &mut errors);
    validate_tag_owners(policy, &mut errors);
    validate_auto_approvers(policy, &mut errors);
    validate_derp_map(policy, &mut errors);

    if let Some(block) = validate_tests(policy) {
        errors.push(block);
    }

    if let Some(block) = validate_ssh_tests(policy) {
        errors.push(block);
    }

    Failure::multiple(errors)
}

/// `ErrHostNotDefined` wrapped: `host not defined in policy: %q`.
fn undefined_host(name: &str) -> Failure {
    Failure::undefined(
        NameKind::Host,
        name,
        format!("host not defined in policy: {}", go_quote(name)),
    )
}

/// `Groups.Contains`: `group not found: %q`.
fn undefined_group(name: &str) -> Failure {
    Failure::undefined(
        NameKind::Group,
        name,
        format!("group not found: {}", go_quote(name)),
    )
}

/// `validateAutogroupForSrc` (`types.go:2513`).
fn autogroup_for_src(group: &AutoGroup) -> Option<Failure> {
    match group.as_str() {
        "autogroup:internet" => Some(Failure::plain(
            "autogroup:internet can only be used in ACL destinations",
        )),
        "autogroup:self" => Some(Failure::plain(
            "\"autogroup:self\" not valid on the src side of a rule",
        )),
        "autogroup:member" | "autogroup:tagged" | "autogroup:danger-all" => None,
        name => Some(Failure::plain(format!(
            "autogroup not supported for ACL sources: {}, can be {AUTOGROUPS_FOR_SRC}",
            go_quote(name)
        ))),
    }
}

/// `validateAutogroupForDst` (`types.go:2538`).
fn autogroup_for_dst(group: &AutoGroup) -> Option<Failure> {
    match group.as_str() {
        "autogroup:danger-all" => {
            Some(Failure::plain("cannot use autogroup:danger-all as a dst"))
        }
        "autogroup:internet" | "autogroup:member" | "autogroup:tagged" | "autogroup:self" => None,
        name => Some(Failure::plain(format!(
            "autogroup not supported for ACL destinations: {}, can be {AUTOGROUPS_FOR_DST}",
            go_quote(name)
        ))),
    }
}

/// The source half of the ACL and grant loops. A tag is refused as
/// `src=tag not found`.
fn validate_source(policy: &Policy, source: &Alias, errors: &mut Vec<Failure>) {
    match source {
        Alias::Host(host) => {
            if !host_exists(policy, host.as_str()) {
                errors.push(undefined_host(host.as_str()));
            }
        }
        Alias::AutoGroup(group) => errors.extend(autogroup_for_src(group)),
        Alias::Group(group) => {
            if !group_exists(policy, group.as_str()) {
                errors.push(undefined_group(group.as_str()));
            }
        }
        Alias::Tag(tag) => {
            if !tag_exists(policy, tag.as_str()) {
                errors.push(Failure::undefined(
                    NameKind::Tag,
                    tag.as_str(),
                    format!("src=tag not found: {}", go_quote(tag.as_str())),
                ));
            }
        }
        Alias::Prefix(_) | Alias::User(_) | Alias::Wildcard => {}
    }
}

/// The destination half of the ACL loop: a tag is refused as
/// `dst=%q: tag not found: %q`.
fn validate_acl_destination(policy: &Policy, alias: &Alias, errors: &mut Vec<Failure>) {
    match alias {
        Alias::Host(host) => {
            if !host_exists(policy, host.as_str()) {
                errors.push(undefined_host(host.as_str()));
            }
        }
        Alias::AutoGroup(group) => errors.extend(autogroup_for_dst(group)),
        Alias::Group(group) => {
            if !group_exists(policy, group.as_str()) {
                errors.push(undefined_group(group.as_str()));
            }
        }
        Alias::Tag(tag) => {
            if !tag_exists(policy, tag.as_str()) {
                errors.push(Failure::undefined(
                    NameKind::Tag,
                    tag.as_str(),
                    format!(
                        "dst={}: tag not found: {}",
                        go_quote(tag.as_str()),
                        go_quote(tag.as_str())
                    ),
                ));
            }
        }
        Alias::Prefix(_) | Alias::User(_) | Alias::Wildcard => {}
    }
}

/// The destination half of the grant loop: a tag is refused as
/// `tag not found: %q`.
fn validate_grant_destination(policy: &Policy, alias: &Alias, errors: &mut Vec<Failure>) {
    match alias {
        Alias::Tag(tag) => {
            if !tag_exists(policy, tag.as_str()) {
                errors.push(Failure::undefined(
                    NameKind::Tag,
                    tag.as_str(),
                    format!("tag not found: {}", go_quote(tag.as_str())),
                ));
            }
        }
        _ => validate_acl_destination(policy, alias, errors),
    }
}

/// The ACL loop of `validate()`.
fn validate_acls(policy: &Policy, errors: &mut Vec<Failure>, dst_ports: &mut i64) {
    for acl in &policy.acls {
        for source in &acl.sources {
            validate_source(policy, source, errors);
        }

        for destination in &acl.destinations {
            let ports = i64::try_from(destination.ports.len()).unwrap_or(i64::MAX);
            *dst_ports = dst_ports
                .saturating_add(min_dst_prefixes(&destination.alias).saturating_mul(ports));

            validate_acl_destination(policy, &destination.alias, errors);
        }

        if let Some(message) = protocol_port_compatibility(&acl.protocol, &acl.destinations) {
            errors.push(Failure::plain(message));
        }

        if let Some(message) = acl_src_dst_combination(&acl.sources, &acl.destinations) {
            errors.push(Failure::plain(message));
        }
    }
}

/// The SSH loop of `validate()`: each error of a rule is wrapped
/// `[ssh] %w`, an undefined name included.
#[allow(clippy::too_many_lines)] // the original's rule, error for error
fn validate_ssh(policy: &Policy, errors: &mut Vec<Failure>) {
    for ssh in &policy.ssh {
        let mut rule: Vec<Failure> = Vec::new();

        macro_rules! push {
            ($message:expr) => {
                rule.push(Failure::plain($message))
            };
        }

        if ssh.action == SshAction::Unspecified {
            push!(String::from("action must be specified"));
        }

        if ssh.users.is_empty() {
            push!(String::from("users must be specified"));
        }

        for user in &ssh.users {
            if user.is_empty() || user == "*" {
                push!(format!("user {} is not valid", go_quote(user)));
            }
        }

        for env in &ssh.accept_env {
            if env.is_empty() {
                push!(String::from("acceptEnv values cannot be empty"));
            }
        }

        for source in &ssh.sources {
            match source {
                Alias::AutoGroup(group) => {
                    if !matches!(
                        group.as_str(),
                        "autogroup:member" | "autogroup:tagged"
                    ) {
                        push!(format!(
                            "{} is not allowed in src",
                            go_quote(group.as_str())
                        ));
                    }
                }
                Alias::Group(group) => {
                    if !group_exists(policy, group.as_str()) {
                        rule.push(undefined_group(group.as_str()));
                    }
                }
                Alias::Tag(tag) => {
                    if !tag_exists(policy, tag.as_str()) {
                        rule.push(Failure::undefined(
                            NameKind::Tag,
                            tag.as_str(),
                            format!("tag not found: {}", go_quote(tag.as_str())),
                        ));
                    }
                }
                Alias::Wildcard => push!(String::from("\"*\" is not allowed")),
                Alias::Prefix(prefix) => push!(format!(
                    "{}: IPs and CIDRs are not allowed",
                    go_quote(&compile::filter_ip(prefix).to_string())
                )),
                Alias::Host(host) => push!(format!(
                    "{}: hosts are not allowed",
                    go_quote(host.as_str())
                )),
                Alias::User(_) => {}
            }
        }

        if ssh.action == SshAction::Check
            && ssh.sources.iter().any(|source| match source {
                Alias::Tag(_) => true,
                Alias::AutoGroup(group) => group.as_str() == "autogroup:tagged",
                _ => false,
            })
        {
            push!(String::from(
                "\"check\" action does not support tags in src",
            ));
        }

        for destination in &ssh.destinations {
            match destination {
                Alias::AutoGroup(group) => {
                    if !matches!(group.as_str(), "autogroup:tagged" | "autogroup:self") {
                        push!(format!("invalid dst {}", go_quote(group.as_str())));
                    }
                }
                Alias::Tag(tag) => {
                    if !tag_exists(policy, tag.as_str()) {
                        rule.push(Failure::undefined(
                            NameKind::Tag,
                            tag.as_str(),
                            format!("tag not found: {}", go_quote(tag.as_str())),
                        ));
                    }
                }
                Alias::Group(_) => push!(String::from("groups are not allowed dst")),
                Alias::Wildcard => push!(String::from("invalid dst \"*\"")),
                Alias::Prefix(prefix) => push!(format!(
                    "invalid dst {}",
                    go_quote(&compile::filter_ip(prefix).to_string())
                )),
                Alias::Host(host) => push!(format!("invalid dst {}", go_quote(host.as_str()))),
                Alias::User(_) => {}
            }
        }

        if let Some(message) = ssh_src_dst_combination(policy, &ssh.sources, &ssh.destinations) {
            push!(message);
        }

        if let Some(period) = ssh.check_period {
            match (ssh.action, period) {
                (SshAction::Check, SshCheckPeriod::Always) => {}
                (SshAction::Check, SshCheckPeriod::Duration(duration)) => {
                    if duration < 0 {
                        push!(format!(
                            "checkPeriod {} must be a positive duration",
                            go_duration(duration)
                        ));
                    } else if duration > MAX_CHECK_PERIOD_NS {
                        push!(format!(
                            "checkPeriod {} is above the max (168h)",
                            go_duration(duration)
                        ));
                    }
                }
                (SshAction::Unspecified | SshAction::Accept, _) => push!(String::from(
                    "\"checkPeriod\" can only be specified for the \"check\" action",
                )),
            }
        }

        errors.extend(rule.into_iter().map(|failure| match failure {
            Failure::Plain { message } => Failure::plain(format!("[ssh] {message}")),
            Failure::Undefined {
                what,
                name,
                message,
            } => Failure::undefined(what, name, format!("[ssh] {message}")),
            other => other,
        }));
    }
}

/// `validateSSHSrcDstCombination` (`types.go:2644`).
fn ssh_src_dst_combination(
    policy: &Policy,
    sources: &[Alias],
    destinations: &[Alias],
) -> Option<String> {
    let mut src_tagged: Option<String> = None;
    let mut src_all_members = false;
    let mut src_users: Vec<String> = Vec::new();

    for source in sources {
        match source {
            Alias::User(username) => src_users.push(username.as_str().to_owned()),
            Alias::Group(group) => {
                if let Some((_, members)) = policy
                    .groups
                    .iter()
                    .find(|(name, _)| name.as_str() == group.as_str())
                {
                    src_users.extend(members.iter().map(|user| user.as_str().to_owned()));
                }
            }
            Alias::Tag(tag) => {
                if src_tagged.is_none() {
                    src_tagged = Some(tag.as_str().to_owned());
                }
            }
            Alias::AutoGroup(group) => {
                if group.as_str() == "autogroup:member" {
                    src_all_members = true;
                }

                if group.as_str() == "autogroup:tagged" && src_tagged.is_none() {
                    src_tagged = Some(String::from("autogroup:tagged"));
                }
            }
            _ => {}
        }
    }

    let unique_same_user = |username: &str| {
        let mut distinct: Vec<&str> = src_users.iter().map(String::as_str).collect();
        distinct.sort_unstable();
        distinct.dedup();

        distinct.len() == 1 && distinct[0] == username
    };

    for destination in destinations {
        match destination {
            Alias::User(username) => {
                if src_tagged.is_some()
                    || src_all_members
                    || !unique_same_user(username.as_str())
                {
                    return Some(String::from(
                        "users in dst are only allowed from the same user",
                    ));
                }
            }
            Alias::AutoGroup(group) if group.as_str() == "autogroup:self" => {
                if let Some(tagged) = &src_tagged {
                    return Some(format!(
                        "{} is not allowed in src for autogroup:self",
                        go_quote(tagged)
                    ));
                }
            }
            _ => {}
        }
    }

    None
}

/// The grants loop of `validate()`.
fn validate_grants(policy: &Policy, errors: &mut Vec<Failure>, dst_ports: &mut i64) {
    for grant in &policy.grants {
        let has_ip = !grant.internet_protocols.is_empty();
        let has_app = grant.app.as_ref().is_some_and(|app| !app.is_empty());

        if !has_ip && !has_app {
            errors.push(Failure::plain("ip and app can not both be empty"));
        }

        if let Some(app) = &grant.app {
            for cap_name in app.keys() {
                if let Some(message) = capability_name_error(cap_name) {
                    errors.push(Failure::plain(message));
                }
            }
        }

        if has_app
            && grant.destinations.iter().any(|destination| {
                matches!(
                    destination,
                    Alias::AutoGroup(group) if group.as_str() == "autogroup:internet"
                )
            })
        {
            errors.push(Failure::plain("cannot use app grants with autogroup:internet"));
        }

        if let Some(prefix) = grant.destinations.iter().find_map(|destination| match destination {
            Alias::Prefix(prefix) if prefix.bits() == 0 => Some(*prefix),
            _ => None,
        }) {
            errors.push(Failure::plain(format!(
                "dst {}: to allow all IP addresses, use \"*\" or \"autogroup:internet\"",
                go_quote(&prefix.to_text())
            )));
        }

        for source in &grant.sources {
            validate_source(policy, source, errors);
        }

        let mut dst_prefixes: i64 = 0;

        for destination in &grant.destinations {
            dst_prefixes = dst_prefixes.saturating_add(min_dst_prefixes(destination));

            validate_grant_destination(policy, destination, errors);
        }

        for entry in &grant.internet_protocols {
            let port_ranges = i64::try_from(entry.ports.len()).unwrap_or(i64::MAX);
            *dst_ports = dst_ports.saturating_add(dst_prefixes.saturating_mul(port_ranges));
        }

        // "tag %q not found", the wording of Tailscale SaaS.
        for via_tag in &grant.via {
            if !tag_exists(policy, via_tag.as_str()) {
                errors.push(Failure::plain(format!(
                    "tag {} not found",
                    go_quote(via_tag.as_str())
                )));
            }
        }

        if !grant.via.is_empty()
            && let Some(message) = via_destinations_error(policy, &grant.destinations)
        {
            errors.push(Failure::plain(message));
        }

        if let Some(message) = grant_src_dst_combination(&grant.sources, &grant.destinations) {
            errors.push(Failure::plain(message));
        }
    }
}

/// `validateCapabilityName` (`types.go:2745`).
fn capability_name_error(name: &str) -> Option<String> {
    if name.contains("://") {
        return Some(String::from(
            "capability name must have the form {domain}/{path}",
        ));
    }

    if name.starts_with("tailscale.com/") && !TAILSCALE_CAP_ALLOWLIST.contains(&name) {
        return Some(String::from(
            "capability name must not be in the tailscale.com domain",
        ));
    }

    None
}

/// `validateViaDestinations` (`types.go:2785`).
fn via_destinations_error(policy: &Policy, destinations: &[Alias]) -> Option<String> {
    let via_range = Prefix::from_parts(
        "fd7a:115c:a1e0:b1a::".parse().expect("a literal address"),
        64,
    );
    let cgnat = Prefix::from_parts("100.64.0.0".parse().expect("a literal address"), 10);
    let ula = Prefix::from_parts("fd7a:115c:a1e0::".parse().expect("a literal address"), 48);

    for destination in destinations {
        let prefix = match destination {
            Alias::Prefix(prefix) => *prefix,
            // A missing host is already an error from the destination loop;
            // the original's `hosts[*d]` zero prefix is skipped.
            Alias::Host(host) => {
                match policy
                    .hosts
                    .iter()
                    .rev()
                    .find(|(name, _)| name.as_str() == host.as_str())
                {
                    Some((_, prefix)) => *prefix,
                    None => continue,
                }
            }
            Alias::AutoGroup(group) => {
                if group.as_str() == "autogroup:internet" {
                    continue;
                }

                return Some(String::from("cannot use via with non-IP dsts"));
            }
            _ => return Some(String::from("cannot use via with non-IP dsts")),
        };

        if prefix_contains_address(via_range, prefix.address()) && prefix.bits() >= 64 {
            continue;
        }

        if prefix_overlaps(prefix, cgnat) || prefix_overlaps(prefix, ula) {
            return Some(String::from("cannot use via with tailscale IPs"));
        }
    }

    None
}

/// `validateACLSrcDstCombination` (`types.go:2700`).
fn acl_src_dst_combination(
    sources: &[Alias],
    destinations: &[AliasWithPorts],
) -> Option<&'static str> {
    let has_self = destinations.iter().any(|destination| {
        matches!(
            &destination.alias,
            Alias::AutoGroup(group) if group.as_str() == "autogroup:self"
        )
    });

    if !has_self {
        return None;
    }

    for source in sources {
        let allowed = match source {
            Alias::User(_) | Alias::Group(_) | Alias::Wildcard => true,
            Alias::AutoGroup(group) => group.as_str() == "autogroup:member",
            Alias::Tag(_) | Alias::Host(_) | Alias::Prefix(_) => false,
        };

        if !allowed {
            return Some(
                "autogroup:self can only be used with users, groups, or supported autogroups",
            );
        }
    }

    None
}

/// `validateGrantSrcDstCombination` (`types.go:2823`): a wildcard is not a
/// source either, unlike an ACL.
fn grant_src_dst_combination(sources: &[Alias], destinations: &[Alias]) -> Option<&'static str> {
    let has_self = destinations.iter().any(|destination| {
        matches!(
            destination,
            Alias::AutoGroup(group) if group.as_str() == "autogroup:self"
        )
    });

    if !has_self {
        return None;
    }

    for source in sources {
        let allowed = match source {
            Alias::User(_) | Alias::Group(_) => true,
            Alias::AutoGroup(group) => group.as_str() == "autogroup:member",
            Alias::Tag(_) | Alias::Host(_) | Alias::Prefix(_) | Alias::Wildcard => false,
        };

        if !allowed {
            return Some(
                "autogroup:self can only be used with users, groups, or supported autogroups",
            );
        }
    }

    None
}

/// The nodeAttrs loop of `validate()`.
fn validate_node_attrs(policy: &Policy, errors: &mut Vec<Failure>) {
    for grant in &policy.node_attrs {
        for target in &grant.targets {
            match target {
                Alias::Host(host) => {
                    if !host_exists(policy, host.as_str()) {
                        errors.push(undefined_host(host.as_str()));
                    }
                }
                Alias::AutoGroup(group) => {
                    if !matches!(group.as_str(), "autogroup:member" | "autogroup:tagged") {
                        errors.push(Failure::plain(format!(
                            "nodeAttrs target does not support this autogroup: {}, can be {AUTOGROUPS_FOR_NODE_ATTRS}",
                            go_quote(group.as_str())
                        )));
                    }
                }
                Alias::Group(group) => {
                    if !group_exists(policy, group.as_str()) {
                        errors.push(undefined_group(group.as_str()));
                    }
                }
                Alias::Tag(tag) => {
                    if !tag_exists(policy, tag.as_str()) {
                        errors.push(Failure::undefined(
                            NameKind::Tag,
                            tag.as_str(),
                            format!("tag not found: {}", go_quote(tag.as_str())),
                        ));
                    }
                }
                Alias::User(_) | Alias::Prefix(_) | Alias::Wildcard => {}
            }
        }

        for attr in &grant.attrs {
            if attr == "funnel" {
                errors.push(Failure::plain(
                    "nodeAttrs uses a feature headscale does not yet support: \"funnel\" tracked in https://github.com/juanfont/headscale/issues/2527",
                ));
            }
        }

        if !grant.ip_pool.is_empty() {
            errors.push(Failure::plain(
                "nodeAttrs ipPool requires the IP allocator (https://github.com/juanfont/headscale/issues/2912)",
            ));
        }

        for prefix in &grant.ip_pool {
            if let Some(message) = node_attr_ip_pool_error(*prefix) {
                errors.push(Failure::plain(message));
            }
        }
    }
}

/// `validateNodeAttrIPPool` (`types.go:2588`); the zero prefix prints
/// `invalid Prefix`, as `netip.Prefix.String` does.
fn node_attr_ip_pool_error(prefix: Option<Prefix>) -> Option<String> {
    let cgnat = Prefix::from_parts("100.64.0.0".parse().expect("a literal address"), 10);
    let reserved = [
        Prefix::from_parts("100.100.100.0".parse().expect("a literal address"), 24),
        Prefix::from_parts("100.115.92.0".parse().expect("a literal address"), 23),
    ];

    let text = prefix.map_or_else(|| String::from("invalid Prefix"), |p| p.to_text());
    let Some(prefix) = prefix else {
        return Some(format!(
            "nodeAttrs ipPool must be within 100.64.0.0/10: {}",
            go_quote(&text)
        ));
    };

    let masked = prefix.masked();

    if masked.bits() < cgnat.bits() || !prefix_contains_address(cgnat, masked.address()) {
        return Some(format!(
            "nodeAttrs ipPool must be within 100.64.0.0/10: {}",
            go_quote(&text)
        ));
    }

    for range in reserved {
        if prefix_overlaps(masked, range) {
            return Some(format!(
                "nodeAttrs ipPool must not overlap reserved Tailscale ranges: {} overlaps {}",
                go_quote(&text),
                go_quote(&range.to_text())
            ));
        }
    }

    None
}

/// The tag-owner loop of `validate()`.
fn validate_tag_owners(policy: &Policy, errors: &mut Vec<Failure>) {
    for (tag, owners) in &policy.tag_owners {
        for owner in owners {
            match owner {
                Owner::Group(group) => {
                    if !group_exists(policy, group.as_str()) {
                        errors.push(undefined_group(group.as_str()));
                    }
                }
                Owner::Tag(owner_tag) => {
                    if !tag_exists(policy, owner_tag.as_str()) {
                        errors.push(Failure::plain(format!(
                            "tagOwners[{}]: {}: does not exist",
                            go_quote(tag.as_str()),
                            go_quote(owner_tag.as_str())
                        )));
                    }
                }
                Owner::User(username) => {
                    if username.as_str().starts_with("user:*@") {
                        errors.push(Failure::plain(format!(
                            "tagOwners[{}]: {}: only tag:name, group:name, role autogroups, or user@domain are allowed",
                            go_quote(tag.as_str()),
                            go_quote(username.as_str())
                        )));
                    }
                }
                Owner::AutoGroup(_) => {}
            }
        }
    }
}

/// The auto-approver loops of `validate()`.
fn validate_auto_approvers(policy: &Policy, errors: &mut Vec<Failure>) {
    for (prefix, approvers) in &policy.auto_approvers.routes {
        // The zero prefix is its own masked form, as the original reads it.
        if let Some(prefix) = prefix
            && prefix.masked() != *prefix
        {
            errors.push(Failure::plain(format!(
                "autoApprovers.routes[{}]: has non-address bits set; expected {}",
                go_quote(&prefix.to_text()),
                prefix.masked().to_text()
            )));
        }

        for approver in approvers {
            match approver {
                Owner::Group(group) => {
                    if !group_exists(policy, group.as_str()) {
                        errors.push(undefined_group(group.as_str()));
                    }
                }
                Owner::Tag(tag) => {
                    if !tag_exists(policy, tag.as_str()) {
                        errors.push(Failure::undefined(
                            NameKind::Tag,
                            tag.as_str(),
                            format!("tag not found: {}", go_quote(tag.as_str())),
                        ));
                    }
                }
                Owner::User(_) | Owner::AutoGroup(_) => {}
            }
        }
    }

    for approver in &policy.auto_approvers.exit_node {
        match approver {
            Owner::Group(group) => {
                if !group_exists(policy, group.as_str()) {
                    errors.push(undefined_group(group.as_str()));
                }
            }
            Owner::Tag(tag) => {
                if !tag_exists(policy, tag.as_str()) {
                    errors.push(Failure::undefined(
                        NameKind::Tag,
                        tag.as_str(),
                        format!("tag not found: {}", go_quote(tag.as_str())),
                    ));
                }
            }
            Owner::User(_) | Owner::AutoGroup(_) => {}
        }
    }
}

/// `validateDERPMap` (`types.go:3921`): the regions by ID, each through
/// `derp.ValidateRegion`, then off Tailscale's own servers.
fn validate_derp_map(policy: &Policy, errors: &mut Vec<Failure>) {
    let Some(map) = &policy.derp_map else {
        return;
    };

    let mut custom = 0_usize;

    if let Some(regions) = &map.regions {
        let mut entries: Vec<(i64, &Option<tailcfg_rs::DERPRegion>)> = regions
            .iter()
            .map(|(key, region)| (key.parse::<i64>().unwrap_or(0), region))
            .collect();
        entries.sort_by_key(|(id, _)| *id);

        for (id, region) in entries {
            let Some(region) = region else {
                continue;
            };

            custom += 1;

            if !(900..=999).contains(&id) {
                errors.push(Failure::plain(format!(
                    "invalid region ID {id}; must be in range [900,999]"
                )));

                continue;
            }

            if region.region_id.0 != id {
                errors.push(Failure::plain(format!(
                    "custom DERP Region {id} has RegionID {} that doesn't match its key",
                    region.region_id.0
                )));
            }

            if region.nodes.as_ref().is_none_or(Vec::is_empty) {
                errors.push(Failure::plain(format!(
                    "must specify at least one node in DERP Region {id}"
                )));
            }

            if let Some(nodes) = &region.nodes {
                for node in nodes {
                    let Some(node) = node else {
                        errors.push(Failure::plain(format!(
                            "null node in DERP Region {id}"
                        )));

                        continue;
                    };

                    if node.region_id.0 != id {
                        errors.push(Failure::plain(format!(
                            "custom DERP Region {id} has node {} with RegionID {} that doesn't match its region",
                            go_quote(&node.name),
                            node.region_id.0
                        )));
                    }
                }
            }

            for node in region.nodes.as_ref().into_iter().flatten() {
                let Some(node) = node else {
                    continue;
                };

                for name in [&node.host_name, &node.cert_name] {
                    if name == "tailscale.com" || name.ends_with(".tailscale.com") {
                        errors.push(Failure::plain(format!(
                            "custom DERP Region {id} cannot use Tailscale hostname or subdomain {}",
                            go_quote(name)
                        )));

                        break;
                    }
                }
            }
        }
    }

    if map.omit_default_regions && custom == 0 {
        errors.push(Failure::plain(
            "OmitDefaultRegions specified but no custom DERP regions specified",
        ));
    }
}

/// `validateTests` (`types.go:3987`): the shape of every `tests` entry,
/// as one sentinel around its entries.
fn validate_tests(policy: &Policy) -> Option<Failure> {
    let mut entries = Vec::new();

    for (index, test) in policy.tests.iter().enumerate() {
        if test.accept.is_empty() && test.deny.is_empty() {
            entries.push(Failure::test_entry(
                "tests",
                index,
                "",
                Failure::plain("test entry must have at least one of \"accept\" or \"deny\""),
            ));
        }

        if !matches!(test.proto.as_str(), "" | "tcp" | "udp" | "sctp") {
            entries.push(Failure::test_entry(
                "tests",
                index,
                "",
                Failure::plain(format!(
                    "test protocol must be tcp, udp, sctp, or empty: {}",
                    go_quote(test.proto.as_str())
                )),
            ));
        }

        for dst in &test.accept {
            if let Err(message) = validate_test_destination(policy, dst) {
                entries.push(Failure::test_entry(
                    "tests",
                    index,
                    format!("accept {}", go_quote(dst)),
                    Failure::plain(message),
                ));
            }
        }

        for dst in &test.deny {
            if let Err(message) = validate_test_destination(policy, dst) {
                entries.push(Failure::test_entry(
                    "tests",
                    index,
                    format!("deny {}", go_quote(dst)),
                    Failure::plain(message),
                ));
            }
        }
    }

    Failure::multiple(entries).map(|inner| Failure::tests_block("tests", inner))
}

/// `validateTestDestination` (`types.go:4048`): one connection attempt to
/// one host on one port.
fn validate_test_destination(policy: &Policy, dst: &str) -> Result<(), String> {
    let awp = crate::policy::types::parse_alias_with_ports(dst)?;

    if matches!(&awp.alias, Alias::AutoGroup(group) if group.as_str() == "autogroup:internet") {
        return Err(String::from(
            "autogroup:internet not valid as a test destination",
        ));
    }

    if awp.ports.len() != 1 || awp.ports[0].first != awp.ports[0].last {
        return Err(String::from("test destination port must be a single port"));
    }

    if matches!(&awp.alias, Alias::Prefix(_)) && dst.contains('/') {
        return Err(String::from(
            "test destination must be a single host, not a CIDR range",
        ));
    }

    if let Alias::Host(host) = &awp.alias
        && let Some((_, prefix)) = policy
            .hosts
            .iter()
            .rev()
            .find(|(name, _)| name.as_str() == host.as_str())
        && prefix.bits() < prefix_width(prefix.address())
    {
        return Err(String::from(
            "test destination must be a single host, not a CIDR range",
        ));
    }

    Ok(())
}

/// `validateSSHTests` (`types.go:4082`): the shape of every `sshTests`
/// entry, as one sentinel around its entries.
fn validate_ssh_tests(policy: &Policy) -> Option<Failure> {
    let mut entries = Vec::new();

    for (index, test) in policy.ssh_tests.iter().enumerate() {
        match &test.src {
            None => entries.push(Failure::test_entry(
                "sshTests",
                index,
                "",
                Failure::plain("SSH tests entry must have a non-empty src"),
            )),
            Some(alias) if is_address_range(policy, alias) => {
                entries.push(Failure::test_entry(
                    "sshTests",
                    index,
                    "",
                    Failure::plain(format!(
                        "SSH tests src contains disallowed element {}",
                        go_quote(&alias.to_string())
                    )),
                ));
            }
            Some(_) => {}
        }

        if test.dst.is_empty() {
            entries.push(Failure::test_entry(
                "sshTests",
                index,
                "",
                Failure::plain("SSH tests entry must have at least one dst"),
            ));
        }

        for dst in &test.dst {
            if let Err(message) = validate_ssh_test_destination(policy, dst) {
                entries.push(Failure::test_entry(
                    "sshTests",
                    index,
                    "",
                    Failure::plain(message),
                ));
            }
        }
    }

    Failure::multiple(entries).map(|inner| Failure::tests_block("sshTests", inner))
}

/// `validateSSHTestDestination` (`types.go:4154`).
fn validate_ssh_test_destination(policy: &Policy, alias: &Alias) -> Result<(), String> {
    let dst = alias.to_string();

    if is_address_range(policy, alias) {
        return Err(format!(
            "SSH tests dst contains disallowed element {}",
            go_quote(&dst)
        ));
    }

    match alias {
        Alias::AutoGroup(group)
            if matches!(group.as_str(), "autogroup:internet" | "autogroup:member") =>
        {
            Err(format!(
                "SSH tests dst contains disallowed element {}",
                go_quote(&dst)
            ))
        }
        Alias::Tag(tag) if !tag_exists(policy, tag.as_str()) => Err(format!(
            "SSH tests dst contains unknown tag {}",
            go_quote(tag.as_str())
        )),
        _ => Ok(()),
    }
}

/// `isAddressRange` (`types.go:4120`): a CIDR, or a `hosts` entry holding
/// one, that names more than one address. A bare IP parses as a width-of-family
/// prefix and names one.
pub(crate) fn is_address_range(policy: &Policy, alias: &Alias) -> bool {
    let prefix = match alias {
        Alias::Prefix(prefix) => *prefix,
        Alias::Host(host) => {
            let Some((_, prefix)) = policy
                .hosts
                .iter()
                .rev()
                .find(|(name, _)| name.as_str() == host.as_str())
            else {
                return false;
            };

            *prefix
        }
        _ => return false,
    };

    prefix.bits() < prefix_width(prefix.address())
}

/// The width of an address's family in bits.
fn prefix_width(address: IpAddr) -> u8 {
    if address.is_ipv4() { 32 } else { 128 }
}

fn host_exists(policy: &Policy, host: &str) -> bool {
    policy.hosts.iter().any(|(name, _)| name.as_str() == host)
}

fn group_exists(policy: &Policy, group: &str) -> bool {
    policy.groups.iter().any(|(name, _)| name.as_str() == group)
}

fn tag_exists(policy: &Policy, tag: &str) -> bool {
    policy
        .tag_owners
        .iter()
        .any(|(name, _)| name.as_str() == tag)
}

/// `validateProtocolPortCompatibility` (`types.go:3886`): only TCP, UDP,
/// SCTP and the absent protocol may name specific ports.
fn protocol_port_compatibility(
    protocol: &Protocol,
    destinations: &[AliasWithPorts],
) -> Option<String> {
    if matches!(protocol.as_str(), "" | "tcp" | "udp" | "sctp") {
        return None;
    }

    for destination in destinations {
        for port in &destination.ports {
            if port.first != 0 || port.last != 65535 {
                return Some(format!(
                    "protocol does not support specific ports: {}, only \"*\" is allowed",
                    go_quote(protocol.as_str())
                ));
            }
        }
    }

    None
}

/// `minDstPrefixes` (`types.go:2862`): how many destination prefixes one
/// destination counts toward the limit, known without users or nodes.
fn min_dst_prefixes(alias: &Alias) -> i64 {
    match alias {
        Alias::AutoGroup(group) if group.as_str() == "autogroup:internet" => {
            compile::internet_span_count()
        }
        _ => 1,
    }
}

/// `netip.Prefix.Overlaps`: same family, and the two masked ranges share an
/// address.
fn prefix_overlaps(a: Prefix, b: Prefix) -> bool {
    if a.address().is_ipv4() != b.address().is_ipv4() {
        return false;
    }

    IpRange::of_prefix(a.address(), a.bits()).overlaps(&IpRange::of_prefix(b.address(), b.bits()))
}

/// `netip.Prefix.Contains(address)`.
fn prefix_contains_address(prefix: Prefix, address: IpAddr) -> bool {
    if prefix.address().is_ipv4() != address.is_ipv4() {
        return false;
    }

    IpRange::of_prefix(prefix.address(), prefix.bits()).contains(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internet_counts_seven_spans_toward_the_port_limit() {
        // `minDstPrefixes` multiplies one `autogroup:internet` destination's
        // port ranges by `len(internetStrings())`.
        assert_eq!(compile::internet_span_count(), 7);
    }
}
