//! The matcher layer: `hscontrol/policy/matcher` over compiled filter rules.
//!
//! A [`Match`] is one rule reduced to what peer and route decisions ask of it:
//! a source address set, the union of the rule's port and capability
//! destinations, the same sets' sorted ranges, and whether the port or
//! capability destinations reach [`crate::policy::ipset::the_internet`].
//!
//! # What is kept apart
//!
//! The two internet flags are separate because only port destinations carry
//! traffic to an exit node: `DestsIsTheInternet` (`internet`) lets clients
//! select exit nodes for that traffic, while `CapDestsIsTheInternet`
//! (`capInternet`) is carried by a capability rule and does not by itself. A
//! capability destination on a public address is in `DestsContainsIP` but does
//! not select an exit node.
//!
//! # What is dropped
//!
//! A rule string [`crate::policy::ipset::parse_ip_set`] cannot parse is
//! silently dropped from the set (fail-open narrowing): the match is narrower
//! than the text described, never wider.

use std::fmt::Write as _;
use std::net::IpAddr;

use crate::policy::compile::FilterRule;
use crate::policy::ipset::{IpRange, IpSet, IpSetBuilder, has_internet_destination, parse_ip_set};
use crate::policy::types::Prefix;

/// One compiled rule as the matcher layer reads it, `matcher.Match`.
#[derive(Clone, Debug)]
pub struct Match {
    srcs: IpSet,
    dests: IpSet,

    src_ranges: Vec<IpRange>,
    dest_ranges: Vec<IpRange>,

    internet: bool,
    cap_internet: bool,
}

impl Match {
    /// `newMatch` (`matcher.go:27`): union the port and capability
    /// destinations into one set, keeping the two internet flags apart.
    fn new(srcs: IpSet, ports: &IpSet, caps: &IpSet) -> Self {
        let mut builder = IpSetBuilder::new();
        builder.add_set(ports);
        builder.add_set(caps);

        let dests = builder.build();
        let src_ranges = srcs.ranges().to_vec();
        let dest_ranges = dests.ranges().to_vec();
        let internet = has_internet_destination(ports);
        let cap_internet = has_internet_destination(caps);

        Self {
            srcs,
            dests,
            src_ranges,
            dest_ranges,
            internet,
            cap_internet,
        }
    }

    /// `Match.DebugString` (`matcher.go:44`): the source and destination
    /// prefixes, one per line, in the original's exact layout.
    #[must_use]
    pub fn debug_string(&self) -> String {
        let mut out = String::from("Match:\n  Sources:\n");

        for (address, bits) in self.srcs.prefixes() {
            let _ = writeln!(out, "    {address}/{bits}");
        }

        out.push_str("  Destinations:\n");

        for (address, bits) in self.dests.prefixes() {
            let _ = writeln!(out, "    {address}/{bits}");
        }

        out
    }

    /// `Match.SrcsContainsIPs`: any of the addresses is one of the sources.
    #[must_use]
    pub fn srcs_contains_ips(&self, ips: &[IpAddr]) -> bool {
        ips.iter().any(|address| self.srcs.contains(*address))
    }

    /// `Match.DestsContainsIP`: any of the addresses is one of the
    /// destinations (port or capability).
    #[must_use]
    pub fn dests_contains_ip(&self, ips: &[IpAddr]) -> bool {
        ips.iter().any(|address| self.dests.contains(*address))
    }

    /// `Match.SrcsOverlapsPrefixes`: any of the prefixes shares an address
    /// with the sources.
    #[must_use]
    pub fn srcs_overlaps_prefixes(&self, prefixes: &[Prefix]) -> bool {
        prefixes.iter().any(|prefix| {
            overlaps(
                &self.src_ranges,
                IpRange::of_prefix(prefix.address(), prefix.bits()),
            )
        })
    }

    /// `Match.DestsOverlapsPrefixes`.
    #[must_use]
    pub fn dests_overlaps_prefixes(&self, prefixes: &[Prefix]) -> bool {
        prefixes.iter().any(|prefix| {
            overlaps(
                &self.dest_ranges,
                IpRange::of_prefix(prefix.address(), prefix.bits()),
            )
        })
    }

    /// `Match.SrcsOverlapsRanges`: whether the sources overlap sorted,
    /// disjoint ranges.
    #[must_use]
    pub fn srcs_overlaps_ranges(&self, ranges: &[IpRange]) -> bool {
        ranges_overlap(&self.src_ranges, ranges)
    }

    /// `Match.DestsOverlapsRanges`.
    #[must_use]
    pub fn dests_overlaps_ranges(&self, ranges: &[IpRange]) -> bool {
        ranges_overlap(&self.dest_ranges, ranges)
    }

    /// `Match.DestsIsTheInternet`: whether any port destination is in
    /// `util.TheInternet`.
    #[must_use]
    pub fn dests_is_the_internet(&self) -> bool {
        self.internet
    }

    /// `Match.CapDestsIsTheInternet`: whether any capability destination is
    /// in `util.TheInternet`.
    #[must_use]
    pub fn cap_dests_is_the_internet(&self) -> bool {
        self.cap_internet
    }
}

/// `MatchesFromFilterRules` (`matcher.go:63`): one match per rule, in order.
#[must_use]
pub fn matches_from_filter_rules(rules: &[FilterRule]) -> Vec<Match> {
    rules.iter().map(match_from_filter_rule).collect()
}

/// `MatchFromFilterRule` (`matcher.go:79`): the destinations are the union of
/// `DstPorts[].IP` and `CapGrant[].Dsts`, so a capability-only rule still
/// surfaces its targets to peer visibility.
#[must_use]
pub fn match_from_filter_rule(rule: &FilterRule) -> Match {
    match_from_filter_rule_srcs(rule, &build_ip_set(&rule.src_ips))
}

/// `MatchFromFilterRuleSrcs` (`matcher.go:86`): the same match with the
/// rule's sources already parsed — a via grant shares one parsed source set
/// across the rules it compiles per router.
#[must_use]
pub fn match_from_filter_rule_srcs(rule: &FilterRule, srcs: &IpSet) -> Match {
    let mut ports = IpSetBuilder::new();

    for destination in &rule.dst_ports {
        if let Ok(set) = parse_ip_set(&destination.ip, None) {
            ports.add_set(&set);
        }
    }

    let mut caps = IpSetBuilder::new();

    for cap_grant in &rule.cap_grant {
        for prefix in &cap_grant.dsts {
            caps.add_prefix(prefix.address(), prefix.bits());
        }
    }

    Match::new(srcs.clone(), &ports.build(), &caps.build())
}

/// `ParseSrcs` (`matcher.go:107`): parse `SrcIPs` as
/// [`match_from_filter_rule`] does.
#[must_use]
pub fn parse_srcs(src_ips: &[String]) -> IpSet {
    build_ip_set(src_ips)
}

/// `buildIPSet` (`matcher.go:115`): parse each string and union the results.
/// Unparseable entries are silently dropped (fail-open): narrower, never
/// wider.
fn build_ip_set(addrs: &[String]) -> IpSet {
    let mut builder = IpSetBuilder::new();

    for address in addrs {
        if let Ok(set) = parse_ip_set(address, None) {
            builder.add_set(&set);
        }
    }

    builder.build()
}

/// `rangesOverlap` (`matcher.go:158`): walk the shorter range list and binary
/// search the longer one for each range.
fn ranges_overlap(a: &[IpRange], b: &[IpRange]) -> bool {
    let (shorter, longer) = if a.len() > b.len() { (b, a) } else { (a, b) };

    shorter.iter().any(|range| overlaps(longer, *range))
}

/// `overlaps` (`matcher.go:168`): the ranges are sorted and disjoint, so the
/// first range ending at or after `range.from()` is the only candidate.
fn overlaps(ranges: &[IpRange], range: IpRange) -> bool {
    let index = ranges.partition_point(|candidate| candidate.to() < range.from());

    ranges
        .get(index)
        .is_some_and(|candidate| candidate.overlaps(&range))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::compile::{CapGrant, NetPortRange};
    use crate::policy::types::{PeerCapMap, PortRange, parse_prefix};

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("a literal address")
    }

    fn prefixes(texts: &[&str]) -> Vec<Prefix> {
        texts
            .iter()
            .map(|text| parse_prefix(text).expect("a prefix"))
            .collect()
    }

    fn strings(texts: &[&str]) -> Vec<String> {
        texts.iter().map(|text| (*text).to_owned()).collect()
    }

    /// `MatchFromStrings` from the original's `export_test.go`: raw source and
    /// destination strings, with unparseable entries dropped.
    fn match_from_strings(sources: &[String], destinations: &[String]) -> Match {
        Match::new(
            build_ip_set(sources),
            &build_ip_set(destinations),
            &IpSet::empty(),
        )
    }

    type StringCase<'a> = (&'a [&'a str], &'a [&'a str], &'a str, &'a str, bool, bool);

    #[test]
    fn a_match_reads_sources_and_destinations_from_strings() {
        let cases: &[StringCase<'_>] = &[
            (
                &["10.0.0.0/8"],
                &["192.168.1.0/24"],
                "10.1.2.3",
                "192.168.1.100",
                true,
                true,
            ),
            (
                &["10.0.0.0/8"],
                &["192.168.1.0/24"],
                "172.16.0.1",
                "10.0.0.1",
                false,
                false,
            ),
            (&["*"], &["*"], "8.8.8.8", "1.1.1.1", true, true),
            (
                &["*"],
                &["*"],
                "2001:db8::1",
                "fd7a:115c:a1e0::1",
                true,
                true,
            ),
            (
                &["100.64.0.1"],
                &["10.0.0.0/8"],
                "100.64.0.1",
                "10.33.0.1",
                true,
                true,
            ),
            (
                &["100.64.0.1"],
                &["10.0.0.0/8"],
                "100.64.0.2",
                "10.33.0.1",
                false,
                true,
            ),
            (
                &["10.0.0.0/8", "172.16.0.0/12"],
                &["192.168.0.0/16", "100.64.0.0/10"],
                "172.20.0.1",
                "100.100.0.1",
                true,
                true,
            ),
            (
                &["fd7a:115c:a1e0::/48"],
                &["2001:db8::/32"],
                "fd7a:115c:a1e0::1",
                "2001:db8::1",
                true,
                true,
            ),
            (&[], &[], "10.0.0.1", "10.0.0.1", false, false),
        ];

        for (sources, destinations, source_query, destination_query, source_in, destination_in) in
            cases
        {
            let matcher = match_from_strings(&strings(sources), &strings(destinations));

            assert_eq!(
                matcher.srcs_contains_ips(&[ip(source_query)]),
                *source_in,
                "SrcsContainsIPs({source_query})"
            );
            assert_eq!(
                matcher.dests_contains_ip(&[ip(destination_query)]),
                *destination_in,
                "DestsContainsIP({destination_query})"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)] // the table is the original's, one case per line
    fn a_filter_rule_unions_port_and_capability_destinations() {
        let relay = String::from("tailscale.com/cap/relay");
        let relay_target = String::from("tailscale.com/cap/relay-target");
        let mut relay_map = PeerCapMap::new();
        relay_map.insert(relay, None);
        let mut target_map = PeerCapMap::new();
        target_map.insert(relay_target, None);

        let port = |text: &str| NetPortRange {
            ip: String::from(text),
            ports: PortRange::ANY,
        };
        let cap = |prefix: &str, cap_map: PeerCapMap| CapGrant {
            dsts: prefixes(&[prefix]),
            cap_map,
        };

        let cases: Vec<(FilterRule, &str, &str, bool, bool)> = vec![
            (
                FilterRule {
                    src_ips: strings(&["100.64.0.1", "fd7a:115c:a1e0::1"]),
                    dst_ports: vec![port("10.33.0.0/16")],
                    ..FilterRule::default()
                },
                "100.64.0.1",
                "10.33.0.50",
                true,
                true,
            ),
            (
                FilterRule {
                    src_ips: strings(&["10.0.0.0/8"]),
                    dst_ports: vec![port("*")],
                    ..FilterRule::default()
                },
                "10.1.1.1",
                "8.8.8.8",
                true,
                true,
            ),
            (
                FilterRule {
                    src_ips: strings(&["100.64.0.1"]),
                    dst_ports: vec![port("10.33.0.0/16"), port("192.168.1.0/24")],
                    ..FilterRule::default()
                },
                "100.64.0.1",
                "192.168.1.50",
                true,
                true,
            ),
            (
                FilterRule {
                    src_ips: strings(&["100.64.0.1"]),
                    ..FilterRule::default()
                },
                "100.64.0.1",
                "10.0.0.1",
                true,
                false,
            ),
            (
                FilterRule {
                    src_ips: strings(&["100.64.0.1/32", "100.64.0.2/32"]),
                    cap_grant: vec![cap("100.64.0.3/32", relay_map.clone())],
                    ..FilterRule::default()
                },
                "100.64.0.1",
                "100.64.0.3",
                true,
                true,
            ),
            (
                FilterRule {
                    src_ips: strings(&["100.64.0.3/32"]),
                    cap_grant: vec![cap("100.64.0.1/32", target_map)],
                    ..FilterRule::default()
                },
                "100.64.0.3",
                "100.64.0.1",
                true,
                true,
            ),
            (
                FilterRule {
                    src_ips: strings(&["100.64.0.1/32"]),
                    dst_ports: vec![port("10.0.0.0/8")],
                    cap_grant: vec![cap("100.64.0.3/32", relay_map)],
                    ..FilterRule::default()
                },
                "100.64.0.1",
                "100.64.0.3",
                true,
                true,
            ),
        ];

        for (rule, source_query, destination_query, source_match, destination_match) in cases {
            let matcher = match_from_filter_rule(&rule);

            assert_eq!(
                matcher.srcs_contains_ips(&[ip(source_query)]),
                source_match,
                "SrcsContainsIPs({source_query})"
            );
            assert_eq!(
                matcher.dests_contains_ip(&[ip(destination_query)]),
                destination_match,
                "DestsContainsIP({destination_query})"
            );
        }
    }

    #[test]
    fn matches_from_filter_rules_keeps_rule_order() {
        let rules = vec![
            FilterRule {
                src_ips: strings(&["10.0.0.0/8"]),
                dst_ports: vec![NetPortRange {
                    ip: String::from("192.168.1.0/24"),
                    ports: PortRange::ANY,
                }],
                ..FilterRule::default()
            },
            FilterRule {
                src_ips: strings(&["172.16.0.0/12"]),
                dst_ports: vec![NetPortRange {
                    ip: String::from("10.33.0.0/16"),
                    ports: PortRange::ANY,
                }],
                ..FilterRule::default()
            },
        ];

        let matches = matches_from_filter_rules(&rules);
        assert_eq!(matches.len(), 2);
        assert!(matches[0].srcs_contains_ips(&[ip("10.1.2.3")]));
        assert!(!matches[0].srcs_contains_ips(&[ip("172.16.0.1")]));
        assert!(matches[0].dests_contains_ip(&[ip("192.168.1.100")]));
        assert!(matches[1].srcs_contains_ips(&[ip("172.20.0.1")]));
        assert!(matches[1].dests_contains_ip(&[ip("10.33.0.1")]));
        assert!(!matches[1].dests_contains_ip(&[ip("192.168.1.1")]));
    }

    #[test]
    fn sources_overlap_prefixes_exactly_and_by_containment() {
        let cases: &[(&[&str], &[&str], bool)] = &[
            (&["10.33.0.0/16"], &["10.33.0.0/16"], true),
            (&["10.0.0.0/8"], &["10.33.0.0/16"], true),
            (&["10.33.0.0/16"], &["10.0.0.0/8"], true),
            (&["10.0.0.0/8"], &["192.168.1.0/24"], false),
            (&["10.0.0.0/8"], &["192.168.1.0/24", "10.33.0.0/16"], true),
            (
                &["fd7a:115c:a1e0::/48"],
                &["fd7a:115c:a1e0:ab12::/64"],
                true,
            ),
            (&["10.0.0.0/8"], &[], false),
        ];

        for (sources, query, want) in cases {
            let matcher = match_from_strings(&strings(sources), &[]);

            assert_eq!(
                matcher.srcs_overlaps_prefixes(&prefixes(query)),
                *want,
                "sources {sources:?} against {query:?}"
            );
        }
    }

    #[test]
    fn destinations_overlap_prefixes_including_wildcards() {
        let cases: &[(&[&str], &[&str], bool)] = &[
            (&["10.33.0.0/16"], &["10.33.0.0/16"], true),
            (&["10.0.0.0/8"], &["10.33.0.0/16"], true),
            (&["10.0.0.0/8"], &["192.168.0.0/16"], false),
            (&["*"], &["0.0.0.0/0"], true),
            (&["*"], &["::/0"], true),
        ];

        for (destinations, query, want) in cases {
            let matcher = match_from_strings(&[], &strings(destinations));

            assert_eq!(
                matcher.dests_overlaps_prefixes(&prefixes(query)),
                *want,
                "destinations {destinations:?} against {query:?}"
            );
        }
    }

    #[test]
    fn only_public_destinations_are_the_internet() {
        let cases: &[(&[&str], bool)] = &[
            (&["0.0.0.0/0"], true),
            (&["::/0"], true),
            (&["*"], true),
            (&["10.0.0.0/8"], false),
            (&["100.64.0.0/10"], false),
            (&["8.8.8.8"], true),
            (&["2001:db8::1"], true),
            (&["fd00::1"], false),
            (&["169.254.1.1"], false),
            (&[], false),
            (&["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"], false),
            (&["0.0.0.0/0", "10.33.0.0/16"], true),
        ];

        for (destinations, want) in cases {
            let matcher = match_from_strings(&[], &strings(destinations));

            assert_eq!(
                matcher.dests_is_the_internet(),
                *want,
                "DestsIsTheInternet() for {destinations:?}"
            );
        }
    }

    /// A capability grant carries no traffic, so a public capability
    /// destination must not select exit nodes.
    #[test]
    fn a_public_capability_destination_is_not_a_port_internet_destination() {
        let mut cap_map = PeerCapMap::new();
        cap_map.insert(String::from("example.com/cap/review"), None);

        let matcher = match_from_filter_rule(&FilterRule {
            src_ips: strings(&["100.64.0.1/32"]),
            cap_grant: vec![CapGrant {
                dsts: prefixes(&["8.8.8.8/32"]),
                cap_map,
            }],
            ..FilterRule::default()
        });

        assert!(matcher.dests_contains_ip(&[ip("8.8.8.8")]));
        assert!(!matcher.dests_is_the_internet());
        assert!(matcher.cap_dests_is_the_internet());
    }

    #[test]
    fn debug_string_prints_sources_before_destinations() {
        let matcher = match_from_strings(&strings(&["10.0.0.0/8"]), &strings(&["192.168.1.0/24"]));

        assert_eq!(
            matcher.debug_string(),
            "Match:\n  Sources:\n    10.0.0.0/8\n  Destinations:\n    192.168.1.0/24\n"
        );
    }

    #[test]
    fn an_empty_match_prints_no_prefix() {
        let matcher = match_from_strings(&[], &[]);
        let text = matcher.debug_string();

        assert_eq!(text, "Match:\n  Sources:\n  Destinations:\n");
        assert!(!text.contains('/'));
    }

    /// Unparseable entries are silently dropped and do not widen the match.
    #[test]
    fn malformed_entries_are_dropped_without_widening() {
        let matcher = match_from_strings(
            &strings(&["not-a-cidr", "10.0.0.0/8"]),
            &strings(&["also-bogus", "192.168.1.0/24"]),
        );

        assert!(matcher.srcs_contains_ips(&[ip("10.1.2.3")]));
        assert!(!matcher.srcs_contains_ips(&[ip("1.1.1.1")]));
        assert!(matcher.dests_contains_ip(&[ip("192.168.1.10")]));
        assert!(!matcher.dests_contains_ip(&[ip("8.8.8.8")]));
    }

    /// `TestRapidOverlapsPrefixesMatchesIPSet` without a property-test crate:
    /// the range search (`SrcsOverlapsPrefixes`) must agree with the set's own
    /// `OverlapsPrefix` for every generated match and query prefix.
    #[test]
    fn prefix_overlap_matches_the_set_query() {
        let pool = [
            "10.0.0.0/8",
            "10.1.0.0/16",
            "10.1.2.3/32",
            "10.0.0.0/0",
            "*",
            "192.168.1.0/24",
            "100.64.0.0/10",
            "100.115.92.0/23",
            "fd7a:115c:a1e0::/48",
            "2001:db8::/32",
            "not-an-address",
            "10.0.0.1-10.0.0.9",
            "10.0.0.0-10.255.255.255",
        ];
        let queries = [
            "10.0.0.0/8",
            "10.1.2.3/32",
            "10.0.0.0/0",
            "192.168.0.0/16",
            "100.64.0.1/32",
            "100.115.92.1/32",
            "fd7a:115c:a1e0::1/128",
            "2001:db8:ffff::/48",
            "0.0.0.0/0",
            "::/0",
        ];

        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from((state >> 33) % 4).unwrap_or(0)
        };

        for _ in 0..200 {
            let sources: Vec<String> = (0..=next())
                .map(|_| String::from(pool[(next() + next() * 3) % pool.len()]))
                .collect();
            let destinations: Vec<String> = (0..=next())
                .map(|_| String::from(pool[(next() + next() * 2) % pool.len()]))
                .collect();
            let matcher = match_from_strings(&sources, &destinations);

            for query in &queries {
                let prefix = parse_prefix(query).expect("a query prefix");

                assert_eq!(
                    matcher.srcs_overlaps_prefixes(&[prefix]),
                    matcher
                        .srcs
                        .overlaps_prefix(prefix.address(), prefix.bits()),
                    "sources {sources:?}, query {query}"
                );
                assert_eq!(
                    matcher.dests_overlaps_prefixes(&[prefix]),
                    matcher
                        .dests
                        .overlaps_prefix(prefix.address(), prefix.bits()),
                    "destinations {destinations:?}, query {query}"
                );
            }
        }
    }
}
