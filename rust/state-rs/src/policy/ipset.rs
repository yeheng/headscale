//! `go4.org/netipx`'s `IPSet`: the address set every alias resolves to.
//!
//! A policy compiles addresses through one set type. A prefix, a host, a tag, a
//! group, a user and a node's own addresses all resolve to a `netipx.IPSet`
//! (`hscontrol/policy/v2/types.go`), and the compile step then asks it two
//! things: which addresses it holds, and how to write them into
//! `tailcfg.FilterRule.SrcIPs`/`DstPorts`. Both answers are text, so both are
//! part of the wire format an unchanged policy must reproduce byte for byte.
//!
//! This module is that set, and nothing else: the original's semantics, kept
//! where they are visible in the output.
//!
//! # What a set is
//!
//! A sorted list of ranges, normalised the way
//! `IPSetBuilder.normalize`/`mergeIPRanges` (`netipx.go:416`) does it: no two
//! ranges overlap, and **adjacent ranges are merged** — `100.64.0.1` and
//! `100.64.0.2` become the range `100.64.0.1-100.64.0.2`, which is why the
//! original writes a two-address wildcard as a range and not as two addresses.
//! Ranges of the two families never merge: `netip.Addr.Next` is invalid at the
//! last address of a family, so `255.255.255.255` has no successor to touch
//! `::` with.
//!
//! # How it is written out
//!
//! `ipSetToStrings` (`types.go:264`) writes one entry per range: a single
//! address bare, a range that is exactly one prefix as that prefix, any other
//! range as `from-to`. That last form is why [`IpRange::to_text`] exists, and
//! why a policy naming a range that is not a prefix produces a `DstPorts` entry
//! like `100.64.0.1-100.64.0.3`.
//!
//! `IPSet.Prefixes` (`ipset.go:344`) is the other rendering, used where a
//! `[]netip.Prefix` is wanted (`tailcfg.CapGrant.Dsts`): each range split into
//! the minimal set of prefixes covering it, in the original's order — the lower
//! half of a split before the upper half.
//!
//! # The matcher layer's queries
//!
//! `util.ParseIPSet` (`hscontrol/util/addr.go:27`) parses a rule's textual
//! address — `*`, a masked CIDR, a bare address (with the legacy `SrcBits`
//! width) or an inclusive `from-to` range — into a set; unparseable entries
//! are the caller's to drop. [`the_internet`] is `util.TheInternet`
//! (`hscontrol/util/net.go:41`), the globally routable addresses
//! `autogroup:internet` names, and [`has_internet_destination`] is the
//! matcher's `internet`/`capInternet` test. [`IpSet::overlaps`] and
//! [`IpSet::overlaps_prefix`] are the queries `policy/matcher` and the
//! grant-derived bookkeeping ask of a set.
//!
//! # What is not here
//!
//! Intersection, complement, `Equal` and the builder's accumulated errors, none
//! of which the compile or matcher step reaches. A builder that is
//! handed a prefix wider than its family cannot happen here:
//! [`crate::policy::types::Prefix`] refuses one at decode, and
//! [`parse_ip_set`] refuses a prefix whose host bits are set.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

/// One range of addresses of a single family, `netipx.IPRange`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct IpRange {
    from: IpAddr,
    to: IpAddr,
}

impl IpRange {
    /// The range a prefix covers, masked as `netipx.RangeOfPrefix` masks it:
    /// `10.0.0.1/8` is `10.0.0.0-10.0.255.255`.
    #[must_use]
    pub fn of_prefix(address: IpAddr, bits: u8) -> Self {
        let width = width(address);
        let bits = u32::from(bits.min(u8::try_from(width).unwrap_or(u8::MAX)));
        let low = low_mask(width - bits, width);
        let from = from_int(address.is_ipv4(), to_int(address) & !low);
        let to = from_int(address.is_ipv4(), to_int(address) | low);

        Self { from, to }
    }

    /// The range one address covers.
    #[must_use]
    pub fn of_address(address: IpAddr) -> Self {
        Self {
            from: address,
            to: address,
        }
    }

    /// The range between two addresses, when they are one family and in order.
    #[must_use]
    pub fn between(from: IpAddr, to: IpAddr) -> Option<Self> {
        if from.is_ipv4() != to.is_ipv4() || from > to {
            return None;
        }

        Some(Self { from, to })
    }

    /// The first address.
    #[must_use]
    pub fn from(&self) -> IpAddr {
        self.from
    }

    /// The last address.
    #[must_use]
    pub fn to(&self) -> IpAddr {
        self.to
    }

    /// Whether the range is a single address.
    #[must_use]
    pub fn is_single(&self) -> bool {
        self.from == self.to
    }

    /// Whether `address` is inside.
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        address >= self.from && address <= self.to
    }

    /// Whether the two ranges share an address, `netipx.IPRange.Overlaps`.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        !(self.to < other.from || other.to < self.from)
    }

    /// The range as one prefix, when it is exactly one (`IPRange.Prefix`).
    #[must_use]
    pub fn prefix(&self) -> Option<(IpAddr, u8)> {
        let width = width(self.from);
        let common = common_bits(self.from, self.to, width);

        let bits = u8::try_from(common).unwrap_or(0);

        (all_zeros_below(self.from, common, width) && all_ones_below(self.to, common, width))
            .then_some((self.from, bits))
    }

    /// `IPRange.Prefixes`: the minimal prefix decomposition, lower half first.
    #[must_use]
    pub fn prefixes(&self) -> Vec<(IpAddr, u8)> {
        let mut out = Vec::new();
        self.split_into(&mut out);

        out
    }

    fn split_into(&self, out: &mut Vec<(IpAddr, u8)>) {
        let width = width(self.from);
        let common = common_bits(self.from, self.to, width);

        if all_zeros_below(self.from, common, width) && all_ones_below(self.to, common, width) {
            out.push((self.from, u8::try_from(common).unwrap_or(0)));

            return;
        }

        // The halves meet at the first bit the two ends disagree on.
        let half = 1_u128 << (width - common - 1);
        let low = from_int(self.from.is_ipv4(), to_int(self.from) | (half - 1));
        let high = from_int(self.from.is_ipv4(), to_int(self.to) & !(half - 1));

        if let Some(lower) = Self::between(self.from, low) {
            lower.split_into(out);
        }

        if let Some(upper) = Self::between(high, self.to) {
            upper.split_into(out);
        }
    }

    /// `IPRange.String`: `from-to`, the form `util.ParseIPRange` reads back.
    #[must_use]
    pub fn to_text(&self) -> String {
        format!("{}-{}", self.from, self.to)
    }
}

/// A set of addresses, `netipx.IPSet`: sorted, merged, minimal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpSet {
    ranges: Vec<IpRange>,
}

impl IpSet {
    /// An empty set.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// The ranges, in order.
    #[must_use]
    pub fn ranges(&self) -> &[IpRange] {
        &self.ranges
    }

    /// Whether the set holds no address.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Whether `address` is inside.
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        self.ranges.iter().any(|range| range.contains(address))
    }

    /// `IPSet.Overlaps`: whether the two sets share an address. Both are
    /// sorted, disjoint range lists, so one forward pass over the two ends
    /// answers it.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        let mut left = self.ranges.iter().peekable();
        let mut right = other.ranges.iter().peekable();

        while let (Some(a), Some(b)) = (left.peek(), right.peek()) {
            if a.overlaps(b) {
                return true;
            }

            if a.to() < b.to() {
                left.next();
            } else {
                right.next();
            }
        }

        false
    }

    /// `IPSet.OverlapsPrefix`: whether any address of the prefix is in the
    /// set. An invalid prefix (bits wider than its family) overlaps nothing,
    /// as in the original.
    #[must_use]
    pub fn overlaps_prefix(&self, address: IpAddr, bits: u8) -> bool {
        if u32::from(bits) > width(address) {
            return false;
        }

        let prefix = IpRange::of_prefix(address, bits);

        self.ranges.iter().any(|range| range.overlaps(&prefix))
    }

    /// `IPSet.Prefixes`: every range's decomposition, in order.
    #[must_use]
    pub fn prefixes(&self) -> Vec<(IpAddr, u8)> {
        self.ranges.iter().flat_map(IpRange::prefixes).collect()
    }

    /// `ipSetToStrings` (`types.go:264`): one entry per range — a single
    /// address bare, a range that is one prefix as that prefix, any other range
    /// as `from-to`.
    #[must_use]
    pub fn to_strings(&self) -> Vec<String> {
        self.ranges
            .iter()
            .map(|range| {
                if range.is_single() {
                    return range.from.to_string();
                }

                range.prefix().map_or_else(
                    || range.to_text(),
                    |(address, bits)| format!("{address}/{bits}"),
                )
            })
            .collect()
    }

    /// `util.IPSetAddrIter`: every address the set holds, one by one. Only ever
    /// asked of a set of node addresses, which is small; a wildcard set would
    /// be billions of entries.
    #[must_use]
    pub fn addresses(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();

        for range in &self.ranges {
            let mut current = to_int(range.from);
            let last = to_int(range.to);

            while current <= last {
                out.push(from_int(range.from.is_ipv4(), current));
                current += 1;
            }
        }

        out
    }
}

/// A set being built, `netipx.IPSetBuilder`.
///
/// Additions and removals are kept apart until [`IpSetBuilder::build`], as the
/// original keeps them in `in`/`out`: `util.TheInternet` and the flexible
/// wildcard both add a range and then cut others out of it.
#[derive(Clone, Debug, Default)]
pub struct IpSetBuilder {
    added: Vec<IpRange>,
    removed: Vec<IpRange>,
}

impl IpSetBuilder {
    /// An empty builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `AddPrefix`: the prefix's range, masked.
    pub fn add_prefix(&mut self, address: IpAddr, bits: u8) {
        self.added.push(IpRange::of_prefix(address, bits));
    }

    /// `Add`: one address.
    pub fn add_address(&mut self, address: IpAddr) {
        self.added.push(IpRange::of_address(address));
    }

    /// `AddSet`: every range of a set.
    pub fn add_set(&mut self, set: &IpSet) {
        self.added.extend_from_slice(&set.ranges);
    }

    /// `RemovePrefix`: cuts the prefix's range out of the set.
    pub fn remove_prefix(&mut self, address: IpAddr, bits: u8) {
        self.removed.push(IpRange::of_prefix(address, bits));
    }

    /// `IPSet`: the normalised set.
    #[must_use]
    pub fn build(&self) -> IpSet {
        let added = normalize(self.added.clone());

        if self.removed.is_empty() {
            return IpSet { ranges: added };
        }

        let mut kept = Vec::new();

        for range in added {
            kept.extend(subtract(range, &self.removed));
        }

        IpSet {
            ranges: normalize(kept),
        }
    }
}

/// `util.ParseIPSet` (`hscontrol/util/addr.go:27`): an IP address, `*`, a
/// masked CIDR, or an inclusive `from-to` range as an address set.
///
/// `bits` is the original's legacy `SrcBits`: a bare address becomes a prefix
/// of that width. A prefix whose host bits are set is refused rather than
/// masked, as the original refuses what it could not have written itself.
///
/// # Errors
///
/// Returns the text the original's `ParseIPSet` gives when `arg` is not a
/// prefix, range, bare address or `*`, or when a prefix carries host bits or
/// a width wider than its family.
pub fn parse_ip_set(arg: &str, bits: Option<i32>) -> Result<IpSet, String> {
    let mut builder = IpSetBuilder::new();

    if arg == "*" {
        builder.add_prefix(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        builder.add_prefix(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);

        return Ok(builder.build());
    }

    if arg.contains('/') {
        let Some((address, length)) = arg.split_once('/') else {
            return Err(format!("invalid prefix {arg:?}"));
        };

        let address: IpAddr = address
            .parse()
            .map_err(|_| format!("invalid prefix {arg:?}"))?;
        let length: u8 = length
            .parse()
            .map_err(|_| format!("invalid prefix {arg:?}"))?;

        if u32::from(length) > width(address)
            || IpRange::of_prefix(address, length).from() != address
        {
            return Err(format!("{arg} contains non-network bits set"));
        }

        builder.add_prefix(address, length);

        return Ok(builder.build());
    }

    if arg.matches('-').count() == 1 {
        let Some((first, second)) = arg.split_once('-') else {
            return Err(format!("invalid IP range {arg:?}"));
        };

        let first: IpAddr = first
            .parse()
            .map_err(|_| format!("invalid IP address {first:?}"))?;
        let second: IpAddr = second
            .parse()
            .map_err(|_| format!("invalid IP address {second:?}"))?;

        let Some(range) = IpRange::between(first, second) else {
            return Err(format!("invalid IP range {arg:?}"));
        };

        for (address, length) in range.prefixes() {
            builder.add_prefix(address, length);
        }

        return Ok(builder.build());
    }

    let address: IpAddr = arg
        .parse()
        .map_err(|_| format!("invalid IP address {arg:?}"))?;
    let width = width(address);
    let mut length = u8::try_from(width).unwrap_or(u8::MAX);

    if let Some(bits) = bits {
        let upper = i32::try_from(width).unwrap_or(i32::MAX);

        if bits < 0 || bits > upper {
            return Err(format!("invalid CIDR size {bits} for IP {arg:?}"));
        }

        length = u8::try_from(bits).unwrap_or(length);
    }

    builder.add_prefix(address, length);

    Ok(builder.build())
}

static THE_INTERNET: LazyLock<IpSet> = LazyLock::new(build_the_internet);

/// `util.TheInternet` (`hscontrol/util/net.go:41`): the globally routable
/// addresses, which is what `autogroup:internet` means.
#[must_use]
pub fn the_internet() -> &'static IpSet {
    &THE_INTERNET
}

fn build_the_internet() -> IpSet {
    let mut builder = IpSetBuilder::new();
    builder.add_prefix(literal("2000::"), 3);
    builder.add_prefix(literal("0.0.0.0"), 0);

    for (range, bits) in [
        ("fc00::", 7),
        ("10.0.0.0", 8),
        ("172.16.0.0", 12),
        ("192.168.0.0", 16),
        ("fd7a:115c:a1e0::", 48),
        ("100.64.0.0", 10),
        ("fe80::", 10),
        ("169.254.0.0", 16),
    ] {
        builder.remove_prefix(literal(range), bits);
    }

    builder.build()
}

fn literal(text: &str) -> IpAddr {
    text.parse()
        .expect("a literal address of the original's own ranges")
}

/// `util.HasInternetDestination` (`hscontrol/util/net.go:68`): whether the
/// set holds any address in [`the_internet`].
#[must_use]
pub fn has_internet_destination(set: &IpSet) -> bool {
    set.overlaps(the_internet())
}

/// `mergeIPRanges`: sort, then merge ranges that touch or overlap.
fn normalize(mut ranges: Vec<IpRange>) -> Vec<IpRange> {
    ranges.sort();

    let mut out: Vec<IpRange> = Vec::with_capacity(ranges.len());

    for range in ranges {
        let Some(previous) = out.last_mut() else {
            out.push(range);

            continue;
        };

        let touches = successor(previous.to) == Some(range.from);
        let overlaps = range.from <= previous.to;

        if touches || overlaps {
            if range.to > previous.to {
                previous.to = range.to;
            }

            continue;
        }

        out.push(range);
    }

    out
}

/// Cuts `removed` out of one range. The two families cannot overlap, so the
/// arithmetic is on one family's integers.
fn subtract(range: IpRange, removed: &[IpRange]) -> Vec<IpRange> {
    let is_v4 = range.from.is_ipv4();
    let mut spans = vec![(to_int(range.from), to_int(range.to))];

    for cut in removed {
        if cut.from.is_ipv4() != is_v4 {
            continue;
        }

        let (low, high) = (to_int(cut.from), to_int(cut.to));
        let mut next = Vec::with_capacity(spans.len() + 1);

        for (start, end) in spans {
            if high < start || low > end {
                next.push((start, end));

                continue;
            }

            if low > start {
                next.push((start, low - 1));
            }

            if high < end {
                next.push((high + 1, end));
            }
        }

        spans = next;

        if spans.is_empty() {
            break;
        }
    }

    spans
        .into_iter()
        .filter_map(|(start, end)| IpRange::between(from_int(is_v4, start), from_int(is_v4, end)))
        .collect()
}

/// The width of a family, in bits.
fn width(address: IpAddr) -> u32 {
    if address.is_ipv4() { 32 } else { 128 }
}

/// The family's addresses as one integer.
fn to_int(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(address) => u128::from(u32::from(address)),
        IpAddr::V6(address) => u128::from(address),
    }
}

fn from_int(is_v4: bool, value: u128) -> IpAddr {
    if is_v4 {
        IpAddr::V4(Ipv4Addr::from(u32::try_from(value).unwrap_or(u32::MAX)))
    } else {
        IpAddr::V6(Ipv6Addr::from(value))
    }
}

/// The successor of an address, none at the end of its family.
fn successor(address: IpAddr) -> Option<IpAddr> {
    match address {
        IpAddr::V4(address) => u32::from(address)
            .checked_add(1)
            .map(|next| IpAddr::V4(Ipv4Addr::from(next))),
        IpAddr::V6(address) => u128::from(address)
            .checked_add(1)
            .map(|next| IpAddr::V6(Ipv6Addr::from(next))),
    }
}

/// A mask over the lowest `count` bits of a `width`-bit family; `width` bits is
/// the whole family, `0` bits nothing.
fn low_mask(count: u32, width: u32) -> u128 {
    if count >= width {
        return family_mask(width);
    }

    (1_u128 << count) - 1
}

fn family_mask(width: u32) -> u128 {
    if width >= 128 {
        u128::MAX
    } else {
        (1_u128 << width) - 1
    }
}

/// How many leading bits two addresses of one family share.
fn common_bits(a: IpAddr, b: IpAddr, width: u32) -> u32 {
    // Shift the family to the top of the integer so that the leading zeros of
    // a family shorter than 128 bits are not counted as shared bits.
    let xor = to_int(a) ^ to_int(b);
    let shifted = if width >= 128 {
        xor
    } else {
        xor << (128 - width)
    };

    // Equal addresses share every bit of the family, not of the integer.
    shifted.leading_zeros().min(width)
}

fn all_zeros_below(address: IpAddr, common: u32, width: u32) -> bool {
    to_int(address) & low_mask(width - common, width) == 0
}

fn all_ones_below(address: IpAddr, common: u32, width: u32) -> bool {
    let mask = low_mask(width - common, width);

    to_int(address) & mask == mask
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(text: &str) -> IpAddr {
        text.parse().expect("a literal address")
    }

    fn prefix(text: &str) -> (IpAddr, u8) {
        let (address, bits) = text.split_once('/').expect("a prefix");
        (
            address.parse().expect("a literal address"),
            bits.parse().expect("bits"),
        )
    }

    #[test]
    fn a_range_that_is_one_prefix_decomposes_to_itself() {
        let range = IpRange::of_prefix(address("10.0.0.0"), 16);

        assert_eq!(range.prefixes(), vec![prefix("10.0.0.0/16")]);
        assert_eq!(range.to_text(), "10.0.0.0-10.0.255.255");
        assert_eq!(range.prefix(), Some(prefix("10.0.0.0/16")));
    }

    #[test]
    fn a_prefix_with_host_bits_is_masked() {
        let range = IpRange::of_prefix(address("10.1.2.3"), 8);

        assert_eq!(range.from(), address("10.0.0.0"));
        assert_eq!(range.to(), address("10.255.255.255"));
    }

    #[test]
    fn a_range_that_is_not_a_prefix_decomposes_lower_half_first() {
        // 10.0.0.0/8 leaves out its last address: the decomposition is the
        // seven /9.. halves the original's recursion writes, in its order.
        let range =
            IpRange::between(address("10.0.0.0"), address("10.255.255.254")).expect("a range");

        assert_eq!(range.prefix(), None);
        assert_eq!(
            range.prefixes(),
            vec![
                prefix("10.0.0.0/9"),
                prefix("10.128.0.0/10"),
                prefix("10.192.0.0/11"),
                prefix("10.224.0.0/12"),
                prefix("10.240.0.0/13"),
                prefix("10.248.0.0/14"),
                prefix("10.252.0.0/15"),
                prefix("10.254.0.0/16"),
                prefix("10.255.0.0/17"),
                prefix("10.255.128.0/18"),
                prefix("10.255.192.0/19"),
                prefix("10.255.224.0/20"),
                prefix("10.255.240.0/21"),
                prefix("10.255.248.0/22"),
                prefix("10.255.252.0/23"),
                prefix("10.255.254.0/24"),
                prefix("10.255.255.0/25"),
                prefix("10.255.255.128/26"),
                prefix("10.255.255.192/27"),
                prefix("10.255.255.224/28"),
                prefix("10.255.255.240/29"),
                prefix("10.255.255.248/30"),
                prefix("10.255.255.252/31"),
                prefix("10.255.255.254/32"),
            ]
        );
    }

    #[test]
    fn adjacent_addresses_are_one_range_and_the_two_families_never_merge() {
        let mut builder = IpSetBuilder::new();
        builder.add_address(address("100.64.0.1"));
        builder.add_address(address("100.64.0.2"));
        builder.add_address(address("255.255.255.255"));
        builder.add_address(address("::"));
        builder.add_address(address("::1"));

        let set = builder.build();

        assert_eq!(
            set.to_strings(),
            vec![
                String::from("100.64.0.1-100.64.0.2"),
                String::from("255.255.255.255"),
                // Two adjacent addresses merge into one range, and a range
                // that is exactly one prefix is written as that prefix.
                String::from("::/127"),
            ]
        );
    }

    #[test]
    fn removing_a_prefix_splits_the_range_it_was_in() {
        let mut builder = IpSetBuilder::new();
        builder.add_prefix(address("100.64.0.0"), 10);
        builder.remove_prefix(address("100.115.92.0"), 23);

        let set = builder.build();

        assert_eq!(
            set.to_strings(),
            vec![
                String::from("100.64.0.0-100.115.91.255"),
                String::from("100.115.94.0-100.127.255.255"),
            ]
        );
        assert!(!set.contains(address("100.115.92.1")));
        assert!(set.contains(address("100.115.94.1")));
        assert_eq!(set.ranges().len(), 2);
    }

    #[test]
    fn a_rule_address_parses_as_the_original_parses_it() {
        let wildcard = parse_ip_set("*", None).expect("wildcard");
        assert!(wildcard.contains(address("0.0.0.0")));
        assert!(wildcard.contains(address("255.255.255.255")));
        assert!(wildcard.contains(address("::")));
        assert!(wildcard.contains(address("2001:db8::1")));

        let prefix = parse_ip_set("10.0.0.0/8", None).expect("a masked prefix");
        assert_eq!(prefix.to_strings(), vec![String::from("10.0.0.0/8")]);

        // Host bits set, a bare address in the range branch, and nonsense.
        assert!(parse_ip_set("10.0.0.1/8", None).is_err());
        assert!(parse_ip_set("10.0.0.0/33", None).is_err());
        assert!(parse_ip_set("192.168.1.1", None).is_ok());

        let range = parse_ip_set("10.0.0.1-10.0.0.3", None).expect("a range");
        assert_eq!(range.to_strings(), vec![String::from("10.0.0.1-10.0.0.3")]);

        let v6_range = parse_ip_set("2eff::1-2eff::800", None).expect("a v6 range");
        assert!(v6_range.contains(address("2eff::400")));
        assert!(!v6_range.contains(address("2eff::801")));

        // A bare address with the legacy SrcBits width becomes that prefix.
        let legacy = parse_ip_set("10.1.2.3", Some(16)).expect("a legacy width");
        assert_eq!(legacy.to_strings(), vec![String::from("10.1.0.0/16")]);
        assert!(parse_ip_set("10.1.2.3", Some(33)).is_err());
        assert!(parse_ip_set("10.1.2.3", Some(-1)).is_err());

        assert!(parse_ip_set("10.0.0.3-10.0.0.1", None).is_err());
        assert!(parse_ip_set("10.0.0.1-fd00::1", None).is_err());
        assert!(parse_ip_set("not-an-address", None).is_err());
    }

    #[test]
    fn sets_and_prefixes_overlap_only_when_they_share_an_address() {
        let mut builder = IpSetBuilder::new();
        builder.add_prefix(address("10.0.0.0"), 8);
        builder.add_prefix(address("192.168.1.0"), 24);
        let set = builder.build();

        let mut other = IpSetBuilder::new();
        other.add_address(address("10.200.0.1"));
        assert!(set.overlaps(&other.build()));

        let mut disjoint = IpSetBuilder::new();
        disjoint.add_address(address("172.16.0.1"));
        assert!(!set.overlaps(&disjoint.build()));

        let mut v6 = IpSetBuilder::new();
        v6.add_prefix(address("fd00::"), 8);
        assert!(!set.overlaps(&v6.build()));

        assert!(set.overlaps_prefix(address("10.1.2.3"), 32));
        assert!(set.overlaps_prefix(address("10.0.0.0"), 16));
        assert!(!set.overlaps_prefix(address("172.16.0.0"), 16));
        assert!(!set.overlaps_prefix(address("10.0.0.0"), 33));
    }

    #[test]
    fn the_internet_is_the_globally_routable_addresses() {
        let internet = the_internet();

        assert!(internet.contains(address("8.8.8.8")));
        assert!(internet.contains(address("2001:db8::1")));
        assert!(!internet.contains(address("10.0.0.1")));
        assert!(!internet.contains(address("172.16.0.1")));
        assert!(!internet.contains(address("192.168.1.1")));
        assert!(!internet.contains(address("100.64.0.1")));
        assert!(!internet.contains(address("fd7a:115c:a1e0::1")));
        assert!(!internet.contains(address("fd00::1")));
        assert!(!internet.contains(address("fe80::1")));
        assert!(!internet.contains(address("169.254.1.1")));

        assert!(internet.overlaps_prefix(address("8.8.8.8"), 32));
        assert!(!internet.overlaps_prefix(address("10.0.0.0"), 8));

        let mut builder = IpSetBuilder::new();
        builder.add_prefix(address("8.8.8.8"), 32);
        assert!(has_internet_destination(&builder.build()));

        let mut private = IpSetBuilder::new();
        private.add_prefix(address("10.0.0.0"), 8);
        assert!(!has_internet_destination(&private.build()));
    }

    #[test]
    fn a_prefix_decomposition_covers_exactly_its_range() {
        let range =
            IpRange::between(address("100.64.0.0"), address("100.115.91.255")).expect("a range");
        let prefixes = range.prefixes();

        assert_eq!(prefixes.first(), Some(&prefix("100.64.0.0/11")));

        let mut covered = 0_u128;

        for (_address, bits) in &prefixes {
            covered += 1_u128 << (32 - u32::from(*bits));
        }

        assert_eq!(covered, to_int(range.to()) - to_int(range.from()) + 1);
    }
}
