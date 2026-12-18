//! The IP allocator: the addresses a node may hold.
//!
//! The original hands out addresses from one IPv4 prefix and one IPv6 prefix
//! and keeps the set of the addresses it has handed out in memory, so that no
//! address is given twice (`hscontrol/db/ip.go`). This is a port of that file:
//! the walk, the order it hands addresses out in, the addresses it refuses and
//! the words of its errors are the original's.
//!
//! # The walk
//!
//! [`IpAllocator::next`] walks forward from the last address it handed out
//! (the sequential strategy) or from a random address in the prefix (the
//! random strategy) until it finds an address that is free, is not reserved by
//! Tailscale and is not inside the "via" range. A walk that leaves the prefix
//! wraps to the prefix's first address, so an address freed behind the cursor
//! is only reused once the walk comes round.
//!
//! The random strategy only draws the *start* of the walk; from there the walk
//! is the deterministic one, so a prefix with no free address left fails
//! instead of drawing again and again.
//!
//! # What this slice does not do
//!
//! - It does not hold the lock the original's `IPAllocator.mu` holds
//!   (`hscontrol/db/ip.go:33`): the allocator belongs to one task.
//! - It does not check the schema of the database it reads.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use rand::TryRngCore;

use crate::codec::{GoAddr, GoPrefix};
use crate::db::{Args, Database, Executor};
use crate::error::{DbError, Result};
use crate::time::GoTime;
use crate::types::{self, Node};

/// `tsaddr.ChromeOSVMRange()`: `100.115.92.0/23`
/// (`tailscale.com/net/tsaddr/tsaddr.go:23-26`).
///
/// The subset of the CGNAT range `ChromeOS` uses to interconnect the host with
/// its containers and VMs; no node may hold an address in it.
const CHROME_OS_VM_RANGE: &str = "100.115.92.0/23";

/// `tsaddr.TailscaleServiceIP()`: `100.100.100.100`
/// (`tailscale.com/net/tsaddr/tsaddr.go:52-54`).
const TAILSCALE_SERVICE_IP: &str = "100.100.100.100";

/// `tsaddr.TailscaleServiceIPv6()`: `fd7a:115c:a1e0::53`
/// (`tailscale.com/net/tsaddr/tsaddr.go:60-63`; the text at `tsaddr.go:67`).
const TAILSCALE_SERVICE_IPV6: &str = "fd7a:115c:a1e0::53";

/// `tsaddr.TailscaleViaRange()`: `fd7a:115c:a1e0:b1a::/64`
/// (`tailscale.com/net/tsaddr/tsaddr.go:96-100`).
///
/// The IPv6 range the client reads as IPv4 routes mapped into IPv6, never as
/// a node's own address.
const TAILSCALE_VIA_RANGE: &str = "fd7a:115c:a1e0:b1a::/64";

/// The `ChromeOS` VM range.
static CHROME_OS_VM: LazyLock<GoPrefix> = LazyLock::new(|| literal_prefix(CHROME_OS_VM_RANGE));

/// The "via" range.
static VIA: LazyLock<GoPrefix> = LazyLock::new(|| literal_prefix(TAILSCALE_VIA_RANGE));

/// Tailscale's own IPv4 service address.
static SERVICE_IP: LazyLock<GoAddr> = LazyLock::new(|| literal_addr(TAILSCALE_SERVICE_IP));

/// Tailscale's own IPv6 service address.
static SERVICE_IPV6: LazyLock<GoAddr> = LazyLock::new(|| literal_addr(TAILSCALE_SERVICE_IPV6));

/// The two reads the original makes of the database
/// (`hscontrol/db/ip.go:74-88`).
const SELECT_IPV4: &str = "SELECT ipv4 FROM nodes";
const SELECT_IPV6: &str = "SELECT ipv6 FROM nodes";

/// How a node's addresses are picked (`types.IPAllocationStrategy`,
/// `hscontrol/types/config.go:60-70`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocationStrategy {
    /// `IPAllocationStrategySequential`: the next free address after the last
    /// one handed out, wrapping around to reuse the addresses freed behind
    /// the cursor.
    Sequential,
    /// `IPAllocationStrategyRandom`: a free address picked at random.
    Random,
}

/// The allocator (`IPAllocator`, `hscontrol/db/ip.go:31-50`).
///
/// The original keeps it as a singleton and guards it with a mutex; this port
/// hands it to one task at a time.
#[derive(Debug)]
pub struct IpAllocator {
    /// The IPv4 prefix, when the configuration has one.
    prefix4: Option<GoPrefix>,
    /// The IPv6 prefix, when the configuration has one.
    prefix6: Option<GoPrefix>,
    /// The last IPv4 address handed out; the sequential walk starts after it.
    prev4: Option<GoAddr>,
    /// The last IPv6 address handed out.
    prev6: Option<GoAddr>,
    /// How the addresses are picked.
    strategy: AllocationStrategy,
    /// Every address handed out, and every address the database holds.
    ///
    /// The original keeps this in a `netipx.IPSetBuilder`
    /// (`hscontrol/db/ip.go:49`): it is not in step with the database, but it
    /// is the more conservative of the two, because an address whose write
    /// failed stays taken until the next restart.
    used: HashSet<GoAddr>,
}

impl IpAllocator {
    /// `NewIPAllocator` (`hscontrol/db/ip.go:57-138`).
    ///
    /// The addresses the database holds are read first, so that none of them is
    /// handed out again, and the network and broadcast address of each prefix
    /// are reserved. The walk starts at the network address.
    ///
    /// # Errors
    ///
    /// Fails when the database cannot be read, or when a row holds an address
    /// the original's parser would not accept.
    pub async fn new(
        ex: &mut Executor<'_>,
        prefix4: Option<GoPrefix>,
        prefix6: Option<GoPrefix>,
        strategy: AllocationStrategy,
    ) -> Result<Self> {
        let v4s = read_addresses(ex, SELECT_IPV4, "ipv4", "IPv4").await?;
        let v6s = read_addresses(ex, SELECT_IPV6, "ipv6", "IPv6").await?;

        let mut allocator = Self::without_database(prefix4, prefix6, strategy);

        // The original reads the IPv4 addresses before the IPv6 ones and
        // parses them in that order (`hscontrol/db/ip.go:115-124`).
        for text in v4s.into_iter().chain(v6s) {
            let addr = parse_go_addr(&text).map_err(|error| {
                DbError::wrapped("parsing IP address from database", DbError::Other(error))
            })?;
            allocator.used.insert(addr);
        }

        Ok(allocator)
    }

    /// The allocator without a database to read (`NewIPAllocator(nil, ...)`,
    /// `hscontrol/db/ip.go:74`).
    ///
    /// The network and broadcast address of each prefix are reserved and the
    /// walk starts at the network address.
    #[must_use]
    pub fn without_database(
        prefix4: Option<GoPrefix>,
        prefix6: Option<GoPrefix>,
        strategy: AllocationStrategy,
    ) -> Self {
        let mut used = HashSet::new();
        let mut prev4 = None;
        let mut prev6 = None;

        if let Some(prefix) = &prefix4 {
            let (network, broadcast) = prefix_endpoints(prefix);
            used.insert(network.clone());
            used.insert(broadcast);
            prev4 = Some(network);
        }

        if let Some(prefix) = &prefix6 {
            let (network, broadcast) = prefix_endpoints(prefix);
            used.insert(network.clone());
            used.insert(broadcast);
            prev6 = Some(network);
        }

        Self {
            prefix4,
            prefix6,
            prev4,
            prev6,
            strategy,
            used,
        }
    }

    /// `IPAllocator.Next` (`hscontrol/db/ip.go:140-174`).
    ///
    /// The IPv4 address comes first, then the IPv6 one. When the IPv6
    /// allocation fails, the IPv4 address is released again and the IPv4
    /// cursor is put back: the IPv4 address never reaches a caller, so nothing
    /// would ever free it, and the sequential allocation does not wrap back to
    /// it on its own.
    ///
    /// # Errors
    ///
    /// Fails when the prefix has no free address left, or when the random
    /// strategy cannot draw one.
    //
    // The name is the original's (`IPAllocator.Next`). The allocator is not an
    // iterator and cannot be one: it hands out an address of each family, not
    // one element of a sequence.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<(Option<GoAddr>, Option<GoAddr>)> {
        let prev4 = self.prev4.clone();
        let prefix4 = self.prefix4.clone();
        let prefix6 = self.prefix6.clone();

        let ret4 = match &prefix4 {
            Some(prefix) => {
                match allocate_next(&mut self.used, &mut self.prev4, prefix, self.strategy) {
                    Ok(addr) => Some(addr),
                    Err(error) => {
                        return Err(DbError::wrapped("allocating IPv4 address", error));
                    }
                }
            }
            None => None,
        };

        let ret6 = match &prefix6 {
            Some(prefix) => {
                match allocate_next(&mut self.used, &mut self.prev6, prefix, self.strategy) {
                    Ok(addr) => Some(addr),
                    Err(error) => {
                        if let Some(addr) = &ret4 {
                            self.used.remove(addr);
                            self.prev4 = prev4;
                        }
                        return Err(DbError::wrapped("allocating IPv6 address", error));
                    }
                }
            }
            None => None,
        };

        Ok((ret4, ret6))
    }

    /// `IPAllocator.FreeIPs` (`hscontrol/db/ip.go:431-437`): the addresses go
    /// back into the pool.
    pub fn free_ips(&mut self, addrs: &[GoAddr]) {
        for addr in addrs {
            self.used.remove(addr);
        }
    }

    /// `IPAllocator.InUseForTesting` (`hscontrol/db/ip.go:422-429`): whether
    /// the address is handed out.
    #[must_use]
    pub fn in_use_for_testing(&self, addr: &GoAddr) -> bool {
        self.used.contains(addr)
    }
}

/// `HSDatabase.BackfillNodeIPs` (`hscontrol/db/ip.go:342-419`).
///
/// Every node gets an address in each configured family, and loses the
/// address of a family that is no longer configured. The lines it returns are
/// the original's, one per change, in the original's order.
///
/// The allocator is a pointer in the original and may be nil; `None` is that
/// case.
///
/// # Errors
///
/// Fails when the database cannot be read or written, when a prefix has no
/// free address left, or when there is no allocator at all.
pub async fn backfill_node_ips(
    db: &Database,
    allocator: Option<&mut IpAllocator>,
) -> Result<Vec<String>> {
    let mut tx = db.begin().await?;
    let mut entries: Vec<String> = Vec::new();

    {
        let mut ex = tx.executor();

        let Some(allocator) = allocator else {
            return Err(DbError::wrapped("backfilling IPs", DbError::IpAllocatorNil));
        };

        let select = format!(
            "SELECT {} FROM nodes ORDER BY id",
            types::select_list(&types::NODE_COLUMNS)
        );
        let rows = ex
            .fetch_all(&select, Args::new())
            .await
            .map_err(|error| DbError::wrapped("listing nodes to backfill IPs", error))?;
        let nodes = rows
            .iter()
            .map(types::Node::from_row)
            .collect::<Result<Vec<Node>>>()
            .map_err(|error| DbError::wrapped("listing nodes to backfill IPs", error))?;

        let update = format!(
            "UPDATE nodes SET ipv4 = ?, ipv6 = ?, updated_at = {} WHERE id = ?",
            types::placeholder("updated_at")
        );

        for node in nodes {
            let Some(addresses) = backfill_node(allocator, &node, &mut entries)? else {
                continue;
            };

            // Only the two address columns and the timestamp are written, so
            // that nothing else about the node is overwritten
            // (`hscontrol/db/ip.go:404-412`).
            let args = Args::new()
                .opt_text(addresses.0.as_ref().map(ToString::to_string))
                .opt_text(addresses.1.as_ref().map(ToString::to_string))
                .time(&GoTime::now_local())
                .int(node.id);
            ex.execute(&update, args).await.map_err(|error| {
                DbError::wrapped(format!("saving node({}) after adding IPs", node.id), error)
            })?;
        }
    }

    tx.commit().await?;

    Ok(entries)
}

/// The addresses of a node after the backfill, or `None` when nothing changed.
type BackfilledAddresses = (Option<GoAddr>, Option<GoAddr>);

/// The backfill of one node (`hscontrol/db/ip.go:360-413`).
///
/// The lines the original appends are appended to `entries`, in its order: the
/// IPv4 address first, then the IPv6 one, then the removals.
fn backfill_node(
    allocator: &mut IpAllocator,
    node: &Node,
    entries: &mut Vec<String>,
) -> Result<Option<BackfilledAddresses>> {
    let mut changed = false;
    let mut ipv4 = node.ipv4.clone();
    let mut ipv6 = node.ipv6.clone();
    let prefix4 = allocator.prefix4.clone();
    let prefix6 = allocator.prefix6.clone();

    // The IPv4 prefix is set, but the node has no address: allocate one
    // (`hscontrol/db/ip.go:365-375`).
    if let Some(prefix) = &prefix4
        && ipv4.is_none()
    {
        let addr = allocate_next(
            &mut allocator.used,
            &mut allocator.prev4,
            prefix,
            allocator.strategy,
        )
        .map_err(|error| {
            DbError::wrapped(format!("allocating IPv4 for node({})", node.id), error)
        })?;
        entries.push(format!(
            "assigned IPv4 {:?} to Node({}) {:?}",
            addr.to_string(),
            node.id,
            node.hostname
        ));
        ipv4 = Some(addr);
        changed = true;
    }

    // The IPv6 prefix is set, but the node has no address: allocate one
    // (`hscontrol/db/ip.go:378-388`).
    if let Some(prefix) = &prefix6
        && ipv6.is_none()
    {
        let addr = allocate_next(
            &mut allocator.used,
            &mut allocator.prev6,
            prefix,
            allocator.strategy,
        )
        .map_err(|error| {
            DbError::wrapped(format!("allocating IPv6 for node({})", node.id), error)
        })?;
        entries.push(format!(
            "assigned IPv6 {:?} to Node({}) {:?}",
            addr.to_string(),
            node.id,
            node.hostname
        ));
        ipv6 = Some(addr);
        changed = true;
    }

    // The IPv4 prefix is not set, but the node has an address: remove it
    // (`hscontrol/db/ip.go:391-395`).
    if prefix4.is_none()
        && let Some(addr) = &ipv4
    {
        let text = addr.to_string();
        entries.push(format!(
            "removing IPv4 {text:?} from Node({}) {:?}",
            node.id, node.hostname
        ));
        ipv4 = None;
        changed = true;
    }

    // The IPv6 prefix is not set, but the node has an address: remove it
    // (`hscontrol/db/ip.go:398-402`).
    if prefix6.is_none()
        && let Some(addr) = &ipv6
    {
        let text = addr.to_string();
        entries.push(format!(
            "removing IPv6 {text:?} from Node({}) {:?}",
            node.id, node.hostname
        ));
        ipv6 = None;
        changed = true;
    }

    Ok(changed.then_some((ipv4, ipv6)))
}

/// Whether the error is the original's `ErrCouldNotAllocateIP`, the way
/// `errors.Is(err, ErrCouldNotAllocateIP)` answers in Go: the sentinel itself,
/// or a failure that wraps it.
#[must_use]
pub fn is_could_not_allocate_ip(error: &DbError) -> bool {
    match error {
        DbError::CouldNotAllocateIp => true,
        DbError::Wrapped { source, .. } => is_could_not_allocate_ip(source),
        _ => false,
    }
}

/// Whether the error is the original's `errIPAllocatorNil`, the way
/// `errors.Is(err, errIPAllocatorNil)` answers in Go.
#[must_use]
pub fn is_ip_allocator_nil(error: &DbError) -> bool {
    match error {
        DbError::IpAllocatorNil => true,
        DbError::Wrapped { source, .. } => is_ip_allocator_nil(source),
        _ => false,
    }
}

/// Reads the addresses of one column of `nodes` (`hscontrol/db/ip.go:74-88`).
///
/// The rows that hold `NULL` are skipped, as the original skips the invalid
/// ones (`hscontrol/db/ip.go:116`).
async fn read_addresses(
    ex: &mut Executor<'_>,
    statement: &str,
    column: &str,
    family: &str,
) -> Result<Vec<String>> {
    let rows = ex
        .fetch_all(statement, Args::new())
        .await
        .map_err(|error| {
            DbError::wrapped(format!("reading {family} addresses from database"), error)
        })?;

    let mut addresses = Vec::with_capacity(rows.len());
    for row in &rows {
        if let Some(text) = row.opt_text(column)? {
            addresses.push(text);
        }
    }

    Ok(addresses)
}

/// `allocateNextLocked` (`hscontrol/db/ip.go:190-199`): the next address in the
/// prefix, and the cursor moves to it.
fn allocate_next(
    used: &mut HashSet<GoAddr>,
    prev: &mut Option<GoAddr>,
    prefix: &GoPrefix,
    strategy: AllocationStrategy,
) -> Result<GoAddr> {
    let addr = walk(used, prev.as_ref(), prefix, strategy)?;
    *prev = Some(addr.clone());
    Ok(addr)
}

/// `IPAllocator.next` (`hscontrol/db/ip.go:201-261`): the walk that finds the
/// next free address in the prefix.
fn walk(
    used: &mut HashSet<GoAddr>,
    prev: Option<&GoAddr>,
    prefix: &GoPrefix,
    strategy: AllocationStrategy,
) -> Result<GoAddr> {
    let network = prefix_network(prefix);

    let mut ip = match strategy {
        AllocationStrategy::Sequential => match prev.and_then(addr_next) {
            Some(next) => next,
            // Go's zero address is in no prefix, so the walk starts over at
            // the prefix's first address.
            None => network.clone(),
        },
        AllocationStrategy::Random => {
            random_next(prefix).map_err(|error| DbError::wrapped("getting random IP", error))?
        }
    };

    // A candidate outside the prefix restarts at the prefix's first address.
    if !prefix_contains(prefix, &ip) {
        ip = network.clone();
    }

    // The via range is a /64 the client reads as IPv4 routes mapped into
    // IPv6, never as a node's address: start past it, and cross it whole when
    // the walk reaches it, as one address at a time would never get across.
    ip = past_via(&ip);
    if !prefix_contains(prefix, &ip) {
        ip = network.clone();
    }

    let start = ip.clone();
    loop {
        if !used.contains(&ip) && !is_tailscale_reserved_ip(&ip) {
            used.insert(ip.clone());
            return Ok(ip);
        }

        ip = match addr_next(&ip) {
            Some(next) => past_via(&next),
            // Go's zero address is in no prefix: the walk wraps.
            None => network.clone(),
        };

        // Wrap so the addresses freed behind the cursor can be reused.
        if !prefix_contains(prefix, &ip) {
            ip = network.clone();
        }

        if ip == start {
            return Err(DbError::CouldNotAllocateIp);
        }
    }
}

/// `pastVia` (`hscontrol/db/ip.go:267-273`): the address, unless it is inside
/// the via range, in which case it is the first address after the whole range.
fn past_via(addr: &GoAddr) -> GoAddr {
    let via = &*VIA;
    if prefix_contains(via, addr) {
        let last = prefix_last(via);
        return match addr_next(&last) {
            Some(next) => next,
            // INFALLIBLE: the via range is a /64, so it ends inside the family.
            None => unreachable!("the via range ends inside the IPv6 family"),
        };
    }

    addr.clone()
}

/// `isTailscaleReservedIP` (`hscontrol/db/ip.go:325-329`): the single
/// addresses no node may hold.
///
/// The via range is not among them: the walk jumps it whole
/// ([`past_via`]), as one address at a time would never get across.
fn is_tailscale_reserved_ip(addr: &GoAddr) -> bool {
    prefix_contains(&CHROME_OS_VM, addr) || *addr == *SERVICE_IP || *addr == *SERVICE_IPV6
}

/// `randomNext` (`hscontrol/db/ip.go:275-320`): a random address in the prefix,
/// drawn from the OS entropy source.
///
/// The bound is exclusive, so the top address of the prefix is never drawn.
fn random_next(prefix: &GoPrefix) -> Result<GoAddr> {
    let (from_bytes, width) = addr_bytes(&prefix_network(prefix));
    let (to_bytes, _) = addr_bytes(&prefix_last(prefix));

    // The address of an IPv4 prefix sits in the low bytes, so the value is
    // the one of those bytes and not the one of the whole 128-bit word.
    let shift = (16 - width) * 8;
    let from = u128::from_be_bytes(from_bytes) >> shift;
    let to = u128::from_be_bytes(to_bytes) >> shift;

    // The size of the range: "max" is "to - from" (`hscontrol/db/ip.go:287`).
    let max = to - from;

    // A single-address prefix (/32 or /128) has from == to, so the range is
    // empty and the sole address is the answer (`hscontrol/db/ip.go:291-293`).
    if max == 0 {
        return Ok(prefix_network(prefix));
    }

    let out = random_below(max)?;
    let value = from + out;

    // `big.Int.Bytes()` strips the leading zeros, so the value is padded to
    // the prefix's address width (`hscontrol/db/ip.go:302-305`).
    let bytes = value.to_be_bytes();
    let ip = addr_from_bytes(&bytes[16 - width..]).ok_or(DbError::GeneratedIpBytesInvalid)?;

    if !prefix_contains(prefix, &ip) {
        return Err(DbError::GeneratedIpNotInPrefix {
            ip: ip.to_string(),
            prefix: prefix.to_string(),
        });
    }

    Ok(ip)
}

/// A uniform value in `[0, max)`, drawn from the OS entropy source, the way
/// Go's `crypto/rand.Int` draws one (`hscontrol/db/ip.go:295`).
fn random_below(max: u128) -> Result<u128> {
    let bits = 128 - max.leading_zeros();
    let width = bits.div_ceil(8) as usize;
    let mut buffer = vec![0_u8; width];

    // The number of bits of the most significant byte that are kept, so that
    // a value above the bound is unlikely (`crypto/rand.Int`).
    let top = bits % 8;
    let mask = if top == 0 { 0xff_u8 } else { (1_u8 << top) - 1 };

    let mut rng = rand::rngs::OsRng;
    loop {
        rng.try_fill_bytes(&mut buffer).map_err(|error| {
            DbError::wrapped("generating random IP", DbError::Other(error.to_string()))
        })?;
        buffer[0] &= mask;

        let mut bytes = [0_u8; 16];
        bytes[16 - width..].copy_from_slice(&buffer);
        let value = u128::from_be_bytes(bytes);
        if value < max {
            return Ok(value);
        }
    }
}

/// `util.GetIPPrefixEndpoints` (`hscontrol/util/addr.go:128-132`): the
/// prefix's first and last address.
fn prefix_endpoints(prefix: &GoPrefix) -> (GoAddr, GoAddr) {
    (prefix_network(prefix), prefix_last(prefix))
}

/// `netip.Prefix.Masked().Addr()`: the prefix's network address.
fn prefix_network(prefix: &GoPrefix) -> GoAddr {
    let (mut bytes, width) = addr_bytes(prefix.addr());
    mask_bytes(&mut bytes, prefix.bits(), width);
    addr_from_bytes(&bytes[..width])
        // INFALLIBLE: the width is four or sixteen bytes, both of which
        // `addr_from_bytes` takes.
        .unwrap_or_else(|| unreachable!("a masked address has a valid width"))
}

/// `netipx.PrefixLastIP` (`go4.org/netipx/netipx.go:188-202`): the prefix's
/// last address.
fn prefix_last(prefix: &GoPrefix) -> GoAddr {
    let bits = prefix.bits() as usize;
    let (mut bytes, width) = addr_bytes(prefix.addr());

    if bits == width * 8 {
        // A single-IP prefix has no host bits to set.
        return prefix.addr().clone();
    }

    for (index, byte) in bytes[..width].iter_mut().enumerate() {
        let offset = index * 8;
        if offset >= bits {
            *byte = 0xff;
        } else if offset + 8 > bits {
            *byte |= 0xff_u8 >> (bits - offset);
        }
    }

    addr_from_bytes(&bytes[..width])
        // INFALLIBLE: the width is four or sixteen bytes, both of which
        // `addr_from_bytes` takes.
        .unwrap_or_else(|| unreachable!("the last address of a prefix has a valid width"))
}

/// `netip.Prefix.Contains` (`net/netip/netip.go:1419-1441`): whether the
/// network of the prefix includes the address.
fn prefix_contains(prefix: &GoPrefix, addr: &GoAddr) -> bool {
    // A prefix holds no zone, so an address with one is in no prefix.
    if addr.zone().is_some() {
        return false;
    }

    let (prefix_bytes, prefix_width) = addr_bytes(prefix.addr());
    let (addr_bytes, addr_width) = addr_bytes(addr);

    // An IPv4 address is never in an IPv6 prefix, and the other way round.
    if prefix_width != addr_width {
        return false;
    }

    let bits = prefix.bits() as usize;
    for (index, (prefix_byte, addr_byte)) in prefix_bytes[..prefix_width]
        .iter()
        .zip(addr_bytes[..prefix_width].iter())
        .enumerate()
    {
        let offset = index * 8;
        let keep = bits.saturating_sub(offset).min(8);
        let mask = if keep == 0 { 0 } else { 0xff_u8 << (8 - keep) };
        if prefix_byte & mask != addr_byte & mask {
            return false;
        }
    }

    true
}

/// Clears the bits of an address of `width` bytes after the first `bits`.
fn mask_bytes(bytes: &mut [u8], bits: u8, width: usize) {
    let bits = bits as usize;
    for (index, byte) in bytes[..width].iter_mut().enumerate() {
        let offset = index * 8;
        if offset >= bits {
            *byte = 0;
        } else if offset + 8 > bits {
            *byte &= 0xff_u8 << (8 - (bits - offset));
        }
    }
}

/// `netip.Addr.AsSlice()`: the address as four bytes for IPv4 and sixteen for
/// IPv6, together with that width.
fn addr_bytes(addr: &GoAddr) -> ([u8; 16], usize) {
    match addr.addr() {
        IpAddr::V4(addr) => {
            let mut bytes = [0_u8; 16];
            bytes[..4].copy_from_slice(&addr.octets());
            (bytes, 4)
        }
        IpAddr::V6(addr) => {
            let mut bytes = [0_u8; 16];
            bytes.copy_from_slice(&addr.octets());
            (bytes, 16)
        }
    }
}

/// `netip.AddrFromSlice` (`net/netip/netip.go:352-359`): the address of four
/// or sixteen bytes.
fn addr_from_bytes(bytes: &[u8]) -> Option<GoAddr> {
    match bytes.len() {
        4 => {
            let mut octets = [0_u8; 4];
            octets.copy_from_slice(bytes);
            Some(GoAddr::new(IpAddr::V4(Ipv4Addr::from(octets))))
        }
        16 => {
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(bytes);
            Some(GoAddr::new(IpAddr::V6(Ipv6Addr::from(octets))))
        }
        _ => None,
    }
}

/// `netip.Addr.Next` (`net/netip/netip.go:745-759`): the address after this
/// one, or `None` for Go's zero address when this is the last of its family.
fn addr_next(addr: &GoAddr) -> Option<GoAddr> {
    match addr.addr() {
        IpAddr::V4(addr) => {
            let octets = addr.octets();
            if octets == [255, 255, 255, 255] {
                return None;
            }
            let next = u32::from_be_bytes(octets).checked_add(1)?;
            Some(GoAddr::new(IpAddr::V4(Ipv4Addr::from(next.to_be_bytes()))))
        }
        IpAddr::V6(addr) => {
            let mut octets = addr.octets();
            if octets == [0xff_u8; 16] {
                return None;
            }
            for byte in octets.iter_mut().rev() {
                let (value, carry) = byte.overflowing_add(1);
                *byte = value;
                if !carry {
                    break;
                }
            }
            Some(GoAddr::new(IpAddr::V6(Ipv6Addr::from(octets))))
        }
    }
}

/// `netip.Addr.Prev` (`net/netip/netip.go:763-773`): the address before this
/// one, or `None` for Go's zero address when this is the first of its family.
#[must_use]
pub fn addr_prev(addr: &GoAddr) -> Option<GoAddr> {
    match addr.addr() {
        IpAddr::V4(addr) => {
            let octets = addr.octets();
            let value = u32::from_be_bytes(octets).checked_sub(1)?;
            Some(GoAddr::new(IpAddr::V4(Ipv4Addr::from(value.to_be_bytes()))))
        }
        IpAddr::V6(addr) => {
            let mut octets = addr.octets();
            if octets == [0_u8; 16] {
                return None;
            }
            for byte in octets.iter_mut().rev() {
                let (value, carry) = byte.overflowing_sub(1);
                *byte = value;
                if !carry {
                    break;
                }
            }
            Some(GoAddr::new(IpAddr::V6(Ipv6Addr::from(octets))))
        }
    }
}

/// A prefix the port builds from a literal of this file.
fn literal_prefix(text: &str) -> GoPrefix {
    match GoPrefix::parse(text) {
        Some(prefix) => prefix,
        // INFALLIBLE: the argument is a literal prefix of this file.
        None => unreachable!("{text} is a literal prefix"),
    }
}

/// An address the port builds from a literal of this file.
fn literal_addr(text: &str) -> GoAddr {
    match GoAddr::parse(text) {
        Some(addr) => addr,
        // INFALLIBLE: the argument is a literal address of this file.
        None => unreachable!("{text} is a literal address"),
    }
}

/// Go's `netip.ParseAddr` (`net/netip/netip.go:114-128`) with the error text
/// it gives (`net/netip/netip.go:146-152`).
///
/// The port needs the original's text, because the original wraps it:
/// `parsing IP address from database: %w`.
fn parse_go_addr(text: &str) -> std::result::Result<GoAddr, String> {
    // Go decides the family on the first '.', ':' or '%' it finds.
    let mut family = Family::None;
    for byte in text.bytes() {
        match byte {
            b'.' => {
                family = Family::IPv4;
                break;
            }
            b':' => {
                family = Family::IPv6;
                break;
            }
            b'%' => {
                family = Family::Zone;
                break;
            }
            _ => {}
        }
    }

    match family {
        Family::Zone => Err(parse_addr_error(text, "missing IPv6 address", None)),
        Family::None => Err(parse_addr_error(text, "unable to parse IP", None)),
        Family::IPv4 => parse_go_ipv4(text),
        Family::IPv6 => parse_go_ipv6(text),
    }
}

/// The family Go's parser reads an address as.
enum Family {
    /// Neither a '.' nor a ':' nor a '%'.
    None,
    /// The first of them is a '.'.
    IPv4,
    /// The first of them is a ':'.
    IPv6,
    /// The first of them is a '%'.
    Zone,
}

/// Go's `parseIPv4` and `parseIPv4Fields`
/// (`net/netip/netip.go:154-203`).
fn parse_go_ipv4(text: &str) -> std::result::Result<GoAddr, String> {
    let bytes = text.as_bytes();
    let mut fields = [0_u8; 4];
    let mut value: u32 = 0;
    let mut position: usize = 0;
    let mut digits: u32 = 0;

    for index in 0..bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_digit() {
            if digits == 1 && value == 0 {
                return Err(parse_addr_error(
                    text,
                    "IPv4 field has octet with leading zero",
                    None,
                ));
            }
            value = value * 10 + u32::from(byte - b'0');
            digits += 1;
            if value > 255 {
                return Err(parse_addr_error(text, "IPv4 field has value >255", None));
            }
        } else if byte == b'.' {
            if index == 0 || index == bytes.len() - 1 || bytes[index - 1] == b'.' {
                return Err(parse_addr_error(
                    text,
                    "IPv4 field must have at least one digit",
                    Some(&text[index..]),
                ));
            }
            if position == 3 {
                return Err(parse_addr_error(text, "IPv4 address too long", None));
            }
            fields[position] = u8::try_from(value)
                .map_err(|_| parse_addr_error(text, "IPv4 field has value >255", None))?;
            position += 1;
            value = 0;
            digits = 0;
        } else {
            return Err(parse_addr_error(
                text,
                "unexpected character",
                Some(&text[index..]),
            ));
        }
    }

    if position < 3 {
        return Err(parse_addr_error(text, "IPv4 address too short", None));
    }
    fields[3] = u8::try_from(value)
        .map_err(|_| parse_addr_error(text, "IPv4 field has value >255", None))?;

    Ok(GoAddr::new(IpAddr::V4(Ipv4Addr::from(fields))))
}

/// Go's `parseIPv6` (`net/netip/netip.go:205-343`).
fn parse_go_ipv6(text: &str) -> std::result::Result<GoAddr, String> {
    let mut zone = "";
    let mut body = text;
    if let Some(index) = text.find('%') {
        body = &text[..index];
        zone = &text[index + 1..];
        if zone.is_empty() {
            return Err(parse_addr_error(
                text,
                "zone must be a non-empty string",
                None,
            ));
        }
    }

    let mut ip = [0_u8; 16];
    let mut ellipsis: Option<usize> = None;
    let mut rest = body;

    if rest.len() >= 2 && rest.starts_with("::") {
        ellipsis = Some(0);
        rest = &rest[2..];
        if rest.is_empty() {
            return Ok(with_zone(Ipv6Addr::UNSPECIFIED, zone));
        }
    }

    let mut index: usize = 0;
    while index < 16 {
        let bytes = rest.as_bytes();
        let (accumulator, offset) = parse_hex_group(text, rest)?;

        if offset == 0 {
            return Err(parse_addr_error(
                text,
                "each colon-separated field must have at least one digit",
                Some(rest),
            ));
        }

        // A dot means the last two fields are an embedded IPv4 address.
        if offset < bytes.len() && bytes[offset] == b'.' {
            let address = parse_go_ipv6_embedded(text, zone, rest, index, ellipsis.is_some())?;
            ip[index..index + 4].copy_from_slice(&address);
            rest = "";
            index += 4;
            break;
        }

        ip[index] = u8::try_from(accumulator >> 8)
            .map_err(|_| parse_addr_error(text, "IPv6 field has value >=2^16", Some(rest)))?;
        ip[index + 1] = u8::try_from(accumulator & 0xff)
            .map_err(|_| parse_addr_error(text, "IPv6 field has value >=2^16", Some(rest)))?;
        index += 2;

        rest = &rest[offset..];
        if rest.is_empty() {
            break;
        }

        if !rest.starts_with(':') {
            return Err(parse_addr_error(
                text,
                "unexpected character, want colon",
                Some(rest),
            ));
        }
        if rest.len() == 1 {
            return Err(parse_addr_error(
                text,
                "colon must be followed by more characters",
                Some(rest),
            ));
        }
        rest = &rest[1..];

        if rest.starts_with(':') {
            if ellipsis.is_some() {
                return Err(parse_addr_error(text, "multiple :: in address", Some(rest)));
            }
            ellipsis = Some(index);
            rest = &rest[1..];
            if rest.is_empty() {
                break;
            }
        }
    }

    if !rest.is_empty() {
        return Err(parse_addr_error(
            text,
            "trailing garbage after address",
            Some(rest),
        ));
    }

    if index < 16 {
        ip = expand_ellipsis(text, ip, index, ellipsis)?;
    } else if ellipsis.is_some() {
        return Err(parse_addr_error(
            text,
            "the :: must expand to at least one field of zeros",
            None,
        ));
    }

    Ok(with_zone(Ipv6Addr::from(ip), zone))
}

/// The `::` of an IPv6 address: the fields after it move to the end and the
/// gap it stands for is zeroed (`net/netip/netip.go:302-320`).
fn expand_ellipsis(
    text: &str,
    ip: [u8; 16],
    index: usize,
    ellipsis: Option<usize>,
) -> std::result::Result<[u8; 16], String> {
    let Some(ellipsis) = ellipsis else {
        return Err(parse_addr_error(text, "address string too short", None));
    };

    let count = 16 - index;
    let mut shifted = ip;
    for position in (ellipsis..index).rev() {
        shifted[position + count] = shifted[position];
    }
    for byte in &mut shifted[ellipsis..ellipsis + count] {
        *byte = 0;
    }

    Ok(shifted)
}

/// Go's `netip.Addr.WithZone` (`net/netip/netip.go`): an empty zone is no
/// zone at all.
fn with_zone(addr: Ipv6Addr, zone: &str) -> GoAddr {
    if zone.is_empty() {
        GoAddr::new(IpAddr::V6(addr))
    } else {
        GoAddr::with_zone(IpAddr::V6(addr), zone)
    }
}

/// The IPv4 address an IPv6 address may end in (`net/netip/netip.go:270-297`).
fn parse_go_ipv6_embedded(
    text: &str,
    zone: &str,
    rest: &str,
    index: usize,
    has_ellipsis: bool,
) -> std::result::Result<[u8; 4], String> {
    if !has_ellipsis && index != 12 {
        return Err(parse_addr_error(
            text,
            "embedded IPv4 address must replace the final 2 fields of the address",
            Some(rest),
        ));
    }
    if index + 4 > 16 {
        return Err(parse_addr_error(
            text,
            "too many hex fields to fit an embedded IPv4 at the end of the address",
            Some(rest),
        ));
    }

    let end = text.len() - if zone.is_empty() { 0 } else { zone.len() + 1 };
    parse_go_ipv4_fields(text, end - rest.len(), end)
}

/// One group of an IPv6 address: the hexadecimal number and the offset it
/// ends at (`net/netip/netip.go:239-268`).
fn parse_hex_group(text: &str, rest: &str) -> std::result::Result<(u32, usize), String> {
    let bytes = rest.as_bytes();
    let mut offset: usize = 0;
    let mut accumulator: u32 = 0;

    while offset < bytes.len() {
        let byte = bytes[offset];
        let Some(digit) = hex_value(byte) else {
            break;
        };
        accumulator = (accumulator << 4) + u32::from(digit);
        if offset > 3 {
            return Err(parse_addr_error(
                text,
                "each group must have 4 or less digits",
                Some(rest),
            ));
        }
        if accumulator > u32::from(u16::MAX) {
            return Err(parse_addr_error(
                text,
                "IPv6 field has value >=2^16",
                Some(rest),
            ));
        }
        offset += 1;
    }

    Ok((accumulator, offset))
}

/// Go's `parseIPv4Fields` (`net/netip/netip.go:154-192`), for the IPv4
/// address an IPv6 address may end in.
fn parse_go_ipv4_fields(
    text: &str,
    from: usize,
    to: usize,
) -> std::result::Result<[u8; 4], String> {
    let bytes = &text.as_bytes()[from..to];
    let mut fields = [0_u8; 4];
    let mut value: u32 = 0;
    let mut position: usize = 0;
    let mut digits: u32 = 0;

    for index in 0..bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_digit() {
            if digits == 1 && value == 0 {
                return Err(parse_addr_error(
                    text,
                    "IPv4 field has octet with leading zero",
                    None,
                ));
            }
            value = value * 10 + u32::from(byte - b'0');
            digits += 1;
            if value > 255 {
                return Err(parse_addr_error(text, "IPv4 field has value >255", None));
            }
        } else if byte == b'.' {
            if index == 0 || index == bytes.len() - 1 || bytes[index - 1] == b'.' {
                return Err(parse_addr_error(
                    text,
                    "IPv4 field must have at least one digit",
                    Some(&text[from + index..]),
                ));
            }
            if position == 3 {
                return Err(parse_addr_error(text, "IPv4 address too long", None));
            }
            fields[position] = u8::try_from(value)
                .map_err(|_| parse_addr_error(text, "IPv4 field has value >255", None))?;
            position += 1;
            value = 0;
            digits = 0;
        } else {
            return Err(parse_addr_error(
                text,
                "unexpected character",
                Some(&text[from + index..]),
            ));
        }
    }

    if position < 3 {
        return Err(parse_addr_error(text, "IPv4 address too short", None));
    }
    fields[3] = u8::try_from(value)
        .map_err(|_| parse_addr_error(text, "IPv4 field has value >255", None))?;

    Ok(fields)
}

/// The value of a hex digit, or `None` for anything else.
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Go's `parseAddrError.Error` (`net/netip/netip.go:146-152`).
fn parse_addr_error(text: &str, message: &str, at: Option<&str>) -> String {
    match at {
        Some(at) => format!("ParseAddr({text:?}): {message} (at {at:?})"),
        None => format!("ParseAddr({text:?}): {message}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The prefix of the CGNAT range (`tsaddr.CGNATRange()`).
    fn cgnat() -> GoPrefix {
        literal_prefix("100.64.0.0/10")
    }

    /// The Tailscale ULA range (`tsaddr.TailscaleULARange()`).
    fn ula() -> GoPrefix {
        literal_prefix("fd7a:115c:a1e0::/48")
    }

    /// The via range (`tsaddr.TailscaleViaRange()`).
    fn via() -> GoPrefix {
        literal_prefix(TAILSCALE_VIA_RANGE)
    }

    /// A prefix.
    fn prefix(text: &str) -> GoPrefix {
        literal_prefix(text)
    }

    /// An address.
    fn addr(text: &str) -> GoAddr {
        literal_addr(text)
    }

    /// The used pool of an allocator over a prefix, as the original seeds it.
    fn seeded(prefix: &GoPrefix) -> HashSet<GoAddr> {
        let mut used = HashSet::new();
        let (network, broadcast) = prefix_endpoints(prefix);
        used.insert(network);
        used.insert(broadcast);
        used
    }

    /// The lines the original's allocator prints for the scenarios below.
    ///
    /// The oracle is the Go original: `hscontrol/db/ip.go` copied verbatim
    /// into a program that prints what it hands out.
    const GO_ORACLE: &str = "\
A next 100.64.0.2 fd7a:115c:a1e0::2
A next 100.64.0.3 fd7a:115c:a1e0::3
A next 100.64.0.4 fd7a:115c:a1e0::4
A next 100.64.0.5 fd7a:115c:a1e0::5
B next 100.64.0.1 -
B next 100.64.0.2 -
B next 100.64.0.3 -
B next 100.64.0.4 -
B next 100.64.0.5 -
B next 100.64.0.6 -
B next error allocating IPv4 address: failed to allocate IP
B next error allocating IPv4 address: failed to allocate IP
B next 100.64.0.1 -
B next error allocating IPv4 address: failed to allocate IP
B next error allocating IPv4 address: failed to allocate IP
B next 100.64.0.4 -
B next 100.64.0.0 -
B next error allocating IPv4 address: failed to allocate IP
C quad100 100.100.100.101 <nil>
C quad53 fd7a:115c:a1e0::54 <nil>
C chrome 100.115.94.0 <nil>
C via fd7a:115c:a1e0:b1b:: <nil>
D next error allocating IPv6 address: failed to allocate IP
D next error allocating IPv6 address: failed to allocate IP
D next - fd7a:115c:a1e0:b1b::
D next - fd7a:115c:a1e0:b1b::1
D next - fd7a:115c:a1e0:b1b::2
D next - fd7a:115c:a1e0:b1b::3
E wrap fd7a:115c:a1e0:b1b:: <nil>
F next error allocating IPv6 address: failed to allocate IP
G next error allocating IPv6 address: failed to allocate IP
G release 100.64.0.1 <nil>
H random drawn=2000 v4=100.64.0.0..100.127.255.255 v6=fd7a:115c:a1e0::..fd7a:115c:a1e0:ffff:ffff:ffff:ffff:ffff";

    /// The lines this port prints for the scenarios of the oracle.
    fn oracle_lines() -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();

        oracle_a(&mut lines);
        oracle_b(&mut lines);
        oracle_c(&mut lines);
        oracle_d(&mut lines);
        oracle_e(&mut lines);
        oracle_f(&mut lines);
        oracle_g(&mut lines);
        oracle_h(&mut lines);

        lines
    }

    /// A: the seeded database: the node holds `100.64.0.1` and
    /// `fd7a:115c:a1e0::1`.
    fn oracle_a(lines: &mut Vec<String>) {
        let mut allocator = IpAllocator::without_database(
            Some(cgnat()),
            Some(ula()),
            AllocationStrategy::Sequential,
        );
        allocator.used.insert(addr("100.64.0.1"));
        allocator.used.insert(addr("fd7a:115c:a1e0::1"));

        for _ in 0..4 {
            lines.push(next_line("A", &mut allocator));
        }
    }

    /// B: the hole behind the cursor is reused only after the wrap.
    fn oracle_b(lines: &mut Vec<String>) {
        let mut allocator = IpAllocator::without_database(
            Some(prefix("100.64.0.0/29")),
            None,
            AllocationStrategy::Sequential,
        );

        for _ in 0..8 {
            lines.push(next_line("B", &mut allocator));
        }

        allocator.free_ips(&[addr("100.64.0.1")]);
        for _ in 0..3 {
            lines.push(next_line("B", &mut allocator));
        }

        allocator.free_ips(&[addr("100.64.0.0"), addr("100.64.0.4")]);
        for _ in 0..3 {
            lines.push(next_line("B", &mut allocator));
        }
    }

    /// C: the reserved addresses.
    fn oracle_c(lines: &mut Vec<String>) {
        let mut used = seeded(&cgnat());
        lines.push(result_line(
            "C quad100",
            walk(
                &mut used,
                Some(&addr("100.100.100.99")),
                &cgnat(),
                AllocationStrategy::Sequential,
            ),
        ));

        let mut used = seeded(&ula());
        lines.push(result_line(
            "C quad53",
            walk(
                &mut used,
                Some(&addr("fd7a:115c:a1e0::52")),
                &ula(),
                AllocationStrategy::Sequential,
            ),
        ));

        let mut used = seeded(&cgnat());
        lines.push(result_line(
            "C chrome",
            walk(
                &mut used,
                Some(&addr("100.115.91.255")),
                &cgnat(),
                AllocationStrategy::Sequential,
            ),
        ));

        let mut used = seeded(&ula());
        lines.push(result_line(
            "C via",
            walk(
                &mut used,
                Some(&addr("fd7a:115c:a1e0:b19:ffff:ffff:ffff:ffff")),
                &ula(),
                AllocationStrategy::Sequential,
            ),
        ));
    }

    /// D: the via range.
    fn oracle_d(lines: &mut Vec<String>) {
        let mut allocator =
            IpAllocator::without_database(None, Some(via()), AllocationStrategy::Sequential);
        for _ in 0..2 {
            lines.push(next_line("D", &mut allocator));
        }

        let mut allocator = IpAllocator::without_database(
            None,
            Some(overlapping()),
            AllocationStrategy::Sequential,
        );
        for _ in 0..4 {
            lines.push(next_line("D", &mut allocator));
        }
    }

    /// E: the wrap over the via range.
    fn oracle_e(lines: &mut Vec<String>) {
        let overlapping = overlapping();
        let mut used = seeded(&overlapping);

        let top = prefix_last(&overlapping);
        let second = addr_prev(&top).expect("an address");
        let third = addr_prev(&second).expect("an address");
        used.insert(top.clone());
        used.insert(second.clone());
        used.insert(third.clone());

        lines.push(result_line(
            "E wrap",
            walk(
                &mut used,
                Some(&third),
                &overlapping,
                AllocationStrategy::Sequential,
            ),
        ));
    }

    /// F: a tiny prefix is exhausted.
    fn oracle_f(lines: &mut Vec<String>) {
        let mut allocator = IpAllocator::without_database(
            None,
            Some(prefix("fd7a:115c:a1e0::/127")),
            AllocationStrategy::Sequential,
        );
        lines.push(next_line("F", &mut allocator));
    }

    /// G: the IPv4 address is released when the IPv6 allocation fails.
    fn oracle_g(lines: &mut Vec<String>) {
        let prefix4 = prefix("100.64.0.0/30");
        let mut allocator = IpAllocator::without_database(
            Some(prefix4.clone()),
            Some(prefix("fd7a:115c:a1e0::/127")),
            AllocationStrategy::Sequential,
        );
        lines.push(next_line("G", &mut allocator));
        lines.push(result_line(
            "G release",
            allocate_next(
                &mut allocator.used,
                &mut allocator.prev4,
                &prefix4,
                AllocationStrategy::Sequential,
            ),
        ));
    }

    /// H: the random strategy stays inside the prefix.
    fn oracle_h(lines: &mut Vec<String>) {
        let mut allocator =
            IpAllocator::without_database(Some(cgnat()), Some(ula()), AllocationStrategy::Random);

        let mut drawn = 0;
        for _ in 0..2000 {
            if allocator.next().is_err() {
                break;
            }
            drawn += 1;
        }

        let (from4, to4) = prefix_endpoints(&cgnat());
        let (from6, to6) = prefix_endpoints(&ula());
        lines.push(format!(
            "H random drawn={drawn} v4={from4}..{to4} v6={from6}..{to6}"
        ));
    }

    /// A /63 whose first half is the via range.
    fn overlapping() -> GoPrefix {
        GoPrefix::new(addr("fd7a:115c:a1e0:b1a::"), 63).expect("a prefix")
    }

    /// The line the allocator's next address makes.
    fn next_line(name: &str, allocator: &mut IpAllocator) -> String {
        match allocator.next() {
            Ok((v4, v6)) => format!("{name} next {} {}", show(v4.as_ref()), show(v6.as_ref())),
            Err(error) => format!("{name} next error {error}"),
        }
    }

    /// The line one address makes.
    fn result_line(name: &str, result: Result<GoAddr>) -> String {
        match result {
            Ok(addr) => format!("{name} {addr} <nil>"),
            Err(error) => format!("{name} - {error}"),
        }
    }

    /// An address, or the original's "-" for none.
    fn show(addr: Option<&GoAddr>) -> String {
        match addr {
            Some(addr) => addr.to_string(),
            None => "-".to_owned(),
        }
    }

    #[test]
    fn the_walk_is_the_originals_walk() {
        assert_eq!(oracle_lines().join("\n"), GO_ORACLE);
    }

    #[test]
    fn the_walk_hands_out_the_addresses_in_order() {
        let prefix = cgnat();
        let mut used = seeded(&prefix);

        let mut handed_out = Vec::new();
        let mut previous = prefix_network(&prefix);
        for _ in 0..4 {
            let next = walk(
                &mut used,
                Some(&previous),
                &prefix,
                AllocationStrategy::Sequential,
            )
            .expect("an address");
            handed_out.push(next.to_string());
            previous = next;
        }

        assert_eq!(
            handed_out,
            ["100.64.0.1", "100.64.0.2", "100.64.0.3", "100.64.0.4"]
        );
    }

    #[test]
    fn the_sequential_walk_reuses_a_freed_address_only_after_the_wrap() {
        // The original's test (`hscontrol/db/ip_test.go:89-119`).
        let prefix = literal_prefix("100.64.0.0/29");
        let mut allocator =
            IpAllocator::without_database(Some(prefix), None, AllocationStrategy::Sequential);

        let mut issued = Vec::new();
        for _ in 0..6 {
            let (v4, _) = allocator.next().expect("an address");
            issued.push(v4.expect("an IPv4 address"));
        }
        assert_eq!(
            issued
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<String>>(),
            [
                "100.64.0.1",
                "100.64.0.2",
                "100.64.0.3",
                "100.64.0.4",
                "100.64.0.5",
                "100.64.0.6"
            ]
        );

        let error = allocator.next().expect_err("the prefix is full");
        assert!(is_could_not_allocate_ip(&error));

        // The hole behind the cursor is not used until the walk wraps.
        allocator.free_ips(&[issued[1].clone()]);
        let (v4, _) = allocator.next().expect("an address");
        assert_eq!(v4, Some(issued[1].clone()));

        allocator.free_ips(&[issued[0].clone(), issued[4].clone()]);
        let (v4, _) = allocator.next().expect("an address");
        assert_eq!(v4, Some(issued[4].clone()), "advance before wrapping");
        let (v4, _) = allocator.next().expect("an address");
        assert_eq!(v4, Some(issued[0].clone()));
    }

    #[test]
    fn the_reserved_addresses_are_never_handed_out() {
        // The original's test (`hscontrol/db/ip_test.go:591-631`).
        let prefix = cgnat();
        let mut used = seeded(&prefix);

        let next = walk(
            &mut used,
            Some(&addr("100.100.100.99")),
            &prefix,
            AllocationStrategy::Sequential,
        )
        .expect("an address");
        assert_eq!(next.to_string(), "100.100.100.101");

        let prefix = ula();
        let mut used = seeded(&prefix);
        let next = walk(
            &mut used,
            Some(&addr("fd7a:115c:a1e0::52")),
            &prefix,
            AllocationStrategy::Sequential,
        )
        .expect("an address");
        assert_eq!(next.to_string(), "fd7a:115c:a1e0::54");

        let prefix = cgnat();
        let mut used = seeded(&prefix);
        let next = walk(
            &mut used,
            Some(&addr("100.115.91.255")),
            &prefix,
            AllocationStrategy::Sequential,
        )
        .expect("an address");
        assert_eq!(next.to_string(), "100.115.94.0");
    }

    #[test]
    fn the_walk_crosses_the_via_range_whole() {
        // The original's test (`hscontrol/db/ip_test.go:38-87`).
        let prefix = via();
        let mut allocator =
            IpAllocator::without_database(Some(prefix), None, AllocationStrategy::Sequential);
        let error = allocator
            .next()
            .expect_err("the via range holds no address");
        assert!(is_could_not_allocate_ip(&error));

        // A /63 whose first half is the via range.
        let overlapping = GoPrefix::new(addr("fd7a:115c:a1e0:b1a::"), 63).expect("a prefix");
        let mut allocator =
            IpAllocator::without_database(Some(overlapping), None, AllocationStrategy::Sequential);

        let (v4, _) = allocator.next().expect("an address");
        assert_eq!(
            v4.map(|a| a.to_string()).as_deref(),
            Some("fd7a:115c:a1e0:b1b::"),
            "the walk starts past the range, not inside it"
        );

        for _ in 0..8 {
            let (v4, _) = allocator.next().expect("an address");
            let v4 = v4.expect("an IPv4 address");
            assert!(
                !prefix_contains(&via(), &v4),
                "an address in the via range is a route, never a node's"
            );
        }
    }

    #[test]
    fn a_wrapped_walk_hands_out_the_address_past_the_via_range() {
        // The original's test (`hscontrol/db/ip_test.go:72-86`).
        let overlapping = GoPrefix::new(addr("fd7a:115c:a1e0:b1a::"), 63).expect("a prefix");
        let mut used = seeded(&overlapping);

        let top = prefix_last(&overlapping);
        let second = addr_prev(&top).expect("an address");
        let third = addr_prev(&second).expect("an address");
        used.insert(top.clone());
        used.insert(second.clone());
        used.insert(third.clone());

        let next = walk(
            &mut used,
            Some(&third),
            &overlapping,
            AllocationStrategy::Sequential,
        )
        .expect("an address");
        assert_eq!(
            next.to_string(),
            "fd7a:115c:a1e0:b1b::",
            "a wrapped walk hands out the address past the range, not the range's first"
        );
    }

    #[test]
    fn a_tiny_prefix_is_exhausted() {
        // The original's test (`hscontrol/db/ip_test.go:635-641`).
        let prefix = literal_prefix("fd7a:115c:a1e0::/127");
        let mut allocator =
            IpAllocator::without_database(None, Some(prefix), AllocationStrategy::Sequential);

        let error = allocator.next().expect_err("the prefix is full");
        assert!(is_could_not_allocate_ip(&error));
        assert_eq!(
            error.to_string(),
            "allocating IPv6 address: failed to allocate IP"
        );
    }

    #[test]
    fn the_ipv4_address_is_released_when_the_ipv6_allocation_fails() {
        // The original's test (`hscontrol/db/ip_test.go:647-689`).
        for strategy in [AllocationStrategy::Sequential, AllocationStrategy::Random] {
            let prefix4 = literal_prefix("100.64.0.0/30");
            let prefix6 = literal_prefix("fd7a:115c:a1e0::/127");
            let mut allocator =
                IpAllocator::without_database(Some(prefix4.clone()), Some(prefix6), strategy);

            let error = allocator.next().expect_err("the IPv6 prefix is full");
            assert!(is_could_not_allocate_ip(&error));

            // The IPv4 address was released and the cursor put back, so both
            // free addresses of the /30 are still there.
            let mut handed_out = Vec::new();
            for _ in 0..2 {
                let next = allocate_next(
                    &mut allocator.used,
                    &mut allocator.prev4,
                    &prefix4,
                    strategy,
                )
                .expect("an address");
                handed_out.push(next.to_string());
            }
            handed_out.sort();
            assert_eq!(handed_out, ["100.64.0.1", "100.64.0.2"]);
        }
    }

    #[test]
    fn the_random_start_stays_inside_the_prefix() {
        let prefix = cgnat();
        let top = prefix_last(&prefix);

        for _ in 0..100 {
            let addr = random_next(&prefix).expect("an address");
            assert!(prefix_contains(&prefix, &addr), "{addr} is in the prefix");
            assert_ne!(addr.to_string(), top.to_string(), "the bound is exclusive");
        }
    }

    #[test]
    fn a_single_address_prefix_hands_out_its_only_address() {
        let prefix = literal_prefix("100.64.0.7/32");
        let addr = random_next(&prefix).expect("an address");
        assert_eq!(addr.to_string(), "100.64.0.7");
    }

    #[test]
    fn the_prefix_endpoints_are_the_network_and_the_last_address() {
        let (network, broadcast) = prefix_endpoints(&cgnat());
        assert_eq!(network.to_string(), "100.64.0.0");
        assert_eq!(broadcast.to_string(), "100.127.255.255");

        let (network, broadcast) = prefix_endpoints(&ula());
        assert_eq!(network.to_string(), "fd7a:115c:a1e0::");
        assert_eq!(
            broadcast.to_string(),
            "fd7a:115c:a1e0:ffff:ffff:ffff:ffff:ffff"
        );
    }

    #[test]
    fn a_prefix_holds_only_its_own_family() {
        assert!(prefix_contains(&cgnat(), &addr("100.64.0.1")));
        assert!(!prefix_contains(&cgnat(), &addr("100.128.0.1")));
        assert!(!prefix_contains(&cgnat(), &addr("fd7a:115c:a1e0::1")));
        assert!(prefix_contains(&ula(), &addr("fd7a:115c:a1e0::1")));
        assert!(!prefix_contains(&ula(), &addr("fd7a:115c:a1e1::1")));
        // An address with a zone is in no prefix.
        assert!(!prefix_contains(
            &ula(),
            &GoAddr::with_zone(
                std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                "eth0"
            )
        ));
    }

    #[test]
    fn an_unmasked_prefix_is_masked_for_the_walk() {
        let prefix = GoPrefix::parse("100.64.0.5/10").expect("a prefix");
        let (network, broadcast) = prefix_endpoints(&prefix);
        assert_eq!(network.to_string(), "100.64.0.0");
        assert_eq!(broadcast.to_string(), "100.127.255.255");
        assert!(prefix_contains(&prefix, &addr("100.100.0.1")));
        assert!(!prefix_contains(&prefix, &addr("100.128.0.1")));
    }

    #[test]
    fn the_addresses_are_parsed_as_go_parses_them() {
        assert_eq!(
            parse_go_addr("100.64.0.1").expect("an address").to_string(),
            "100.64.0.1"
        );
        assert_eq!(
            parse_go_addr("fd7a:115c:a1e0::1")
                .expect("an address")
                .to_string(),
            "fd7a:115c:a1e0::1"
        );
        assert_eq!(
            parse_go_addr("fe80::1%eth0")
                .expect("an address")
                .to_string(),
            "fe80::1%eth0"
        );

        assert_eq!(
            parse_go_addr("nonsense").expect_err("not an address"),
            "ParseAddr(\"nonsense\"): unable to parse IP"
        );
        assert_eq!(
            parse_go_addr("100.64.0.256").expect_err("not an address"),
            "ParseAddr(\"100.64.0.256\"): IPv4 field has value >255"
        );
        assert_eq!(
            parse_go_addr("010.64.0.1").expect_err("not an address"),
            "ParseAddr(\"010.64.0.1\"): IPv4 field has octet with leading zero"
        );
        assert_eq!(
            parse_go_addr("100.64.0").expect_err("not an address"),
            "ParseAddr(\"100.64.0\"): IPv4 address too short"
        );
        assert_eq!(
            parse_go_addr("100.64.0.1%eth0").expect_err("not an address"),
            "ParseAddr(\"100.64.0.1%eth0\"): unexpected character (at \"%eth0\")"
        );
        assert_eq!(
            parse_go_addr("fd7a::1::2").expect_err("not an address"),
            "ParseAddr(\"fd7a::1::2\"): multiple :: in address (at \":2\")"
        );
        assert_eq!(
            parse_go_addr("fe80::1%").expect_err("not an address"),
            "ParseAddr(\"fe80::1%\"): zone must be a non-empty string"
        );
    }

    #[test]
    fn the_next_and_the_previous_address_are_go_s() {
        assert_eq!(
            addr_next(&addr("100.64.0.1"))
                .expect("an address")
                .to_string(),
            "100.64.0.2"
        );
        assert_eq!(
            addr_next(&addr("100.255.255.255"))
                .expect("an address")
                .to_string(),
            "101.0.0.0"
        );
        assert_eq!(addr_next(&addr("255.255.255.255")), None);
        assert_eq!(
            addr_prev(&addr("100.64.0.1"))
                .expect("an address")
                .to_string(),
            "100.64.0.0"
        );
        assert_eq!(addr_prev(&addr("0.0.0.0")), None);
        assert_eq!(
            addr_next(&addr("fd7a:115c:a1e0::1"))
                .expect("an address")
                .to_string(),
            "fd7a:115c:a1e0::2"
        );
        assert_eq!(
            addr_next(&addr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")),
            None
        );
        assert_eq!(addr_prev(&addr("::")), None);
    }
}
