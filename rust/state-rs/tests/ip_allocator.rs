//! The allocator against the recording's seeded database.
//!
//! The seed is the database the original itself wrote
//! (`rust/harness/make-seed.sh`): it carries the schema and one registered
//! node with `100.64.0.1` and `fd7a:115c:a1e0::1`. Every test works on a seed
//! of its own, never on the seed itself; `tests/support/seed.rs` answers it on
//! SQLite and on PostgreSQL.

mod support;

use state_rs::codec::{GoAddr, GoPrefix};
use state_rs::db::Args;
use state_rs::db::ip::{AllocationStrategy, IpAllocator, backfill_node_ips};
use support::seed::{Access, SeedDb, seed};

/// The prefix the original is configured with in the recording.
const PREFIX4: &str = "100.64.0.0/10";
const PREFIX6: &str = "fd7a:115c:a1e0::/48";

/// The seed, open for writing.
async fn open_seed(name: &str) -> SeedDb {
    seed(name, Access::ReadWrite).await
}

/// A prefix.
fn prefix(text: &str) -> GoPrefix {
    GoPrefix::parse(text).expect("a prefix")
}

/// An address.
fn addr(text: &str) -> GoAddr {
    GoAddr::parse(text).expect("an address")
}

/// The addresses the seeded node holds.
fn seeded_addresses() -> [GoAddr; 2] {
    [addr("100.64.0.1"), addr("fd7a:115c:a1e0::1")]
}

#[tokio::test]
async fn the_allocator_hands_out_the_addresses_after_the_seeded_node() {
    let db = open_seed("next").await;

    let mut ex = db.executor();
    let mut allocator = IpAllocator::new(
        &mut ex,
        Some(prefix(PREFIX4)),
        Some(prefix(PREFIX6)),
        AllocationStrategy::Sequential,
    )
    .await
    .expect("an allocator");

    // The seeded node holds the first address of each family, so the next
    // ones are the second.
    let (v4, v6) = allocator.next().expect("an address");
    assert_eq!(v4.map(|a| a.to_string()).as_deref(), Some("100.64.0.2"));
    assert_eq!(
        v6.map(|a| a.to_string()).as_deref(),
        Some("fd7a:115c:a1e0::2")
    );

    let (v4, v6) = allocator.next().expect("an address");
    assert_eq!(v4.map(|a| a.to_string()).as_deref(), Some("100.64.0.3"));
    assert_eq!(
        v6.map(|a| a.to_string()).as_deref(),
        Some("fd7a:115c:a1e0::3")
    );
}

#[tokio::test]
async fn an_address_the_database_holds_is_never_handed_out() {
    let db = open_seed("in-use").await;

    let mut ex = db.executor();
    let mut allocator = IpAllocator::new(
        &mut ex,
        Some(prefix(PREFIX4)),
        Some(prefix(PREFIX6)),
        AllocationStrategy::Sequential,
    )
    .await
    .expect("an allocator");

    // The addresses the database holds are taken.
    for seeded in seeded_addresses() {
        assert!(
            allocator.in_use_for_testing(&seeded),
            "{seeded} is in the database"
        );
    }

    // And none of them is handed out again.
    let mut handed_out = Vec::new();
    for _ in 0..8 {
        let (v4, v6) = allocator.next().expect("an address");
        handed_out.push(v4.expect("an IPv4 address"));
        handed_out.push(v6.expect("an IPv6 address"));
    }

    for address in &handed_out {
        assert!(
            !seeded_addresses().contains(address),
            "{address} is in the database already"
        );
    }
}

#[tokio::test]
async fn the_backfill_removes_the_address_of_a_family_that_is_no_longer_configured() {
    let db = open_seed("backfill-remove").await;

    let mut ex = db.executor();
    let mut allocator = IpAllocator::new(
        &mut ex,
        Some(prefix(PREFIX4)),
        None,
        AllocationStrategy::Sequential,
    )
    .await
    .expect("an allocator");
    let changes = backfill_node_ips(&db, Some(&mut allocator))
        .await
        .expect("a backfill");

    assert_eq!(
        changes,
        ["removing IPv6 \"fd7a:115c:a1e0::1\" from Node(1) \"fake-1\""]
    );

    // The node keeps its IPv4 address and loses its IPv6 one.
    let rows = db
        .fetch_all(
            "SELECT ipv4, ipv6 FROM nodes WHERE id = ?",
            Args::new().int(1),
        )
        .await
        .expect("the node");
    let row = &rows[0];
    assert_eq!(
        row.opt_text("ipv4").expect("a column").as_deref(),
        Some("100.64.0.1")
    );
    assert_eq!(row.opt_text("ipv6").expect("a column"), None);
}

#[tokio::test]
async fn the_backfill_assigns_and_removes_in_the_originals_order() {
    let db = open_seed("backfill-order").await;

    let mut ex = db.executor();
    let mut allocator = IpAllocator::new(
        &mut ex,
        None,
        Some(prefix(PREFIX6)),
        AllocationStrategy::Sequential,
    )
    .await
    .expect("an allocator");
    // The node loses its IPv6 address, so that the backfill has one to
    // assign; the allocator has already read the database, so the address it
    // holds is still taken.
    db.execute(
        "UPDATE nodes SET ipv6 = NULL WHERE id = ?",
        Args::new().int(1),
    )
    .await
    .expect("the node");

    let changes = backfill_node_ips(&db, Some(&mut allocator))
        .await
        .expect("a backfill");

    // The original assigns the IPv6 address before it removes the IPv4 one
    // (`hscontrol/db/ip.go:378-395`).
    assert_eq!(
        changes,
        [
            "assigned IPv6 \"fd7a:115c:a1e0::2\" to Node(1) \"fake-1\"",
            "removing IPv4 \"100.64.0.1\" from Node(1) \"fake-1\"",
        ]
    );

    let rows = db
        .fetch_all(
            "SELECT ipv4, ipv6 FROM nodes WHERE id = ?",
            Args::new().int(1),
        )
        .await
        .expect("the node");
    let row = &rows[0];
    assert_eq!(row.opt_text("ipv4").expect("a column"), None);
    assert_eq!(
        row.opt_text("ipv6").expect("a column").as_deref(),
        Some("fd7a:115c:a1e0::2")
    );
}

#[tokio::test]
async fn the_backfill_without_an_allocator_is_refused() {
    let db = open_seed("backfill-nil").await;

    let error = backfill_node_ips(&db, None)
        .await
        .expect_err("no allocator");

    assert_eq!(error.to_string(), "backfilling IPs: ip allocator was nil");
    assert!(state_rs::db::ip::is_ip_allocator_nil(&error));
}

#[tokio::test]
async fn an_address_the_original_would_not_parse_is_reported() {
    let db = open_seed("bad-address").await;

    db.execute(
        "UPDATE nodes SET ipv4 = ? WHERE id = ?",
        Args::new().text("not an address").int(1),
    )
    .await
    .expect("the node");

    let mut ex = db.executor();
    let error = IpAllocator::new(
        &mut ex,
        Some(prefix(PREFIX4)),
        None,
        AllocationStrategy::Sequential,
    )
    .await
    .expect_err("an address the original would not accept");

    // The original's text: `parsing IP address from database: %w`, with Go's
    // `netip.ParseAddr` error inside.
    assert_eq!(
        error.to_string(),
        "parsing IP address from database: ParseAddr(\"not an address\"): unable to parse IP"
    );
}
