//! Hands out addresses from the database's allocator, so the PostgreSQL half of
//! the proof can run the queries that read the addresses already in use.
//!
//! `IpAllocator::new` reads `nodes.ipv4` and `nodes.ipv6` and parses them; the
//! allocation itself is in memory. The SQLite side of that read is covered by
//! the crate's tests; this tool is how the PostgreSQL statements are run
//! against a server (`rust/harness/prove-db-pg.sh`).
//!
//! ```text
//! cargo run --example allocator -- '../harness/seed/db.sqlite' 100.64.0.0/10
//! cargo run --example allocator -- 'postgres://user@127.0.0.1:5432/headscale?sslmode=disable' \
//!     100.64.0.0/10 fd7a:115c:a1e0::/48
//! ```

use state_rs::codec::GoPrefix;
use state_rs::db::Database;
use state_rs::db::ip::{AllocationStrategy, IpAllocator};

type AllocatorResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::main(flavor = "current_thread")]
async fn main() -> AllocatorResult {
    let mut args = std::env::args().skip(1);

    let target = args.next().ok_or(
        "usage: allocator <path of the SQLite database, or a postgres:// DSN> \
         <IPv4 prefix> [IPv6 prefix] [count]",
    )?;
    let prefix4 = GoPrefix::parse(&args.next().ok_or("the IPv4 prefix is required")?)
        .ok_or("not an IPv4 prefix")?;
    let prefix6 = args
        .next()
        .filter(|text| !text.is_empty())
        .map(|text| GoPrefix::parse(&text).ok_or("not an IPv6 prefix"))
        .transpose()?;
    let count: usize = args
        .next()
        .map(|text| text.parse())
        .transpose()?
        .unwrap_or(1);

    let db = Database::open_target(&target, true).await?;
    let mut executor = db.executor();
    let mut allocator = IpAllocator::new(
        &mut executor,
        Some(prefix4),
        prefix6,
        AllocationStrategy::Sequential,
    )
    .await?;

    for _ in 0..count {
        let (ipv4, ipv6) = allocator.next()?;
        println!("ipv4={} ipv6={}", opt(ipv4), opt(ipv6));
    }

    Ok(())
}

fn opt(addr: Option<state_rs::codec::GoAddr>) -> String {
    addr.map_or_else(|| "none".to_owned(), |addr| addr.to_string())
}
