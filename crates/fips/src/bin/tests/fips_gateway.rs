//! Tests of the gateway's pool state write (`write_mark`).

use super::*;
use fips_core::identity::NodeAddr;
use std::net::Ipv6Addr;
use std::time::Duration;

/// A node address for index `i`.
fn node(i: u8) -> NodeAddr {
    let mut bytes = [0u8; 16];
    bytes[0] = 0x01;
    bytes[15] = i;
    NodeAddr::from_bytes(bytes)
}

/// The mesh address for index `i`, outside the pool prefix.
fn mesh(i: u8) -> Ipv6Addr {
    Ipv6Addr::new(0xfd9a, 0, 0, 0, 0, 0, 0, u16::from(i))
}

/// A seven-address pool restarted with every offset held for 30 s, its start
/// write confirmed and its reads taken, and the time just past the hold: the
/// first allocation then ends the hold and is refused for want of a write.
fn refused_pool() -> (Mutex<pool::VirtualIpPool>, Instant) {
    let t0 = Instant::now();
    let held = pool::PoolState {
        version: 1,
        pool: "fd01::/125".to_string(),
        total: 7,
        from: 1,
        span: 7,
        held: Vec::new(),
        hold_secs: 30,
    };
    let mut ip_pool =
        pool::VirtualIpPool::start("fd01::/125", 60, 60, pool::PoolStart::Restored(held), t0)
            .unwrap();
    let request = ip_pool.mark_request().unwrap();
    ip_pool.confirm_mark(&request);
    for k in 0..pool::MAX_ABSENT_READS {
        ip_pool.tick(
            t0 + Duration::from_secs(u64::from(k)),
            &pool::ConntrackSnapshot::empty_read(),
        );
    }
    let past = t0 + Duration::from_secs(31);
    assert!(matches!(
        ip_pool.allocate_at(node(1), mesh(1), "a.fips", past),
        Err(pool::PoolError::AwaitingMark)
    ));
    assert!(ip_pool.mark_request().is_some());
    (Mutex::new(ip_pool), past)
}

/// Save into `dir`, taken as tmpfs, the way the gateway saves into its state
/// directory.
fn save_into(
    dir: PathBuf,
) -> impl FnOnce(pool::PoolState) -> std::future::Ready<std::io::Result<()>> {
    move |request| std::future::ready(state::save(&dir, &request, |_| Ok(true)))
}

#[tokio::test]
async fn a_written_mark_lets_the_next_name_through_with_no_tick() {
    let (ip_pool, past) = refused_pool();
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("state");
    let mut log = state::SaveLog::default();

    write_mark(&ip_pool, &mut log, save_into(dir.clone())).await;

    assert!(
        matches!(
            state::load(&dir, "fd01::/125", 7),
            state::Loaded::Restored(written) if written.span > 0
        ),
        "a state with a stretch is on disk"
    );
    assert!(
        ip_pool
            .lock()
            .await
            .allocate_at(node(2), mesh(2), "b.fips", past)
            .is_ok(),
        "the confirmed write moved the mark"
    );
}

#[tokio::test]
async fn a_failed_write_turns_marks_off_so_names_are_not_refused() {
    let (ip_pool, past) = refused_pool();
    let mut log = state::SaveLog::default();

    write_mark(&ip_pool, &mut log, |_| {
        std::future::ready(Err(std::io::Error::other("disk full")))
    })
    .await;

    assert!(
        ip_pool
            .lock()
            .await
            .allocate_at(node(2), mesh(2), "b.fips", past)
            .is_ok(),
        "a failed write issues without marks, as the tick's failure always has"
    );
}

#[tokio::test]
async fn no_write_is_made_when_the_pool_asks_for_none() {
    // A pool wide enough that one write leaves more than the low-water mark
    // ahead of the cursor; a smaller one asks for a write on every call.
    let ip_pool = Mutex::new(
        pool::VirtualIpPool::start(
            "fd01::/112",
            60,
            60,
            pool::PoolStart::Fresh { offset: 1 },
            Instant::now(),
        )
        .unwrap(),
    );
    let root = tempfile::tempdir().unwrap();
    let mut log = state::SaveLog::default();
    write_mark(&ip_pool, &mut log, save_into(root.path().join("state"))).await;
    assert!(ip_pool.lock().await.mark_request().is_none());

    let mut called = false;
    write_mark(&ip_pool, &mut log, |_| {
        called = true;
        std::future::ready(Ok(()))
    })
    .await;

    assert!(
        !called,
        "nothing to write once the mark is far enough ahead"
    );
}
