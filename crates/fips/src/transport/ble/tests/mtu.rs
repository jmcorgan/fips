//! The link MTU the transport reports for a pooled link, read without
//! waiting on the pool's lock.
//!
//! A child of the `ble` module, so it dials over a mock radio whose links
//! carry an MTU other than the configured one: a test whose link MTU equals
//! the configured MTU could not tell the link's value from the fallback.

use super::*;
use io::{MockBleIo, MockBleStream};

/// The link MTU of every mock link dialled at `at(n)`.
fn link_mtu_of(n: u8) -> u16 {
    256 * u16::from(n)
}

/// The link address `hci0/AA:BB:CC:DD:EE:0n`.
fn at(n: u8) -> TransportAddr {
    TransportAddr::from_string(&format!("hci0/AA:BB:CC:DD:EE:{n:02X}"))
}

/// The far ends of every link dialled, kept open so the links stay up and
/// nothing reads what is sent over them.
type FarEnds = Arc<std::sync::Mutex<Vec<MockBleStream>>>;

/// A transport over a mock radio that answers every dial, holding at most
/// `max` links.
fn transport(max: usize) -> (BleTransport<MockBleIo>, FarEnds) {
    let (tx, _rx) = tokio::sync::mpsc::channel(64);
    let near = BleAddr::parse("hci0/AA:BB:CC:DD:EE:01").unwrap();
    let io = MockBleIo::new("hci0", near.clone());
    let far: FarEnds = Arc::default();
    let kept = Arc::clone(&far);
    io.set_connect_handler(move |addr, _psm| {
        let (ours, theirs) =
            MockBleStream::pair(near.clone(), addr.clone(), link_mtu_of(addr.device[5]));
        kept.lock().unwrap().push(theirs);
        Ok(ours)
    });
    let config = BleConfig {
        max_connections: Some(max),
        ..BleConfig::default()
    };
    (
        BleTransport::new(TransportId::new(1), None, config, io, tx),
        far,
    )
}

/// While another task holds the pool's lock, the link MTU asked for
/// meanwhile is still the link's own.
#[tokio::test]
async fn a_held_pool_lock_does_not_hide_a_links_mtu() {
    let (t, _far) = transport(7);
    let addr = at(2);
    t.connect_inline(&addr).await.unwrap();
    let configured = t.config.mtu();
    assert_ne!(link_mtu_of(2), configured, "the test could not fail");
    assert_eq!(t.link_mtu(&addr), link_mtu_of(2));

    let _held = t.pool.lock().await;
    assert_eq!(
        t.link_mtu(&addr),
        link_mtu_of(2),
        "the configured MTU ({configured}) reported for a pooled link"
    );
}

#[tokio::test]
async fn an_address_with_no_link_reports_the_configured_mtu() {
    let (t, _far) = transport(7);
    assert_eq!(t.link_mtu(&at(2)), t.config.mtu());
}

#[tokio::test]
async fn a_closed_link_no_longer_reports_its_mtu() {
    let (t, _far) = transport(7);
    let addr = at(2);
    t.connect_inline(&addr).await.unwrap();
    assert_eq!(t.link_mtu(&addr), link_mtu_of(2));
    t.close_connection_async(&addr).await;
    assert_eq!(t.link_mtu(&addr), t.config.mtu());
}

/// The receive loop removes a link whose peer closed it.
#[tokio::test]
async fn a_link_its_peer_closed_no_longer_reports_its_mtu() {
    let (t, far) = transport(7);
    let addr = at(2);
    t.connect_inline(&addr).await.unwrap();
    assert_eq!(t.link_mtu(&addr), link_mtu_of(2));
    far.lock().unwrap().clear();
    for _ in 0..100 {
        if !t.has_connection(&addr).await {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(!t.has_connection(&addr).await, "the receive loop ended");
    assert_eq!(t.link_mtu(&addr), t.config.mtu());
}

/// A link evicted to make room for a newcomer leaves with its MTU.
#[tokio::test(start_paused = true)]
async fn an_evicted_link_no_longer_reports_its_mtu() {
    let (t, _far) = transport(1);
    t.connect_inline(&at(2)).await.unwrap();
    tokio::time::sleep(t.config.verify_grace()).await;
    t.connect_inline(&at(3)).await.unwrap();
    assert!(
        !t.has_connection(&at(2)).await,
        "the older link was evicted"
    );
    assert_eq!(t.link_mtu(&at(2)), t.config.mtu());
    assert_eq!(t.link_mtu(&at(3)), link_mtu_of(3));
}

/// A link its own writer removes after a failed write leaves with its MTU.
#[tokio::test]
async fn a_link_its_writer_removed_after_a_failed_write_no_longer_reports_its_mtu() {
    let (t, far) = transport(7);
    let addr = at(2);
    t.connect_inline(&addr).await.unwrap();
    assert_eq!(t.link_mtu(&addr), link_mtu_of(2));
    // Stop the receive loop, so the failed write is what removes the link.
    t.pool
        .lock()
        .await
        .get_mut(&addr)
        .and_then(|conn| conn.recv_task.take())
        .expect("precondition: the pooled link has a receive loop")
        .abort();
    far.lock().unwrap().clear();
    t.send_async(&addr, b"frame").await.unwrap();
    let stats = Arc::clone(&t.stats);
    assert!(
        crate::testutil::wait_until(
            || stats.snapshot().send_errors == 1,
            std::time::Duration::from_secs(2)
        )
        .await,
        "precondition: the write failed"
    );
    for _ in 0..100 {
        if !t.has_connection(&addr).await {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        !t.has_connection(&addr).await,
        "the writer removed its link"
    );
    assert_eq!(t.link_mtu(&addr), t.config.mtu());
}

/// A channel at `at(2)` with the given direction, id and MTU, for the
/// pool-level tests below.
fn channel(outbound: bool, id: u64, mtu: u16) -> pool::BleConnection<()> {
    pool::BleConnection {
        stream: (),
        send_tx: tokio::sync::mpsc::channel(1).0,
        path_tx: tokio::sync::mpsc::channel(1).0,
        send_task: None,
        recv_task: None,
        send_mtu: mtu,
        recv_mtu: mtu,
        established_at: tokio::time::Instant::now(),
        addr: BleAddr::parse("hci0/AA:BB:CC:DD:EE:02").unwrap(),
        outbound,
        id,
    }
}

/// A pool holding two channels at `at(2)`: an inbound one with MTU 512,
/// admitted first, and an outbound one with MTU 1024 held beside it.
fn two_held() -> (pool::ConnectionPool<()>, pool::LinkMtus) {
    let mut pool = pool::ConnectionPool::new(7, std::time::Duration::from_secs(10));
    let mtus = pool.mtus();
    let now = tokio::time::Instant::now();
    pool.insert(at(2), channel(false, 1, 512), now).unwrap();
    pool.insert(at(2), channel(true, 2, 1024), now).unwrap();
    assert_eq!(
        pool.held(&at(2)),
        vec![(1, false), (2, true)],
        "precondition: both channels are held"
    );
    assert_eq!(mtus.get(&at(2)), Some(512));
    (pool, mtus)
}

/// A settlement that retires the channel sends used leaves the address
/// reporting the MTU of the channel it kept.
#[tokio::test]
async fn a_settlement_that_retires_the_first_channel_reports_the_kept_channels_mtu() {
    let (mut pool, mtus) = two_held();
    assert_eq!(pool.settle(&at(2), true), vec![1]);
    assert_eq!(pool.get(&at(2)).map(|c| c.id), Some(2));
    assert_eq!(mtus.get(&at(2)), Some(1024));
}

/// When the channel sends used ends while another is held there, the
/// address reports the remaining channel's MTU rather than none.
#[tokio::test]
async fn the_first_channel_ending_reports_the_next_held_channels_mtu() {
    let (mut pool, mtus) = two_held();
    assert!(pool.remove_channel(&at(2), 1));
    assert_eq!(mtus.get(&at(2)), Some(1024));
    assert!(pool.remove_channel(&at(2), 2));
    assert_eq!(mtus.get(&at(2)), None);
}
