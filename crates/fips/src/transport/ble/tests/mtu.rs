//! The link MTU the transport reports for a pooled link, read without
//! waiting on the pool's lock, and the channels closed unused because the
//! peer takes less than the least link MTU.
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

/// How a channel under test comes about.
#[derive(Clone, Copy, Debug)]
enum Opened {
    /// The peer dials in.
    Accepted,
    /// The node dials.
    Dialled,
    /// The scan loop probes an advertiser.
    Probed,
}

/// The public key of the secret key `[seed; 32]`.
fn pubkey(seed: u8) -> [u8; 32] {
    let secp = secp256k1::Secp256k1::new();
    let key = secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap();
    key.x_only_public_key(&secp).0.serialize()
}

/// The key exchange message of the peer whose key [`pubkey`] derives from
/// `seed`.
fn claim(seed: u8) -> Vec<u8> {
    let mut msg = vec![PUBKEY_EXCHANGE_PREFIX];
    msg.extend_from_slice(&pubkey(seed));
    msg
}

/// What became of a channel once both ends had concluded.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    /// Bytes the peer read first; 0 when the channel closed with none.
    written: usize,
    /// Whether the link was pooled.
    pooled: bool,
    /// Key exchanges counted as failed.
    failures: u64,
}

/// Open a channel of MTU `mtu` to a peer that answers the key exchange.
async fn opened(how: Opened, mtu: u16) -> Outcome {
    let (tx, _rx) = tokio::sync::mpsc::channel(64);
    let near = BleAddr::parse(at(1).as_str().unwrap()).unwrap();
    let peer = BleAddr::parse(at(2).as_str().unwrap()).unwrap();
    let io = MockBleIo::new("hci0", near.clone());
    let (far_tx, mut far) = tokio::sync::mpsc::unbounded_channel();
    let dialled_far = far_tx.clone();
    let us = near.clone();
    io.set_connect_handler(move |addr, _psm| {
        let (ours, theirs) = MockBleStream::pair(us.clone(), addr.clone(), mtu);
        let _ = dialled_far.send(theirs);
        Ok(ours)
    });
    let config = BleConfig {
        advertise: Some(false),
        ..BleConfig::default()
    };
    let mut t = BleTransport::new(TransportId::new(1), None, config, io, tx);
    t.set_local_pubkey(pubkey(1));
    t.start_async().await.unwrap();
    match how {
        Opened::Accepted => {
            let (ours, theirs) = MockBleStream::pair(near, peer.clone(), mtu);
            let _ = far_tx.send(theirs);
            t.io.inject_inbound(ours).await;
        }
        Opened::Dialled => t.connect_async(&at(2)).await.unwrap(),
        Opened::Probed => t.io.inject_scan_result(peer).await,
    }
    let theirs = far.recv().await.unwrap();
    // The channel may already be closed: that is what the read below tells.
    let _ = theirs.send(&claim(2)).await;
    let mut buf = [0u8; 64];
    let written = tokio::time::timeout(std::time::Duration::from_secs(1), theirs.recv(&mut buf))
        .await
        .expect("the channel carries the key exchange or closes")
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let outcome = Outcome {
        written,
        pooled: t.has_connection(&at(2)).await,
        failures: t.stats.snapshot().pubkey_exchange_failures,
    };
    t.stop_async().await.unwrap();
    outcome
}

/// A peer that takes fewer than 256 bytes at a time gets not even the key
/// exchange (FRC-1301 Section 6.5.2), whichever side opened the channel.
#[tokio::test(start_paused = true)]
async fn a_channel_whose_peer_takes_under_256_bytes_is_closed_with_nothing_sent() {
    let closed = Outcome {
        written: 0,
        pooled: false,
        failures: 1,
    };
    let mut wrong = Vec::new();
    for how in [Opened::Accepted, Opened::Dialled, Opened::Probed] {
        for mtu in [64, 255] {
            let got = opened(how, mtu).await;
            if got != closed {
                wrong.push(format!("{how:?} at {mtu}: {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test(start_paused = true)]
async fn a_channel_whose_peer_takes_256_bytes_is_kept() {
    let kept = Outcome {
        written: PUBKEY_EXCHANGE_SIZE,
        pooled: true,
        failures: 0,
    };
    for how in [Opened::Accepted, Opened::Dialled, Opened::Probed] {
        assert_eq!(opened(how, 256).await, kept, "{how:?}");
    }
}

/// A channel whose radio reports the given send and receive MTUs.
struct Reporting {
    inner: MockBleStream,
    send: u16,
    recv: u16,
}

impl BleStream for Reporting {
    async fn send(&self, data: &[u8]) -> Result<(), TransportError> {
        self.inner.send(data).await
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize, TransportError> {
        self.inner.recv(buf).await
    }

    fn send_mtu(&self) -> u16 {
        self.send
    }

    fn recv_mtu(&self) -> u16 {
        self.recv
    }

    fn remote_addr(&self) -> &BleAddr {
        self.inner.remote_addr()
    }
}

/// Whether an accepted channel whose radio reports `send` and `recv` is
/// pooled, its peer answering the key exchange.
async fn accepts(send: u16, recv: u16) -> bool {
    let near = BleAddr::parse(at(1).as_str().unwrap()).unwrap();
    let peer = BleAddr::parse(at(2).as_str().unwrap()).unwrap();
    let (inner, theirs) = MockBleStream::pair(near, peer, 2048);
    theirs.send(&claim(2)).await.unwrap();
    let (tx, _rx) = tokio::sync::mpsc::channel(64);
    let ours = pubkey(1);
    let pool = Arc::new(Mutex::new(ConnectionPool::new(
        7,
        BleConfig::default().verify_grace(),
    )));
    admit_inbound(
        Reporting { inner, send, recv },
        Arc::clone(&pool),
        tx,
        TransportId::new(1),
        Arc::new(BleStats::new()),
        Some(ours),
        local_node_of(Some(ours)),
        std::time::Duration::from_secs(10),
        Arc::new(NeighborBuffer::new(TransportId::new(1))),
    )
    .await;
    pool.lock().await.contains(&at(2))
}

/// Zero is a radio that does not know the MTU, not a peer that takes nothing.
#[tokio::test]
async fn a_channel_whose_radio_does_not_report_its_mtu_is_kept() {
    assert!(accepts(0, 2048).await);
}

/// What the peer takes is what counts, not what this node takes.
#[tokio::test]
async fn only_the_send_mtu_closes_a_channel() {
    assert!(accepts(2048, 200).await);
    assert!(!accepts(200, 2048).await);
}
