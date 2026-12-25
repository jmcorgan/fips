//! The window inside which two crossed channels are settled as a race: the
//! same 10 s at every node, whatever its connect timeout.
//!
//! A child of the `ble` module, so it drives `connect_async` over mock radios
//! and reads the pool. The clock is paused, so the gaps between channels take
//! no real time and are exact.

use super::*;
use io::{MockBleIo, MockBleStream};
use std::time::Duration;

/// The link address `hci0/AA:BB:CC:DD:EE:0n`.
fn at(n: u8) -> BleAddr {
    BleAddr::parse(&format!("hci0/AA:BB:CC:DD:EE:{n:02X}")).unwrap()
}

/// Two public keys, the one with the smaller node address first.
fn keys() -> [[u8; 32]; 2] {
    let secp = secp256k1::Secp256k1::new();
    let mut keys = [1u8, 2].map(|seed| {
        let key = secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap();
        key.x_only_public_key(&secp).0.serialize()
    });
    keys.sort_by_key(|key| local_node_of(Some(*key)));
    keys
}

/// Far ends of the channels a side has dialled, in dial order.
type FarEnds = tokio::sync::mpsc::UnboundedReceiver<MockBleStream>;

/// A started node with key `key` and the given connect timeout. Each channel
/// it dials appears at the far end as coming from `seen_as`.
async fn side(key: [u8; 32], timeout_ms: u64, seen_as: u8) -> (BleTransport<MockBleIo>, FarEnds) {
    let (tx, _rx) = tokio::sync::mpsc::channel(64);
    let io = MockBleIo::new("hci0", at(1));
    let (far_tx, far_rx) = tokio::sync::mpsc::unbounded_channel();
    io.set_connect_handler(move |addr, _psm| {
        let (ours, theirs) = MockBleStream::pair(at(seen_as), addr.clone(), 2048);
        far_tx
            .send(theirs)
            .map_err(|_| TransportError::ConnectionRefused)?;
        Ok(ours)
    });
    let config = BleConfig {
        scan: Some(false),
        advertise: Some(false),
        connect_timeout_ms: Some(timeout_ms),
        ..BleConfig::default()
    };
    let mut t = BleTransport::new(TransportId::new(1), None, config, io, tx);
    t.set_local_pubkey(key);
    t.start_async().await.unwrap();
    (t, far_rx)
}

/// Carry what each of two channel ends reads to the other, starting after
/// `hold`, until one closes.
async fn relay(a: MockBleStream, b: MockBleStream, hold: Duration) {
    tokio::time::sleep(hold).await;
    let (mut from_a, mut from_b) = ([0u8; 2048], [0u8; 2048]);
    loop {
        let (to, frame) = tokio::select! {
            read = a.recv(&mut from_a) => (&b, &from_a[..read.unwrap_or(0)]),
            read = b.recv(&mut from_b) => (&a, &from_b[..read.unwrap_or(0)]),
        };
        if frame.is_empty() || to.send(frame).await.is_err() {
            return;
        }
    }
}

/// `from` dials `to` at address `dialled`, over a channel that carries
/// nothing for the first `hold`, and both ends conclude.
async fn dial(
    from: &BleTransport<MockBleIo>,
    far: &mut FarEnds,
    to: &BleTransport<MockBleIo>,
    dialled: u8,
    hold: Duration,
) {
    from.connect_async(&at(dialled).to_transport_addr())
        .await
        .unwrap();
    let near_end = far.recv().await.unwrap();
    let seen_as = near_end.remote_addr().clone();
    let (inbound, far_end) = MockBleStream::pair(at(dialled), seen_as, 2048);
    tokio::spawn(relay(near_end, far_end, hold));
    to.io.inject_inbound(inbound).await;
    tokio::time::sleep(hold + Duration::from_millis(100)).await;
}

/// Each pooled link's address and whether this side dialled it, by address.
async fn links(t: &BleTransport<MockBleIo>) -> Vec<(String, bool)> {
    let pool = t.pool.lock().await;
    let mut links: Vec<_> = pool
        .addrs()
        .iter()
        .map(|a| (a.to_string(), pool.get(a).unwrap().outbound))
        .collect();
    links.sort();
    links
}

/// The links the smaller and the larger node hold after a crossed dial.
type Kept = (Vec<(String, bool)>, Vec<(String, bool)>);

/// A crossed dial: the larger node's channel completes, `gap` later the
/// smaller node opens its own, and that one's key exchange takes `hold`. The
/// smaller sees the larger dial in from a rotated address, 3, and dials it
/// at 2; the larger knows the smaller at 1 alone.
async fn crossed(smaller_ms: u64, larger_ms: u64, gap: Duration, hold: Duration) -> Kept {
    let [small_key, large_key] = keys();
    let (smaller, mut small_far) = side(small_key, smaller_ms, 1).await;
    let (larger, mut large_far) = side(large_key, larger_ms, 3).await;
    dial(&larger, &mut large_far, &smaller, 1, Duration::ZERO).await;
    assert_eq!(
        (links(&smaller).await, links(&larger).await),
        (
            vec![(at(3).to_string(), false)],
            vec![(at(1).to_string(), true)]
        ),
        "precondition: both ends hold the larger node's dial"
    );
    tokio::time::sleep(gap).await;
    dial(&smaller, &mut small_far, &larger, 2, hold).await;
    (links(&smaller).await, links(&larger).await)
}

/// Both ends of a crossed dial inside 10 s keep the channel the smaller node
/// dialled, whatever either end's connect timeout. When one end took a
/// channel to be settled sooner than the other did, each closed the channel
/// the other kept, and both ended with none.
#[tokio::test(start_paused = true)]
async fn channels_crossed_within_ten_seconds_leave_both_ends_on_one_whatever_their_connect_timeouts()
 {
    let kept: Kept = (
        vec![(at(2).to_string(), true)],
        vec![(at(1).to_string(), false)],
    );
    let slow_exchange = (Duration::ZERO, Duration::from_secs(3));
    let late_dial = (Duration::from_secs(5), Duration::ZERO);
    let mut wrong = Vec::new();
    for (gap, hold) in [slow_exchange, late_dial] {
        for (smaller_ms, larger_ms) in [
            (10_000, 2_000),
            (2_000, 10_000),
            (2_000, 2_000),
            (10_000, 10_000),
        ] {
            let got = crossed(smaller_ms, larger_ms, gap, hold).await;
            if got != kept {
                wrong.push(format!(
                    "timeouts {smaller_ms}/{larger_ms} ms, dialled {gap:?} later, exchange \
                     {hold:?}: smaller {:?}, larger {:?}",
                    got.0, got.1
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A connect timeout above 10 s does not widen the window: a channel that
/// completes later than that is no race, and the settled link is kept.
#[tokio::test(start_paused = true)]
async fn a_channel_completing_over_ten_seconds_later_never_displaces_the_settled_one() {
    let late = Duration::from_secs(11);
    let (smaller, larger) = crossed(60_000, 60_000, late, Duration::ZERO).await;
    assert!(
        smaller.contains(&(at(3).to_string(), false)),
        "the smaller node dropped the settled link: {smaller:?}"
    );
    assert_eq!(larger, vec![(at(1).to_string(), true)]);
}
