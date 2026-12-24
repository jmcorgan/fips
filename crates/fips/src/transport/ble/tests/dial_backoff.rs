//! Backoff for the node's dials: a peer that keeps refusing is not dialled
//! on every send retry.
//!
//! A child of the `ble` module, so it drives `connect_async` over a mock
//! radio whose dials it counts and can make succeed. The last tests check
//! that every way a dial ends takes its entry out of `connecting`: one that
//! fails at once, and one whose connect completes and whose link is pooled,
//! held beside the peer's own channel, or refused by a full pool.

use super::*;
use io::{MockBleIo, MockBleStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

/// The address every dial here goes to.
fn at() -> TransportAddr {
    TransportAddr::from_string("hci0/AA:BB:CC:DD:EE:02")
}

/// A transport over a mock radio that counts its dials and refuses them
/// until `answer` is set.
fn transport() -> (BleTransport<MockBleIo>, Arc<AtomicUsize>, Arc<AtomicBool>) {
    let (tx, _rx) = tokio::sync::mpsc::channel(64);
    let near = BleAddr::parse("hci0/AA:BB:CC:DD:EE:01").unwrap();
    let io = MockBleIo::new("hci0", near.clone());
    let dials = Arc::new(AtomicUsize::new(0));
    let answer = Arc::new(AtomicBool::new(false));
    let (count, ok) = (Arc::clone(&dials), Arc::clone(&answer));
    io.set_connect_handler(move |addr, _psm| {
        count.fetch_add(1, Ordering::SeqCst);
        if ok.load(Ordering::SeqCst) {
            Ok(MockBleStream::pair(near.clone(), addr.clone(), 2048).0)
        } else {
            Err(TransportError::ConnectionRefused)
        }
    });
    let t = BleTransport::new(TransportId::new(1), None, BleConfig::default(), io, tx);
    (t, dials, answer)
}

/// Try a send, as the node's retry does, and let the dial it starts finish.
async fn send(t: &BleTransport<MockBleIo>) {
    let _ = t.send_async(&at(), b"msg1").await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_send_that_finds_no_connection_says_so_and_starts_a_dial() {
    // The error is the one the other connection-oriented transports give,
    // so a link's path machine is told its connection has gone.
    let (t, dials, _) = transport();
    let sent = t.send_async(&at(), b"probe").await;
    assert!(
        matches!(sent, Err(TransportError::NotConnected)),
        "{sent:?}"
    );
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(dials.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn a_refusing_peer_is_not_dialled_on_every_send() {
    let (t, dials, _) = transport();
    // A handshake retried every second for two minutes.
    for _ in 0..120 {
        send(&t).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    // Dials at 0, 1, 3, 7, 15, 31 and 63 s; the next would be at 123 s: 7
    // in two minutes, where every send used to dial (120).
    let n = dials.load(Ordering::SeqCst);
    assert_eq!(n, 7, "dialled {n} times");
}

/// A refusal that takes a while over the radio, and a node whose next send
/// lands a little earlier in its tick than the first did: the retry still
/// dials.
#[tokio::test(start_paused = true)]
async fn the_first_retry_is_not_delayed() {
    let (t, dials, _) = transport();
    t.io.set_connect_delay(Duration::from_millis(200));
    send(&t).await;
    tokio::time::sleep(Duration::from_millis(960)).await;
    send(&t).await;
    // The second dial's refusal is due 200 ms after it starts.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        dials.load(Ordering::SeqCst),
        2,
        "one failure costs no extra wait"
    );
}

/// A connect completes the dial: the transport runs no exchange of its own
/// before the node's handshake.
#[tokio::test(start_paused = true)]
async fn a_completed_dial_clears_its_backoff() {
    let (t, dials, answer) = transport();
    for _ in 0..30 {
        send(&t).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(t.dial_backoff.len(), 1);
    answer.store(true, Ordering::SeqCst);
    // At most the longest wait before the next dial is allowed.
    let before = dials.load(Ordering::SeqCst);
    for _ in 0..61 {
        send(&t).await;
        if dials.load(Ordering::SeqCst) > before {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(
        dials.load(Ordering::SeqCst) > before,
        "dialled again within the cap"
    );
    assert_eq!(
        t.dial_backoff.len(),
        0,
        "a completed dial clears the backoff"
    );
}

#[test]
fn a_run_that_went_quiet_starts_again_from_the_base() {
    let book = DialBackoffs::default();
    let t0 = tokio::time::Instant::now();
    for i in 0..5 {
        book.failed(&at(), t0 + Duration::from_secs(i));
    }
    let later = t0 + Duration::from_secs(600);
    book.failed(&at(), later);
    assert!(book.waiting(&at(), later + Duration::from_millis(500)));
    assert!(!book.waiting(&at(), later + DIAL_BACKOFF_BASE));
}

/// Waits double from the base and stop at the cap, however long the run of
/// failures goes on: past 32 failures an unguarded shift would overflow.
#[test]
fn waits_double_up_to_the_cap_and_stay_there() {
    let book = DialBackoffs::default();
    let mut now = tokio::time::Instant::now();
    let mut waits = Vec::new();
    for _ in 0..40 {
        book.failed(&at(), now);
        let retry_at = book.lock()[&at()].retry_at;
        waits.push(retry_at - now);
        now = retry_at;
    }
    let secs: Vec<u64> = waits.iter().take(8).map(|w| w.as_secs()).collect();
    assert_eq!(secs, [1, 2, 4, 8, 16, 32, 60, 60]);
    assert!(waits[6..].iter().all(|w| *w == DIAL_BACKOFF_MAX));
    assert_eq!(book.lock()[&at()].failures, 40);
}

#[test]
fn the_book_is_bounded() {
    let book = DialBackoffs::default();
    let now = tokio::time::Instant::now();
    for i in 0..(MAX_DIAL_BACKOFFS + 50) {
        book.failed(&nth(i), now);
    }
    assert_eq!(book.len(), MAX_DIAL_BACKOFFS);
}

/// A node polling a dial that the backoff held off sees a failed dial,
/// not one it cannot find.
#[tokio::test(start_paused = true)]
async fn a_held_off_dial_reports_a_failure_to_the_node() {
    let (t, dials, _) = transport();
    send(&t).await;
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    // As the node's own connect does: it returns at once and starts nothing.
    t.connect_async(&at()).await.unwrap();
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    assert!(
        matches!(t.connection_state_sync(&at()), ConnectionState::Failed(_)),
        "a held-off dial reads as a failure, not as no dial at all"
    );
}

#[tokio::test(start_paused = true)]
async fn a_dial_that_times_out_backs_off() {
    let (t, _, _) = transport();
    t.io.set_connect_delay(Duration::from_secs(60));
    send(&t).await;
    assert_eq!(t.connection_state_sync(&at()), ConnectionState::Connecting);
    // Past the 10 s connect timeout, inside the 1 s backoff it starts.
    tokio::time::sleep(Duration::from_millis(10_500)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(matches!(
        t.connection_state_sync(&at()),
        ConnectionState::Failed(_)
    ));
    send(&t).await;
    assert!(
        matches!(t.connection_state_sync(&at()), ConnectionState::Failed(_)),
        "a send inside the backoff does not dial"
    );
}

/// An address for the book tests, numbered `i`.
fn nth(i: usize) -> TransportAddr {
    TransportAddr::from_string(&format!("hci0/AA:BB:CC:{:02X}:{:02X}:01", i / 256, i % 256))
}

#[test]
fn a_full_book_drops_expired_entries_first() {
    let book = DialBackoffs::default();
    let t0 = tokio::time::Instant::now();
    let old = at();
    book.failed(&old, t0);
    let later = t0 + Duration::from_secs(30);
    for i in 0..(MAX_DIAL_BACKOFFS - 1) {
        book.failed(&nth(i), later);
    }
    assert_eq!(book.len(), MAX_DIAL_BACKOFFS);

    book.failed(&nth(MAX_DIAL_BACKOFFS), later);
    let held = book.lock();
    assert!(!held.contains_key(&old), "the expired entry made room");
    assert!(
        (0..MAX_DIAL_BACKOFFS - 1).all(|i| held.contains_key(&nth(i))),
        "no live entry was dropped"
    );
}

#[test]
fn a_full_book_of_live_entries_drops_the_one_due_soonest() {
    let book = DialBackoffs::default();
    let t0 = tokio::time::Instant::now();
    let soonest = at();
    book.failed(&soonest, t0);
    let then = t0 + Duration::from_millis(500);
    for i in 0..(MAX_DIAL_BACKOFFS - 1) {
        book.failed(&nth(i), then);
    }

    // Nothing has expired yet: `soonest` waits until 1 s, the rest 1.5 s.
    book.failed(&nth(MAX_DIAL_BACKOFFS), t0 + Duration::from_millis(600));
    let held = book.lock();
    assert_eq!(held.len(), MAX_DIAL_BACKOFFS);
    assert!(!held.contains_key(&soonest));
    assert!((0..MAX_DIAL_BACKOFFS - 1).all(|i| held.contains_key(&nth(i))));
}

/// Many dials that fail at once, as with the adapter off or the Bluetooth
/// stack restarting: each finished dial removes its own entry from
/// `connecting`, so no address is left reading `Connecting` for good. On
/// this runtime (the daemon's flavour) the caller's coop budget runs out
/// at some of the inserts, which lets those dials end before their entry
/// is in place unless the insert holds the lock the task removes under.
#[tokio::test]
async fn a_dial_that_fails_at_once_leaves_no_entry_in_connecting() {
    let (tx, _rx) = tokio::sync::mpsc::channel(64);
    let near = BleAddr::parse("hci0/AA:BB:CC:DD:EE:01").unwrap();
    let io = MockBleIo::new("hci0", near);
    io.set_connect_handler(|_addr, _psm| Err(TransportError::ConnectionRefused));
    let t = BleTransport::new(TransportId::new(1), None, BleConfig::default(), io, tx);
    let n = 2000u32;
    for i in 0..n {
        let a = TransportAddr::from_string(&format!(
            "hci0/02:00:00:00:{:02X}:{:02X}",
            (i >> 8) & 0xff,
            i & 0xff
        ));
        t.connect_async(&a).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let stuck = t
        .connecting
        .lock()
        .await
        .values()
        .filter(|e| e.task.is_finished())
        .count();
    assert_eq!(
        stuck, 0,
        "{stuck} of {n} addresses are stuck in `connecting`"
    );
}

// A dial whose connect completes ends there whatever the pool makes of
// its link: pooled as the address's link, held beside the channel the peer
// dialled to us, or refused because the pool is full. Each of those must
// take its entry out of `connecting`.

/// Link address `n` on the mock adapter.
fn link(n: u8) -> BleAddr {
    BleAddr {
        adapter: "hci0".to_string(),
        device: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, n],
    }
}

/// A distinct node identity per `n`.
fn node(n: u8) -> NodeAddr {
    let mut bytes = [0u8; 16];
    bytes[0] = n;
    NodeAddr::from_bytes(bytes)
}

/// A started transport pooling at most `max` links, whose dials all
/// connect, once `gate` (if given) opens, and hand their far end to the
/// returned receiver.
async fn answering_transport(
    max: usize,
    gate: Option<tokio::sync::watch::Receiver<bool>>,
) -> (
    BleTransport<MockBleIo>,
    tokio::sync::mpsc::UnboundedReceiver<MockBleStream>,
) {
    let io = MockBleIo::new("hci0", link(1));
    let (far_tx, far_rx) = tokio::sync::mpsc::unbounded_channel();
    io.set_connect_handler(move |addr, _psm| {
        let (mine, theirs) = MockBleStream::pair(link(1), addr.clone(), 2048);
        far_tx
            .send(theirs)
            .map_err(|_| TransportError::ConnectionRefused)?;
        Ok(mine)
    });
    if let Some(gate) = gate {
        io.set_connect_gate(gate);
    }
    let config = BleConfig {
        adapter: Some("hci0".to_string()),
        scan: Some(false),
        advertise: Some(false),
        accept_connections: Some(true),
        max_connections: Some(max),
        ..Default::default()
    };
    let (tx, _rx) = tokio::sync::mpsc::channel(64);
    let mut t = BleTransport::new(TransportId::new(1), None, config, io, tx);
    t.start_async().await.unwrap();
    (t, far_rx)
}

/// Wait for the dial to `at` to end, and say whether it left its entry in
/// `connecting`.
async fn left_in_connecting(t: &BleTransport<MockBleIo>, at: &BleAddr) -> bool {
    let ta = at.to_transport_addr();
    for _ in 0..1000 {
        match t.connecting.lock().await.get(&ta) {
            None => return false,
            Some(entry) if entry.task.is_finished() => return true,
            Some(_) => {}
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("the dial to {ta} never ended");
}

#[tokio::test]
async fn a_pooled_dial_leaves_no_entry_in_connecting() {
    let (t, mut far) = answering_transport(4, None).await;
    t.connect_async(&link(2).to_transport_addr()).await.unwrap();
    let _end = far.recv().await.unwrap();
    assert!(
        !left_in_connecting(&t, &link(2)).await,
        "a pooled dial must not leave the address reading Connecting"
    );
    assert_eq!(t.stats.snapshot().connections_established, 1);
    assert_eq!(
        t.connection_state_sync(&link(2).to_transport_addr()),
        ConnectionState::Connected
    );
}

#[tokio::test]
async fn a_dial_held_beside_the_peers_own_channel_leaves_no_entry_in_connecting() {
    let (open, gate) = tokio::sync::watch::channel(false);
    let (t, mut far) = answering_transport(4, Some(gate)).await;

    // The dial waits at the gate while the peer's own channel to us is
    // pooled at the same address.
    t.connect_async(&link(3).to_transport_addr()).await.unwrap();
    let (ours, _theirs) = MockBleStream::pair(link(1), link(3), 2048);
    t.io.inject_inbound(ours).await;
    for _ in 0..1000 {
        if t.stats.snapshot().connections_accepted == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(t.stats.snapshot().connections_accepted, 1);

    open.send(true).unwrap();
    let _dialled = far.recv().await.unwrap();
    assert!(
        !left_in_connecting(&t, &link(3)).await,
        "a dial held beside another channel must not leave an entry behind"
    );
    assert_eq!(t.stats.snapshot().duplicates_held, 1);
}

#[tokio::test]
async fn a_dial_the_full_pool_refuses_leaves_no_entry_in_connecting() {
    let (t, mut far) = answering_transport(1, None).await;
    t.connect_async(&link(2).to_transport_addr()).await.unwrap();
    let _first = far.recv().await.unwrap();
    assert!(!left_in_connecting(&t, &link(2)).await);
    t.mark_verified(&link(2).to_transport_addr(), &node(2))
        .await;

    // A second address, which the pool of one verified link refuses.
    t.connect_async(&link(3).to_transport_addr()).await.unwrap();
    let _second = far.recv().await.unwrap();
    assert!(
        !left_in_connecting(&t, &link(3)).await,
        "a dial the pool refused must not leave the address reading Connecting"
    );
    let s = t.stats.snapshot();
    assert_eq!((s.connections_rejected, s.connections_established), (1, 1));
}
