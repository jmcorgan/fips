//! Tests of the adapter's start and stop: how its children's exits are
//! reported to the node, and on which channel, what the adapter takes back
//! when the node hands it an exit, and the address its TUN device takes; and
//! how the handles answer the host on the app-owned path and for a refusal.

use super::{Exit, Handles, report_exit, report_thread};
use crate::ipv6tun::config::{DnsConfig, Settings};
use crate::ipv6tun::icmp_rate_limit::{IcmpRateLimiter, PACKET_TOO_BIG_BURST};
use crate::ipv6tun::link::{
    DatagramRx, Feeds, FromMesh, HostLink, LearnedRx, PeerKey, any_key, pair,
};
use std::time::Duration;

/// The panic line both reporters log.
const PANICKED: &str = "Supervised child panicked; reporting its exit";

/// A supervised task that panics is still reported to the supervisor.
///
/// Without the report the panic ends the task silently: the `JoinError` sits
/// on a handle nobody reads until `stop()`, and the node stays `Running` with
/// the child gone.
#[tokio::test]
async fn report_exit_reports_a_body_that_panics() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let handle = tokio::spawn(report_exit(
        Exit::Dns,
        async { panic!("the supervised body died") },
        Some(tx),
    ));
    let joined = handle.await;

    assert_eq!(
        rx.recv().await,
        Some(Exit::Dns),
        "a panicking child must still report its exit",
    );
    assert!(
        joined.is_ok(),
        "the panic must be contained by the reporter"
    );
}

/// A supervised task whose body returns is reported, so a future ordinary
/// exit from the DNS responder needs no further wiring.
#[tokio::test]
async fn report_exit_reports_a_body_that_returns() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    tokio::spawn(report_exit(Exit::Dns, async {}, Some(tx)))
        .await
        .unwrap();

    assert_eq!(rx.recv().await, Some(Exit::Dns));
}

/// A deliberate teardown aborts a running child, and that must not read as a
/// death: the abort drops the whole reporting future before any send.
#[tokio::test]
async fn report_exit_stays_silent_when_the_task_is_aborted() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(report_exit(
        Exit::Dns,
        async move {
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        },
        Some(tx),
    ));
    // The body is running, as a live responder is when `stop()` aborts it.
    started_rx.await.unwrap();
    handle.abort();

    assert!(handle.await.unwrap_err().is_cancelled());
    assert_eq!(rx.recv().await, None, "an aborted child must not report");
}

/// A supervised thread that panics is still reported to the supervisor.
#[test]
fn report_thread_reports_a_body_that_panics() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let joined = std::thread::spawn(move || {
        report_thread(
            Exit::Tun,
            || panic!("the supervised thread died"),
            Some(&tx),
        )
    })
    .join();

    assert_eq!(
        rx.try_recv(),
        Ok(Exit::Tun),
        "a panicking thread must still report its exit",
    );
    assert!(
        joined.is_ok(),
        "the panic must be contained by the reporter"
    );
}

/// A supervised thread whose body returns is reported.
#[test]
fn report_thread_reports_a_body_that_returns() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    std::thread::spawn(move || report_thread(Exit::Tun, || {}, Some(&tx)))
        .join()
        .unwrap();

    assert_eq!(rx.try_recv(), Ok(Exit::Tun));
}

/// A TUN thread's panic is logged under the adapter's target, beside its
/// other start and stop logging, with the `child` field it had in the node.
///
/// The thread body runs on the calling thread, since a scoped capture does
/// not see a spawned one.
#[test]
fn a_panicking_thread_is_logged_under_the_adapter_target() {
    let (logs, _guard) = crate::testutil::capture_logs_scoped();
    report_thread(Exit::Tun, || panic!("the supervised thread died"), None);

    assert_eq!(logs.targets(PANICKED), vec!["fips::ipv6tun::lifecycle"]);
    let line = logs.line(PANICKED).expect("the panic is logged");
    assert!(line.contains(" child=Tun"), "{line}");
}

/// The DNS responder's panic is logged under the adapter's target too, with
/// the `child` field it had in the node.
///
/// The reporting future is awaited in place rather than spawned, so the
/// scoped capture on this thread sees its line.
#[tokio::test]
async fn a_panicking_task_is_logged_under_the_adapter_target() {
    let (logs, _guard) = crate::testutil::capture_logs_scoped();
    report_exit(
        Exit::Dns,
        async { panic!("the supervised body died") },
        None,
    )
    .await;

    assert_eq!(logs.targets(PANICKED), vec!["fips::ipv6tun::lifecycle"]);
    let line = logs.line(PANICKED).expect("the panic is logged");
    assert!(line.contains(" child=Dns"), "{line}");
}

/// Handles with the TUN enabled, a DNS responder on the IPv6 loopback and a
/// seed address that is not this node's, attached over a fresh link by a
/// node whose key is `node`, with the node's ends of the link. The node's
/// `Attached` and `Synced` are queued before the attach, as the node's
/// attach step replays them.
fn attached_by(node: PeerKey) -> (Handles, HostLink, DatagramRx, LearnedRx) {
    let mut handles = Handles::new("fd00::1".parse().unwrap(), dns_settings());
    let (mesh, host, datagrams, learned) = pair(8, 8);
    host.send(FromMesh::Attached {
        node,
        payload_limit: 1200,
    });
    host.send(FromMesh::Synced);
    let feeds = Feeds {
        path_mtu: true,
        identity: true,
    };
    handles.attached(mesh, feeds);
    (handles, host, datagrams, learned)
}

/// Handles attached as [`attached_by`] attaches them, except that the node
/// also tells them of each key in `held` before the end of its replay, so
/// the keys are in the adapter's map once the attach returns.
fn attached_holding(node: PeerKey, held: &[PeerKey]) -> (Handles, HostLink, DatagramRx, LearnedRx) {
    let mut handles = Handles::new("fd00::1".parse().unwrap(), dns_settings());
    let (mesh, host, datagrams, learned) = pair(8, 8);
    host.send(FromMesh::Attached {
        node,
        payload_limit: 1200,
    });
    for peer in held {
        host.send(FromMesh::KnownKey { peer: *peer });
    }
    host.send(FromMesh::Synced);
    let feeds = Feeds {
        path_mtu: true,
        identity: true,
    };
    handles.attached(mesh, feeds);
    (handles, host, datagrams, learned)
}

/// Settings with the TUN enabled and a DNS responder on the IPv6 loopback
/// at a port the kernel picks.
fn dns_settings() -> Settings {
    Settings {
        dns: DnsConfig {
            bind_addr: Some("::1".to_string()),
            port: Some(0),
            ..Default::default()
        },
        ..Settings::with_tun(true)
    }
}

/// The TUN device takes the address the node's attach gave the adapter, the
/// one the node's key names, not the seed the handles were built with.
#[test]
fn the_tun_device_takes_the_address_the_attach_gave_not_the_seed() {
    let node = any_key();
    let (handles, _host, _datagrams, _learned) = attached_by(node);
    assert_eq!(handles.tun_address().unwrap(), node.address());
}

/// The DNS responder's task holds a sender on the exit channel the start
/// opened, the one [`Handles::exits`] returned, so its exit reaches whoever
/// holds that receiver rather than a channel nobody reads. That the node opens
/// the channel before its children start, on each start, so that this is the
/// channel its receive loop reads, is pinned by the node's own tests.
#[tokio::test]
async fn the_dns_task_reports_on_the_exit_channel_this_start_opened() {
    let (mut handles, _host, _datagrams, _learned) = attached_by(any_key());
    let _exits = handles.exits();
    let sender = handles.exit_sender().expect("the start opened a channel");
    let before = sender.strong_count();

    assert!(handles.start_dns(), "the responder came up");
    assert_eq!(
        sender.strong_count(),
        before + 1,
        "the responder's task must hold a sender on this start's channel",
    );
    handles.stop_dns();
}

/// The node hands the adapter each exit before its supervisor hears of it. A
/// TUN thread's exit takes nothing back, since the teardown finds the TUN by
/// its device name; a DNS exit takes back the responder's address, from the
/// handles and from the published status, and leaves its task for the
/// teardown to find.
#[tokio::test]
async fn a_tun_exit_takes_nothing_back_and_a_dns_exit_takes_back_the_dns_address() {
    let (mut handles, _host, _datagrams, _learned) = attached_by(any_key());
    assert!(handles.start_dns(), "the responder came up");
    let bound = handles.dns_local_addr;
    assert!(bound.is_some());

    handles.exited(Exit::Tun);
    assert_eq!(handles.dns_local_addr, bound, "a TUN exit keeps it");
    assert_eq!(handles.status().read().dns_local_addr, bound);

    handles.exited(Exit::Dns);
    assert_eq!(handles.dns_local_addr, None, "a DNS exit takes it");
    assert_eq!(handles.status().read().dns_local_addr, None);
    assert!(handles.dns_up(), "the task stays for the teardown to find");
    handles.stop_dns();
}

/// A packet of `len` bytes from `src` to `dst` that carries nothing.
fn bare(src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr, len: usize) -> Vec<u8> {
    let mut packet = vec![0u8; len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
    packet[6] = 59;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&src.octets());
    packet[24..40].copy_from_slice(&dst.octets());
    packet
}

/// The Packet Too Big limiter counts a refusal's source even while no TUN
/// queue is up to take the answer, so once refusals with no queue up have
/// spent the source's burst, a further refusal once a queue is up, inside
/// the interval, is not answered; handles that answered none before do
/// answer it.
#[test]
fn packet_too_big_with_no_tun_queue_up_still_counts_against_its_source() {
    let us: std::net::Ipv6Addr = "fd00::1".parse().unwrap();
    let peer = any_key();
    let sent = bare(us, peer.address().to_ipv6(), 1300);
    let refusal = || crate::ipv6tun::link::Refusal::TooBig {
        peer,
        payload_limit: 1000,
        payload: crate::ipv6tun::ipv6_shim::compress_ipv6(&sent).unwrap(),
    };

    // An hour's interval, so a runner stalled between the refusals
    // cannot let the last one through.
    let mut counted = Handles::new(us, Settings::with_tun(true));
    *counted.icmp_limiter.lock().unwrap() =
        IcmpRateLimiter::with_interval(Duration::from_secs(3600));
    for _ in 0..PACKET_TOO_BIG_BURST {
        counted.answer(refusal());
    }
    let (tun_tx, rx) = crate::ipv6tun::tun::TunTx::bounded(8);
    counted.install_sender(tun_tx);
    counted.answer(refusal());
    assert!(
        rx.try_recv().is_err(),
        "held back by the refusals before it"
    );

    let mut fresh = Handles::new(us, Settings::with_tun(true));
    let (tun_tx, rx) = crate::ipv6tun::tun::TunTx::bounded(8);
    fresh.install_sender(tun_tx);
    fresh.answer(refusal());
    assert_eq!(rx.try_iter().count(), 1, "answered with nothing before it");
}

/// Packets an embedder that owns the TUN sends over the node-wide MTU, to a
/// destination no key names, are answered with Packet Too Big for the
/// source's burst; one more from the same source straight after is held
/// back.
#[test]
fn repeated_packet_too_big_on_the_app_owned_path_is_answered_for_the_burst_and_no_more() {
    let us: std::net::Ipv6Addr = "fd00::1".parse().unwrap();
    let mut handles = Handles::new(us, Settings::with_tun(true));
    // An hour's interval, so a runner stalled between the packets cannot
    // let the last one through.
    *handles.icmp_limiter.lock().unwrap() =
        IcmpRateLimiter::with_interval(Duration::from_secs(3600));
    let (tun_tx, rx) = crate::ipv6tun::tun::TunTx::bounded(32);
    handles.install_sender(tun_tx);
    let over = bare(us, any_key().address().to_ipv6(), 1400);
    for _ in 0..=PACKET_TOO_BIG_BURST {
        assert!(handles.outbound(&over).is_none());
    }
    let answers: Vec<Vec<u8>> = rx.try_iter().collect();
    assert_eq!(
        answers.len(),
        PACKET_TOO_BIG_BURST as usize,
        "one Packet Too Big for each of the burst"
    );
    assert!(answers.iter().all(|a| a[40] == 2), "ICMPv6 type 2");
}

/// The most Destination Unreachable the bucket can let through within
/// `elapsed` of being filled: its burst, and what it refills in that time
/// rounded up.
fn unreachable_ceiling(elapsed: Duration) -> usize {
    use crate::ipv6tun::icmp::{UNREACHABLE_BURST, UNREACHABLE_RATE};
    UNREACHABLE_BURST as usize + (elapsed.as_secs_f64() * UNREACHABLE_RATE).ceil() as usize
}

/// Handles with a TUN queue up that holds everything they send, the host's
/// end of it, and when they were made (their bucket is full from then).
fn queued(
    us: std::net::Ipv6Addr,
) -> (
    Handles,
    std::sync::mpsc::Receiver<Vec<u8>>,
    std::time::Instant,
) {
    let made = std::time::Instant::now();
    let mut handles = Handles::new(us, Settings::with_tun(true));
    let (tun_tx, rx) = crate::ipv6tun::tun::TunTx::bounded(256);
    handles.install_sender(tun_tx);
    (handles, rx, made)
}

/// Destination Unreachable to the host is rate limited, as RFC 4443 Section
/// 2.4 (f) requires of the ICMPv6 errors a node originates, by a token
/// bucket that lets a burst through: a hundred undeliverable packets in a
/// row on the app-owned path draw the whole burst and no more than the
/// bucket refills while they are sent.
#[test]
fn a_flood_of_undeliverable_packets_on_the_app_owned_path_draws_the_burst_and_at_most_the_refill() {
    let us: std::net::Ipv6Addr = "fd00::1".parse().unwrap();
    let (mut handles, rx, made) = queued(us);
    let sent = bare(us, any_key().address().to_ipv6(), 80);
    for _ in 0..100 {
        assert!(handles.outbound(&sent).is_none());
    }
    let ceiling = unreachable_ceiling(made.elapsed());
    let answers: Vec<Vec<u8>> = rx.try_iter().collect();
    assert!(answers.iter().all(|a| a[40] == 1), "ICMPv6 type 1");
    assert!(
        (crate::ipv6tun::icmp::UNREACHABLE_BURST as usize..=ceiling).contains(&answers.len()),
        "a hundred undeliverable packets drew {} Destination Unreachable, outside the burst \
         and the bucket's ceiling of {ceiling}",
        answers.len()
    );
}

/// The same bucket covers the answers to a refusal of the packets the node
/// held for a destination it found no route to (the lookup timeout): a
/// hundred held packets draw the burst and no more than the refill.
#[test]
fn a_refusal_of_a_hundred_held_packets_draws_the_burst_and_no_more_than_the_refill() {
    let us: std::net::Ipv6Addr = "fd00::1".parse().unwrap();
    let (handles, rx, made) = queued(us);
    let peer = any_key();
    let payload =
        crate::ipv6tun::ipv6_shim::compress_ipv6(&bare(us, peer.address().to_ipv6(), 80)).unwrap();
    handles.answer(crate::ipv6tun::link::Refusal::NoRoute {
        peer,
        payloads: vec![payload; 100],
    });
    let ceiling = unreachable_ceiling(made.elapsed());
    let answers = rx.try_iter().count();
    assert!(
        (crate::ipv6tun::icmp::UNREACHABLE_BURST as usize..=ceiling).contains(&answers),
        "a refusal of a hundred held packets drew {answers} Destination Unreachable, outside \
         the burst and the bucket's ceiling of {ceiling}"
    );
}

/// The TUN reader and the handles draw on one Destination Unreachable
/// bucket, so the adapter's total is one burst and one rate, as RFC 4443
/// Section 2.4 (f) limits the node: tokens the reader's host path spends are
/// gone for the handles' answers on the app-owned path.
#[test]
fn the_tun_reader_and_the_handles_draw_on_one_destination_unreachable_bucket() {
    use fips_core::time::Clock;
    let us: std::net::Ipv6Addr = "fd00::1".parse().unwrap();
    let (mut handles, rx, _) = queued(us);
    handles.budget_unreachable(3, 0.0);
    let (datagrams, _node) = tokio::sync::mpsc::channel(1);
    let host = handles.reader_host(datagrams);
    {
        let mut bucket = host.unreachable.lock().unwrap();
        let now = crate::time::HostClock.now();
        for spent in 0..3 {
            assert!(bucket.try_acquire(now), "the reader's token {spent}");
        }
    }
    let sent = bare(us, any_key().address().to_ipv6(), 80);
    assert!(handles.outbound(&sent).is_none());
    assert_eq!(
        rx.try_iter().count(),
        0,
        "the handles answered from a bucket the reader had emptied"
    );
}

/// Code 5 answers to packets from a source other than ours draw on the same
/// Destination Unreachable bucket: a hundred in a row on the app-owned path
/// draw the burst and no more than the refill.
#[test]
fn a_flood_from_a_foreign_source_on_the_app_owned_path_draws_the_burst_and_no_more_than_the_refill()
{
    let us: std::net::Ipv6Addr = "fd00::1".parse().unwrap();
    let (mut handles, rx, made) = queued(us);
    let sent = bare(
        "2001:db8::5".parse().unwrap(),
        any_key().address().to_ipv6(),
        80,
    );
    for _ in 0..100 {
        assert!(handles.outbound(&sent).is_none(), "not forwarded");
    }
    let ceiling = unreachable_ceiling(made.elapsed());
    let answers: Vec<Vec<u8>> = rx.try_iter().collect();
    assert!(
        answers.iter().all(|a| a[40] == 1 && a[41] == 5),
        "ICMPv6 type 1, code 5"
    );
    assert!(
        (crate::ipv6tun::icmp::UNREACHABLE_BURST as usize..=ceiling).contains(&answers.len()),
        "a hundred packets from a foreign source drew {} answers, outside the burst and the \
         bucket's ceiling of {ceiling}",
        answers.len()
    );
}

/// On the app-owned path, through the limiter the handles are built with,
/// two oversized packets from one source sent back to back each draw a
/// Packet Too Big, to the same destination and to two different ones. The
/// host caches path MTU per destination, so a withheld answer is the only
/// one that destination would have had.
#[test]
fn back_to_back_oversized_packets_from_one_source_on_the_app_owned_path_each_draw_packet_too_big() {
    let us: std::net::Ipv6Addr = "fd00::1".parse().unwrap();
    let a = any_key().address().to_ipv6();
    let b = any_key().address().to_ipv6();
    let mut counts = Vec::new();
    for (what, first, second) in [("same destination", a, a), ("two destinations", a, b)] {
        let mut handles = Handles::new(us, Settings::with_tun(true));
        let (tun_tx, rx) = crate::ipv6tun::tun::TunTx::bounded(8);
        handles.install_sender(tun_tx);
        assert!(handles.outbound(&bare(us, first, 1400)).is_none());
        assert!(handles.outbound(&bare(us, second, 1400)).is_none());
        let answers: Vec<Vec<u8>> = rx.try_iter().collect();
        assert!(answers.iter().all(|a| a[40] == 2), "{what}: ICMPv6 type 2");
        counts.push((what, answers.len()));
    }
    assert_eq!(
        counts,
        [("same destination", 2), ("two destinations", 2)],
        "Packet Too Big answers"
    );
}

/// Stopping a system TUN on Windows returns promptly when the host sends
/// nothing into the adapter. The reader thread waits in the Wintun session's
/// blocking receive, which only a packet or the session's shutdown ends, and
/// the stop joins that thread with no time limit, so the stop has to end the
/// receive itself. The node's end of the datagram channel is dropped first,
/// as the node's receive loop has exited by the time the stop runs.
///
/// The stop runs on a thread of its own, so a stop that never returns fails
/// the test at the bound instead of hanging the run.
#[cfg(windows)]
#[test]
#[ignore = "needs Administrator and wintun.dll: creates the Wintun adapter"]
fn stopping_a_wintun_tun_returns_with_no_host_traffic() {
    /// Far longer than a stop that ends the receive takes, and far shorter
    /// than the job's time limit.
    const STOP_BOUND: Duration = Duration::from_secs(20);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (mut handles, _host, datagrams, _learned) = attached_by(any_key());
            let _exits = handles.exits();
            let device = handles
                .open_tun()
                .await
                .expect("the Wintun adapter is created");
            handles.spawn_tun(device).expect("the TUN threads start");
            tx.send("started").unwrap();
            // Let the reader reach its blocking receive.
            tokio::time::sleep(Duration::from_millis(500)).await;
            drop(datagrams);
            handles.stop_tun().await;
            tx.send("stopped").unwrap();
        });
    });
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(60)),
        Ok("started"),
        "the TUN came up"
    );
    assert_eq!(
        rx.recv_timeout(STOP_BOUND),
        Ok("stopped"),
        "stop_tun did not return within {STOP_BOUND:?}: the TUN reader is \
         still blocked in the Wintun receive"
    );
}

/// Datagrams delivered alternately from a peer whose key the adapter holds
/// and one whose key it does not each reach the host from their own
/// sender's address: the source named for one peer's datagram is never
/// reused for the other's.
#[test]
fn alternating_deliveries_from_a_held_and_an_unheld_peer_each_carry_their_own_source_address() {
    use crate::ipv6tun::ipv6_shim::compress_ipv6;
    use crate::ipv6tun::lifecycle::Delivery;
    use crate::ipv6tun::link::Deliver;

    let (a, b) = (any_key(), any_key());
    assert_ne!(a, b);
    let (mut handles, _host, _datagrams, _learned) = attached_holding(any_key(), &[a]);
    assert_eq!(handles.mesh.key(&a.addr().prefix()), Some(a), "a is held");
    assert_eq!(handles.mesh.key(&b.addr().prefix()), None, "b is not held");
    let (tun_tx, rx) = crate::ipv6tun::tun::TunTx::bounded(8);
    handles.install_sender(tun_tx);

    let us: std::net::Ipv6Addr = "fd00::1".parse().unwrap();
    let payload = compress_ipv6(&bare(us, us, 80)).unwrap();
    for peer in [a, b, a, b] {
        let delivery = handles.deliver(Deliver {
            peer,
            payload: payload.clone(),
            ce: false,
        });
        assert_eq!(delivery, Delivery::Delivered);
        let packet = rx.try_recv().expect("the packet reached the host");
        assert_eq!(
            &packet[8..24],
            peer.address().as_bytes(),
            "a datagram from {peer:?} carries its own address as source"
        );
    }
}

/// Handles for a node at `us` that has a TUN queue up, the host's end of
/// the queue, and a peer to deliver from.
fn receiving() -> (
    std::net::Ipv6Addr,
    PeerKey,
    Handles,
    std::sync::mpsc::Receiver<Vec<u8>>,
) {
    let us = "fd00::1".parse().unwrap();
    let (handles, rx, _) = queued(us);
    (us, any_key(), handles, rx)
}

/// Whether the host reads anything when `peer` sends it a packet whose fixed
/// header names `next` and is followed by `rest`.
fn reaches_host(
    handles: &mut Handles,
    rx: &std::sync::mpsc::Receiver<Vec<u8>>,
    peer: PeerKey,
    next: u8,
    rest: &[u8],
) -> bool {
    let blank = std::net::Ipv6Addr::UNSPECIFIED;
    let mut packet = bare(blank, blank, 40 + rest.len());
    packet[6] = next;
    packet[40..].copy_from_slice(rest);
    handles.deliver(crate::ipv6tun::link::Deliver {
        peer,
        payload: crate::ipv6tun::ipv6_shim::compress_ipv6(&packet).unwrap(),
        ce: false,
    });
    rx.try_iter().count() == 1
}

/// An ICMPv6 message of type `kind` quoting `quote`.
fn icmpv6(kind: u8, quote: &[u8]) -> Vec<u8> {
    [&[kind, 0, 0, 0, 0, 0, 0, 0], quote].concat()
}

/// Each way an ICMPv6 message can follow the fixed header: what it is, the
/// fixed header's next header value, and the extension headers in between.
fn chains() -> Vec<(&'static str, u8, Vec<u8>)> {
    let options = |next: u8| vec![next, 0, 1, 4, 0, 0, 0, 0];
    let mut routing = vec![58, 2, 4, 0, 0, 0, 0, 0];
    routing.extend_from_slice(&[0xfd; 16]);
    let mut auth = vec![58, 4, 0, 0];
    auth.extend_from_slice(&[0x11; 20]);
    vec![
        ("no extension header", 58, vec![]),
        ("Hop-by-Hop", 0, options(58)),
        ("Destination Options", 60, options(58)),
        ("Routing", 43, routing),
        ("Authentication", 51, auth),
        ("first Fragment", 44, vec![58, 0, 0, 1, 0, 0, 0x12, 0x34]),
        (
            "Hop-by-Hop then Destination Options",
            0,
            [options(60), options(58)].concat(),
        ),
    ]
}

/// An ICMPv6 error (types 1 to 4) reaches the host only when the packet it
/// quotes went from us to the node that sent the error, wherever its
/// extension headers put it. One about our traffic with another node could
/// otherwise have the host refuse a connection to that node or lower its
/// path MTU.
#[test]
fn an_icmpv6_error_reaches_the_host_only_when_it_quotes_a_packet_from_us_to_its_sender() {
    let (us, peer, mut handles, rx) = receiving();
    let sender = peer.address().to_ipv6();
    let other = any_key().address().to_ipv6();
    let quotes = [
        ("from us to the sender", us, sender, true),
        ("from us to another node", us, other, false),
        ("from another node to the sender", other, sender, false),
        ("from the sender to us", sender, us, false),
        ("between two other nodes", other, other, false),
    ];
    for (chain, next, headers) in chains() {
        for kind in 1..=4 {
            for (what, src, dst, delivered) in quotes {
                let error = icmpv6(kind, &bare(src, dst, 48));
                let rest = [headers.clone(), error].concat();
                assert_eq!(
                    reaches_host(&mut handles, &rx, peer, next, &rest),
                    delivered,
                    "type {kind} behind {chain}, quoting a packet {what}"
                );
            }
        }
    }
}

/// An ICMPv6 error whose quote ends before the quoted packet's destination
/// does names no node it is about, so the host never sees it; one that ends
/// straight after the addresses can be judged.
#[test]
fn an_icmpv6_error_too_short_to_name_both_addresses_does_not_reach_the_host() {
    let (us, peer, mut handles, rx) = receiving();
    let quote = bare(us, peer.address().to_ipv6(), 40);
    for (chain, next, headers) in chains() {
        for len in [0, 8, 24, 39, 40] {
            let rest = [headers.clone(), icmpv6(2, &quote[..len])].concat();
            assert_eq!(
                reaches_host(&mut handles, &rx, peer, next, &rest),
                len == 40,
                "behind {chain}, quoting {len} bytes"
            );
        }
    }
}

/// A packet whose headers are cut off before they show whether it is an
/// ICMPv6 error does not reach the host. Sent as a first fragment, it would
/// otherwise carry an error to the host in two pieces, neither of which
/// shows what the error is about.
#[test]
fn a_first_fragment_that_hides_its_icmpv6_message_does_not_reach_the_host() {
    let (_, peer, mut handles, rx) = receiving();
    let cut_in_the_chain = [60, 0, 0, 1, 0, 0, 0x12, 0x34, 58, 1, 1, 4, 0, 0, 0, 0];
    let cut_before_the_type = [58, 0, 0, 1, 0, 0, 0x12, 0x34];
    for (what, rest) in [
        ("inside an extension header", &cut_in_the_chain[..]),
        ("before the message's type", &cut_before_the_type[..]),
    ] {
        assert!(
            !reaches_host(&mut handles, &rx, peer, 44, rest),
            "a first fragment that ends {what}"
        );
    }
}

/// Everything that is not an ICMPv6 error of types 1 to 4 reaches the host
/// whatever it carries: the other ICMPv6 messages, a transport's packets,
/// and a fragment after the first, which shows none of the message it is
/// part of.
#[test]
fn packets_that_are_not_icmpv6_errors_and_later_fragments_reach_the_host() {
    let (us, peer, mut handles, rx) = receiving();
    let foreign = bare(us, any_key().address().to_ipv6(), 48);
    for kind in [0, 5, 100, 127, 128, 129, 135, 136, 255] {
        assert!(
            reaches_host(&mut handles, &rx, peer, 58, &icmpv6(kind, &foreign)),
            "ICMPv6 type {kind}"
        );
    }
    for next in [6, 17, 50, 59] {
        assert!(
            reaches_host(&mut handles, &rx, peer, next, &icmpv6(1, &foreign)),
            "protocol {next}"
        );
    }
    let later = [vec![58, 0, 0, 0xb9, 0, 0, 0x12, 0x34], foreign].concat();
    assert!(
        reaches_host(&mut handles, &rx, peer, 44, &later),
        "a fragment after the first"
    );
}

/// The gateway sends a LAN client's flow into the mesh from our own address,
/// so an error the mesh node returns quotes that address and reaches the
/// host, whose connection tracking hands it to the client. The same holds
/// for the replies of a port-forwarded LAN server. An error quoting the
/// client's own LAN address is about a packet that never entered the mesh.
#[test]
fn an_icmpv6_error_about_a_flow_the_gateway_translated_reaches_the_host() {
    let (us, peer, mut handles, rx) = receiving();
    let node = peer.address().to_ipv6();
    let client: std::net::Ipv6Addr = "fd02::20".parse().unwrap();
    let udp = |src, dst, sport: u16, dport: u16| {
        let mut packet = bare(src, dst, 48);
        packet[6] = 17;
        packet[40..42].copy_from_slice(&sport.to_be_bytes());
        packet[42..44].copy_from_slice(&dport.to_be_bytes());
        packet
    };
    for (what, quote, delivered) in [
        ("a client's masqueraded flow", udp(us, node, 61234, 9), true),
        ("a forward's reply", udp(us, node, 18081, 40000), true),
        ("an untranslated flow", udp(client, node, 40000, 9), false),
    ] {
        assert_eq!(
            reaches_host(&mut handles, &rx, peer, 58, &icmpv6(1, &quote)),
            delivered,
            "{what}"
        );
    }
}
