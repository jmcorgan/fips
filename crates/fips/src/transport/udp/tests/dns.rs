use super::*;
use crate::config::UdpConfig;
use crate::testutil::capture_logs_scoped;
use crate::transport::packet_channel;
use crate::transport::udp::UdpTransport;
use crate::transport::udp::io::UdpRawSocket;
use fips_core::time::Instant as _;
use fips_core::transport::TransportId;
use fips_core::transport::udp::names::{MAX_HELD, TTL};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::timeout;

/// The future a gated test resolver returns.
type BoxFuture = Pin<Box<dyn Future<Output = Result<SocketAddr, TransportError>> + Send>>;

/// Bound on every call under test; reaching it is a failure, not a pass.
const OUTER: Duration = Duration::from_secs(30);

/// Bound on every wait for a datagram or a lookup to finish in the
/// real-socket tests; only a failure reaches it.
const RECV_BOUND: Duration = Duration::from_secs(5);

/// What glibc reports for an authoritative NXDOMAIN, as
/// `resolve_socket_addrs` wraps it.
const NXDOMAIN: &str = "DNS resolution failed for x: Name or service not known";

/// A hostname key for test `n`.
fn name(n: usize) -> TransportAddr {
    TransportAddr::from(format!("host{n}.invalid:2121"))
}

/// The address a healthy lookup answers in most tests.
fn addr_a() -> SocketAddr {
    "198.51.100.1:2121".parse().unwrap()
}

/// A second address, for an answer that changes.
fn addr_b() -> SocketAddr {
    "198.51.100.2:2121".parse().unwrap()
}

/// `age` after `t0`.
fn after(t0: TimerInstant, age: Duration) -> TimerInstant {
    t0.checked_add(age).expect("the clock reaches that far")
}

/// When an address found at `t0` has just stopped being current.
fn just_expired(t0: TimerInstant) -> TimerInstant {
    after(t0, TTL + Duration::from_secs(1))
}

/// Have `key` known at `addr` since `since`.
fn seed(state: &StdMutex<DnsState>, key: &TransportAddr, addr: SocketAddr, since: TimerInstant) {
    let names = &mut lock(state).names;
    names.ask(since, key);
    names.answered(since, key, Some(addr));
}

/// An empty cache with nothing in flight.
fn new_state() -> Arc<StdMutex<DnsState>> {
    Arc::new(StdMutex::new(DnsState::default()))
}

/// Await `fut`, failing the test if the outer bound fires first.
async fn bounded<T>(fut: impl Future<Output = T>) -> T {
    timeout(OUTER, fut)
        .await
        .expect("call under test hit the outer timeout: it waited on DNS")
}

/// Whether a lookup for `key` still has its in-flight record.
fn inflight(state: &Arc<StdMutex<DnsState>>, key: &TransportAddr) -> bool {
    lock(state).names.held(key).is_some()
}

/// How many datagrams are held on the lookup for `key`.
fn held_len(state: &Arc<StdMutex<DnsState>>, key: &TransportAddr) -> usize {
    lock(state).names.held(key).unwrap_or(0)
}

/// A resolver that never answers, counting its calls.
fn hung(
    calls: &Arc<AtomicUsize>,
) -> impl FnOnce(TransportAddr) -> std::future::Pending<Result<SocketAddr, TransportError>>
+ Send
+ 'static {
    let calls = calls.clone();
    move |_| {
        calls.fetch_add(1, Ordering::SeqCst);
        std::future::pending()
    }
}

/// A resolver that answers `answer` at once, counting its calls.
fn instant(
    calls: &Arc<AtomicUsize>,
    answer: Result<SocketAddr, TransportError>,
) -> impl FnOnce(TransportAddr) -> std::future::Ready<Result<SocketAddr, TransportError>> + Send + 'static
{
    let calls = calls.clone();
    move |_| {
        calls.fetch_add(1, Ordering::SeqCst);
        std::future::ready(answer)
    }
}

/// A resolver that answers `answer` once `gate` is released.
fn gated(
    gate: &Arc<Notify>,
    answer: Result<SocketAddr, TransportError>,
) -> impl FnOnce(TransportAddr) -> BoxFuture + Send + 'static {
    let gate = gate.clone();
    move |_| {
        Box::pin(async move {
            gate.notified().await;
            answer
        })
    }
}

/// The body of a resolver future that panics when polled.
fn boom() -> Result<SocketAddr, TransportError> {
    panic!("test resolver panicked")
}

/// Let every spawned lookup task run, so a call count read next includes
/// any lookup a call started without waiting for it.
async fn run_spawned() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

// ---- Paused-time tests: no real resolver and no wall-clock timing ----

/// A resolver that never answers must cost the caller at most one cold wait.
#[tokio::test(start_paused = true)]
async fn cold_miss_with_a_hung_resolver_returns_pending_within_the_cold_wait() {
    let st = new_state();
    let calls = Arc::new(AtomicUsize::new(0));
    let start = tokio::time::Instant::now();
    let got = bounded(resolve_with(
        &st,
        &name(1),
        TimerInstant::now(),
        hung(&calls),
    ))
    .await;
    assert!(matches!(got, Resolve::Pending), "got {got:?}");
    assert!(start.elapsed() <= COLD_WAIT);
    assert!(
        inflight(&st, &name(1)),
        "the name should be marked in flight"
    );
}

/// An expired address stays usable while its refresh hangs, and a second
/// caller neither waits nor starts another lookup.
#[tokio::test(start_paused = true)]
async fn stale_entry_is_served_within_the_cold_wait_while_its_refresh_hangs() {
    let st = new_state();
    let t0 = TimerInstant::now();
    seed(&st, &name(2), addr_a(), t0);
    let now = just_expired(t0);
    let calls = Arc::new(AtomicUsize::new(0));

    let start = tokio::time::Instant::now();
    let got = bounded(resolve_with(&st, &name(2), now, hung(&calls))).await;
    assert!(
        matches!(got, Resolve::Stale(a) if a == addr_a()),
        "got {got:?}"
    );
    assert!(start.elapsed() <= COLD_WAIT);
    assert!(inflight(&st, &name(2)), "the refresh should be in flight");

    let start = tokio::time::Instant::now();
    let again = bounded(resolve_with(&st, &name(2), now, hung(&calls))).await;
    assert!(
        matches!(again, Resolve::Stale(a) if a == addr_a()),
        "got {again:?}"
    );
    assert_eq!(start.elapsed(), Duration::ZERO);
    run_spawned().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// Only the caller that starts a lookup waits on it; later callers return at once.
#[tokio::test(start_paused = true)]
async fn second_cold_miss_while_a_lookup_is_in_flight_returns_pending_without_waiting() {
    let st = new_state();
    let calls = Arc::new(AtomicUsize::new(0));
    let first = bounded(resolve_with(
        &st,
        &name(3),
        TimerInstant::now(),
        hung(&calls),
    ))
    .await;
    assert!(matches!(first, Resolve::Pending), "got {first:?}");

    let start = tokio::time::Instant::now();
    let second = bounded(resolve_with(
        &st,
        &name(3),
        TimerInstant::now(),
        hung(&calls),
    ))
    .await;
    assert!(matches!(second, Resolve::Pending), "got {second:?}");
    assert_eq!(start.elapsed(), Duration::ZERO);
    run_spawned().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// A lookup the caller stopped waiting on still runs to the end and caches
/// its answer.
#[tokio::test(start_paused = true)]
async fn lookup_that_outlasts_the_cold_wait_fills_the_cache_for_the_next_send() {
    let st = new_state();
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let slow = move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        async move {
            tokio::time::sleep(COLD_WAIT * 2).await;
            Ok(addr_a())
        }
    };
    let first = bounded(resolve_with(&st, &name(4), TimerInstant::now(), slow)).await;
    assert!(matches!(first, Resolve::Pending), "got {first:?}");

    tokio::time::sleep(COLD_WAIT * 2).await;
    run_spawned().await;

    let next = bounded(resolve_with(
        &st,
        &name(4),
        TimerInstant::now(),
        hung(&calls),
    ))
    .await;
    assert!(
        matches!(next, Resolve::Addr(a) if a == addr_a()),
        "got {next:?}"
    );
    run_spawned().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// A fast resolver answers inside the cold wait, as the inline lookup did.
#[tokio::test(start_paused = true)]
async fn healthy_resolver_answers_the_first_send_and_is_cached() {
    let st = new_state();
    let calls = Arc::new(AtomicUsize::new(0));
    let first = bounded(resolve_with(
        &st,
        &name(5),
        TimerInstant::now(),
        instant(&calls, Ok(addr_a())),
    ))
    .await;
    assert!(
        matches!(first, Resolve::Addr(a) if a == addr_a()),
        "got {first:?}"
    );
    let second = bounded(resolve_with(
        &st,
        &name(5),
        TimerInstant::now(),
        hung(&calls),
    ))
    .await;
    assert!(
        matches!(second, Resolve::Addr(a) if a == addr_a()),
        "got {second:?}"
    );
    run_spawned().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// A negative or failed refresh must not discard a working address.
#[tokio::test(start_paused = true)]
async fn failed_refresh_keeps_serving_the_stale_address() {
    let st = new_state();
    let t0 = TimerInstant::now();
    seed(&st, &name(6), addr_a(), t0);
    let now = just_expired(t0);
    let calls = Arc::new(AtomicUsize::new(0));

    let start = tokio::time::Instant::now();
    let got = bounded(resolve_with(
        &st,
        &name(6),
        now,
        instant(&calls, Err(TransportError::InvalidAddress(NXDOMAIN.into()))),
    ))
    .await;
    assert!(
        matches!(got, Resolve::Addr(a) if a == addr_a()),
        "got {got:?}"
    );
    assert!(start.elapsed() < COLD_WAIT);
    assert!(!inflight(&st, &name(6)), "no record should remain");
    assert_eq!(
        lock(&st).names.known(&name(6)),
        Some((addr_a(), t0)),
        "the stale entry should be kept with its old stamp"
    );
}

/// A panicking resolver must not leave the name marked in flight forever.
#[tokio::test(start_paused = true)]
async fn inflight_marker_is_cleared_when_the_resolver_panics() {
    let st = new_state();
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let panicking = move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        async move { boom() }
    };
    let got = bounded(resolve_with(&st, &name(7), TimerInstant::now(), panicking)).await;
    match got {
        Resolve::Failed(TransportError::SendFailed(m)) => {
            assert!(m.ends_with(" failed"), "message was {m:?}")
        }
        other => panic!("expected the JoinError's SendFailed, got {other:?}"),
    }
    assert!(!inflight(&st, &name(7)), "the marker should be cleared");

    let failure = Err(TransportError::InvalidAddress(NXDOMAIN.into()));
    let _ = bounded(resolve_with(
        &st,
        &name(7),
        TimerInstant::now(),
        instant(&calls, failure),
    ))
    .await;
    assert_eq!(calls.load(Ordering::SeqCst), 2, "a new lookup should start");
}

/// A fast failure reaches the caller unchanged and caches nothing, so the
/// next send tries again.
#[tokio::test(start_paused = true)]
async fn cold_miss_whose_lookup_fails_inside_the_cold_wait_returns_the_resolver_error() {
    let st = new_state();
    let calls = Arc::new(AtomicUsize::new(0));
    let start = tokio::time::Instant::now();
    let got = bounded(resolve_with(
        &st,
        &name(9),
        TimerInstant::now(),
        instant(&calls, Err(TransportError::InvalidAddress(NXDOMAIN.into()))),
    ))
    .await;
    match got {
        Resolve::Failed(TransportError::InvalidAddress(m)) => assert_eq!(m, NXDOMAIN),
        other => panic!("expected the resolver's own error, got {other:?}"),
    }
    assert!(start.elapsed() < COLD_WAIT);
    assert!(!inflight(&st, &name(9)), "no record should remain");
    assert!(lock(&st).names.known(&name(9)).is_none(), "nothing cached");

    let failure = Err(TransportError::InvalidAddress(NXDOMAIN.into()));
    let _ = bounded(resolve_with(
        &st,
        &name(9),
        TimerInstant::now(),
        instant(&calls, failure),
    ))
    .await;
    assert_eq!(calls.load(Ordering::SeqCst), 2, "a new lookup should start");
}

/// The public off-task resolve shares the bound and holds no datagrams.
#[tokio::test(start_paused = true)]
async fn resolve_for_off_task_returns_the_pending_error_within_the_cold_wait_and_does_not_wait_again()
 {
    let cfg = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1280),
        ..Default::default()
    };
    let (tx, _rx) = packet_channel(100);
    let transport = UdpTransport::new(TransportId::new(1), None, cfg, tx);
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    transport.hook_resolver(Arc::new(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending())
    }));
    let key = TransportAddr::from("peer.invalid:1".to_string());

    for (round, bound) in [(1, COLD_WAIT), (2, Duration::ZERO)] {
        let start = tokio::time::Instant::now();
        match bounded(transport.resolve_for_off_task(&key)).await {
            Err(TransportError::SendFailed(m)) => {
                assert!(
                    m.contains("still pending"),
                    "call {round}: message was {m:?}"
                )
            }
            other => panic!("call {round}: expected the pending error, got {other:?}"),
        }
        assert!(
            start.elapsed() <= bound,
            "call {round} waited {:?}",
            start.elapsed()
        );
    }
    run_spawned().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(
        held_len(&transport.dns_cache, &key) == 0,
        "an off-task resolve must not hold anything"
    );
}

/// A refresh that answers inside the cold wait is used at once, not on the
/// next send.
#[tokio::test(start_paused = true)]
async fn stale_entry_with_a_healthy_resolver_returns_the_new_address_on_the_first_call() {
    let st = new_state();
    let t0 = TimerInstant::now();
    seed(&st, &name(20), addr_a(), t0);
    let now = just_expired(t0);
    let calls = Arc::new(AtomicUsize::new(0));

    let start = tokio::time::Instant::now();
    let got = bounded(resolve_with(
        &st,
        &name(20),
        now,
        instant(&calls, Ok(addr_b())),
    ))
    .await;
    assert!(
        matches!(got, Resolve::Addr(a) if a == addr_b()),
        "got {got:?}"
    );
    assert!(start.elapsed() < COLD_WAIT);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(!inflight(&st, &name(20)), "no record should remain");
    assert_eq!(
        lock(&st).names.known(&name(20)).map(|(a, _)| a),
        Some(addr_b()),
        "the entry should now hold the new address"
    );
}

/// An address is current for 60 s and a fallback for an hour. At each limit
/// itself it is past it.
#[tokio::test(start_paused = true)]
async fn an_address_is_past_each_of_its_ages_at_the_limit_itself() {
    let st = new_state();
    let calls = Arc::new(AtomicUsize::new(0));
    let t0 = TimerInstant::now();
    let (ttl, limit) = (Duration::from_secs(60), Duration::from_secs(3600));
    let tick = Duration::from_millis(1);
    for (n, age, want) in [
        (30, ttl - tick, "current"),
        (31, ttl, "stale"),
        (32, limit - tick, "stale"),
        (33, limit, "unknown"),
    ] {
        seed(&st, &name(n), addr_a(), t0);
        let got = match bounded(resolve_with(&st, &name(n), after(t0, age), hung(&calls))).await {
            Resolve::Addr(a) if a == addr_a() => "current",
            Resolve::Stale(a) if a == addr_a() => "stale",
            Resolve::Pending => "unknown",
            other => panic!("at {age:?}: {other:?}"),
        };
        assert_eq!(got, want, "at {age:?}");
    }
}

// ---- Real-socket tests: a gated resolver, so nothing races the wait ----

/// A bound sender socket as the transport would hold it, its address, and
/// fresh counters.
fn sender() -> (AsyncUdpSocket, SocketAddr, Arc<UdpStats>) {
    let cfg = UdpConfig::default();
    let raw = UdpRawSocket::open(
        "127.0.0.1:0".parse().unwrap(),
        cfg.recv_buf_size(),
        cfg.send_buf_size(),
    )
    .expect("bind sender");
    let local = raw.local_addr();
    (
        raw.into_async().expect("register sender"),
        local,
        Arc::new(UdpStats::new()),
    )
}

/// A non-blocking receiver, so "nothing arrived" reads the kernel buffer
/// itself rather than a readiness flag that may not have been set yet.
fn receiver() -> (std::net::UdpSocket, SocketAddr) {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
    sock.set_nonblocking(true).unwrap();
    let local = sock.local_addr().unwrap();
    (sock, local)
}

/// The next datagram on `sock`, waiting up to `RECV_BOUND` while letting
/// the lookup task run.
async fn recv(sock: &std::net::UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buf = [0u8; 2048];
    timeout(RECV_BOUND, async {
        loop {
            match sock.recv_from(&mut buf) {
                Ok((n, from)) => return (buf[..n].to_vec(), from),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(Duration::from_millis(5)).await
                }
                Err(e) => panic!("receive failed: {e}"),
            }
        }
    })
    .await
    .expect("no datagram arrived")
}

/// Whether `sock` has nothing waiting.
fn empty(sock: &std::net::UdpSocket) -> bool {
    let mut buf = [0u8; 2048];
    matches!(sock.recv_from(&mut buf), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
}

/// Wait until the lookup for `key` has taken its record, then long enough
/// for its flush to have sent anything it was going to send.
async fn finished(state: &Arc<StdMutex<DnsState>>, key: &TransportAddr) {
    timeout(RECV_BOUND, async {
        while inflight(state, key) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the lookup never finished");
    tokio::time::sleep(Duration::from_millis(200)).await;
}

/// Await a call under test on real time, failing the test if it runs
/// past `RECV_BOUND`. A gated resolver is released only after the call
/// returns, so a caller that awaits the lookup inline would otherwise
/// hang the test instead of failing it.
async fn capped<T>(fut: impl Future<Output = T>) -> T {
    timeout(RECV_BOUND, fut)
        .await
        .expect("call under test did not return: it waited on DNS inline")
}

/// Datagrams the sink counted as sent.
fn sent(stats: &UdpStats) -> u64 {
    stats.snapshot().packets_sent
}

/// Datagrams the sink counted as dropped.
fn send_errors(stats: &UdpStats) -> u64 {
    stats.snapshot().send_errors
}

/// A datagram held on a lookup leaves from the transport socket once the
/// address arrives.
#[tokio::test]
async fn datagram_held_during_a_pending_lookup_is_sent_when_the_lookup_completes() {
    let st = new_state();
    let (socket, from, stats) = sender();
    let (rx, rx_addr) = receiver();
    let gate = Arc::new(Notify::new());
    let got = capped(resolve_with(
        &st,
        &name(10),
        TimerInstant::now(),
        gated(&gate, Ok(rx_addr)),
    ))
    .await;
    assert!(matches!(got, Resolve::Pending), "got {got:?}");

    let sink = Sink::new(socket, stats.clone());
    assert_eq!(
        hold(&st, &name(10), TimerInstant::now(), b"held", sink, None),
        Hold::Held
    );
    assert!(
        empty(&rx),
        "nothing may be sent before the lookup completes"
    );

    gate.notify_one();
    let (bytes, src) = recv(&rx).await;
    assert_eq!(bytes, b"held");
    assert_eq!(src, from);
    finished(&st, &name(10)).await;
    assert_eq!(sent(&stats), 1);
}

/// A failed lookup counts its held datagrams as send errors and sends nothing.
#[tokio::test]
async fn held_datagrams_are_dropped_and_counted_when_the_lookup_fails() {
    let st = new_state();
    let (socket, _, stats) = sender();
    let (rx, _) = receiver();
    let gate = Arc::new(Notify::new());
    let failure = Err(TransportError::InvalidAddress(NXDOMAIN.into()));
    let got = capped(resolve_with(
        &st,
        &name(11),
        TimerInstant::now(),
        gated(&gate, failure),
    ))
    .await;
    assert!(matches!(got, Resolve::Pending), "got {got:?}");
    for data in [&b"one"[..], &b"two"[..]] {
        let sink = Sink::new(socket.clone(), stats.clone());
        assert_eq!(
            hold(&st, &name(11), TimerInstant::now(), data, sink, None),
            Hold::Held
        );
    }

    gate.notify_one();
    timeout(RECV_BOUND, async {
        while send_errors(&stats) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the two dropped datagrams were never counted");
    assert!(!inflight(&st, &name(11)), "the record should be gone");
    assert!(empty(&rx));
    assert_eq!(sent(&stats), 0);
}

/// The per-name cap bounds memory held for a name that never resolves.
#[tokio::test]
async fn hold_refuses_past_the_per_name_cap() {
    let st = new_state();
    let (socket, _, stats) = sender();
    let (_rx, rx_addr) = receiver();
    let gate = Arc::new(Notify::new());
    let got = capped(resolve_with(
        &st,
        &name(12),
        TimerInstant::now(),
        gated(&gate, Ok(rx_addr)),
    ))
    .await;
    assert!(matches!(got, Resolve::Pending), "got {got:?}");

    for n in 0..MAX_HELD {
        let sink = Sink::new(socket.clone(), stats.clone());
        assert_eq!(
            hold(&st, &name(12), TimerInstant::now(), &[n as u8], sink, None),
            Hold::Held,
            "datagram {n}"
        );
    }
    let sink = Sink::new(socket.clone(), stats.clone());
    assert_eq!(
        hold(
            &st,
            &name(12),
            TimerInstant::now(),
            b"one too many",
            sink,
            None
        ),
        Hold::Full
    );
    assert_eq!(held_len(&st, &name(12)), MAX_HELD);
    gate.notify_one();
}

/// A hold that loses the race with the lookup gets its outcome instead.
#[tokio::test]
async fn hold_after_the_lookup_has_finished_returns_the_address_or_gone() {
    let st = new_state();
    let (socket, _, stats) = sender();
    let calls = Arc::new(AtomicUsize::new(0));

    let got = capped(resolve_with(
        &st,
        &name(13),
        TimerInstant::now(),
        instant(&calls, Ok(addr_a())),
    ))
    .await;
    assert!(matches!(got, Resolve::Addr(_)), "got {got:?}");
    let sink = Sink::new(socket.clone(), stats.clone());
    assert_eq!(
        hold(&st, &name(13), TimerInstant::now(), b"x", sink, None),
        Hold::Resolved(addr_a())
    );

    let failure = Err(TransportError::InvalidAddress(NXDOMAIN.into()));
    let got = capped(resolve_with(
        &st,
        &name(130),
        TimerInstant::now(),
        instant(&calls, failure),
    ))
    .await;
    assert!(matches!(got, Resolve::Failed(_)), "got {got:?}");
    let sink = Sink::new(socket, stats);
    assert_eq!(
        hold(&st, &name(130), TimerInstant::now(), b"x", sink, None),
        Hold::Gone
    );
}

/// A send whose lookup has failed by the time it is held is told so, and not that
/// the lookup still runs.
#[tokio::test]
async fn a_send_whose_lookup_has_failed_meanwhile_is_told_that_it_failed() {
    let st = new_state();
    let (socket, _, stats) = sender();
    let key = name(37);
    let hold = |data| {
        let sink = Sink::new(socket.clone(), stats.clone());
        let hold = hold(&st, &key, TimerInstant::now(), data, sink, None);
        outcome(hold.target(None), &key).map_err(|e| e.to_string())
    };
    let gate = Arc::new(Notify::new());
    let failure = Err(TransportError::InvalidAddress(NXDOMAIN.into()));
    let got = capped(resolve_with(
        &st,
        &key,
        TimerInstant::now(),
        gated(&gate, failure),
    ))
    .await;
    assert!(matches!(got, Resolve::Pending), "got {got:?}");
    assert_eq!(hold(b"A"), Ok(None));
    let pending = hold(b"A").expect_err("a repeat is refused");
    assert!(pending.ends_with("still pending"), "{pending}");

    gate.notify_one();
    finished(&st, &key).await;
    let failed = hold(b"A").expect_err("no lookup runs, and there is no address");
    assert!(failed.ends_with("failed"), "{failed}");
}

/// A hold judges an address by the same age as the question before it.
#[tokio::test]
async fn hold_finds_an_address_current_only_under_the_ttl() {
    let st = new_state();
    let (socket, _, stats) = sender();
    let t0 = TimerInstant::now();
    let ttl = Duration::from_secs(60);
    seed(&st, &name(34), addr_a(), t0);
    for (age, want) in [
        (ttl - Duration::from_millis(1), Hold::Resolved(addr_a())),
        (ttl, Hold::Gone),
    ] {
        let sink = Sink::new(socket.clone(), stats.clone());
        assert_eq!(hold(&st, &name(34), after(t0, age), b"x", sink, None), want);
    }
}

/// All that is held on one lookup goes out by the socket of the first one
/// held, and is counted there.
#[tokio::test]
async fn held_datagrams_go_out_by_the_socket_of_the_first_one_held() {
    let st = new_state();
    let (first, from, first_stats) = sender();
    let (second, _, second_stats) = sender();
    let (rx, rx_addr) = receiver();
    let gate = Arc::new(Notify::new());
    let got = capped(resolve_with(
        &st,
        &name(35),
        TimerInstant::now(),
        gated(&gate, Ok(rx_addr)),
    ))
    .await;
    assert!(matches!(got, Resolve::Pending), "got {got:?}");
    for (data, socket, stats) in [
        (&b"one"[..], first, &first_stats),
        (&b"two"[..], second, &second_stats),
    ] {
        let sink = Sink::new(socket, stats.clone());
        assert_eq!(
            hold(&st, &name(35), TimerInstant::now(), data, sink, None),
            Hold::Held
        );
    }

    gate.notify_one();
    assert_eq!(recv(&rx).await, (b"one".to_vec(), from));
    assert_eq!(recv(&rx).await, (b"two".to_vec(), from));
    finished(&st, &name(35)).await;
    assert_eq!((sent(&first_stats), sent(&second_stats)), (2, 0));
}

/// A lookup that ends without an answer takes what it holds with it: nothing
/// is sent, and nothing is counted or warned of.
#[tokio::test]
async fn a_resolver_that_panics_after_a_hold_sends_and_counts_nothing() {
    let st = new_state();
    let (socket, _, stats) = sender();
    // Only now: a host's limits may have the sender's buffers warned of.
    let (logs, _guard) = capture_logs_scoped();
    let gate = Arc::new(Notify::new());
    let opened = gate.clone();
    let panicking = move |_| async move {
        opened.notified().await;
        boom()
    };
    let got = capped(resolve_with(&st, &name(36), TimerInstant::now(), panicking)).await;
    assert!(matches!(got, Resolve::Pending), "got {got:?}");
    let sink = Sink::new(socket, stats.clone());
    assert_eq!(
        hold(&st, &name(36), TimerInstant::now(), b"held", sink, None),
        Hold::Held
    );

    gate.notify_one();
    finished(&st, &name(36)).await;
    assert_eq!((sent(&stats), send_errors(&stats)), (0, 0));
    assert_eq!(logs.warnings(), [""; 0]);
}

/// Nothing held is sent after the transport stops.
#[tokio::test]
async fn drop_held_discards_datagrams_so_the_completed_lookup_sends_nothing() {
    let st = new_state();
    let (socket, _, stats) = sender();
    let (rx, rx_addr) = receiver();
    let gate = Arc::new(Notify::new());
    let got = capped(resolve_with(
        &st,
        &name(14),
        TimerInstant::now(),
        gated(&gate, Ok(rx_addr)),
    ))
    .await;
    assert!(matches!(got, Resolve::Pending), "got {got:?}");
    let sink = Sink::new(socket, stats.clone());
    assert_eq!(
        hold(&st, &name(14), TimerInstant::now(), b"held", sink, None),
        Hold::Held
    );

    drop_held(&st);
    gate.notify_one();
    finished(&st, &name(14)).await;
    assert!(empty(&rx), "a datagram dropped at stop must not be sent");
    assert_eq!(sent(&stats), 0);
}

/// A handshake resend during a lookup is refused rather than queued twice.
#[tokio::test]
async fn hold_refuses_a_repeat_of_held_bytes_as_pending_and_does_not_grow_the_list() {
    let st = new_state();
    let (socket, _, stats) = sender();
    let (rx, rx_addr) = receiver();

    // A repeat of the one held datagram.
    let gate = Arc::new(Notify::new());
    let got = capped(resolve_with(
        &st,
        &name(18),
        TimerInstant::now(),
        gated(&gate, Ok(rx_addr)),
    ))
    .await;
    assert!(matches!(got, Resolve::Pending), "got {got:?}");
    let sink = Sink::new(socket.clone(), stats.clone());
    assert_eq!(
        hold(&st, &name(18), TimerInstant::now(), b"msg1", sink, None),
        Hold::Held
    );
    let sink = Sink::new(socket.clone(), stats.clone());
    assert_eq!(
        hold(&st, &name(18), TimerInstant::now(), b"msg1", sink, None),
        Hold::Duplicate
    );
    assert_eq!(held_len(&st, &name(18)), 1);
    gate.notify_one();
    let (bytes, _) = recv(&rx).await;
    assert_eq!(bytes, b"msg1");
    finished(&st, &name(18)).await;
    assert!(empty(&rx), "the repeat must not be sent");
    assert_eq!(sent(&stats), 1);

    // At the cap, a repeat is still a duplicate, not a refusal for space.
    let (_other, other_addr) = receiver();
    let other_stats = Arc::new(UdpStats::new());
    let gate = Arc::new(Notify::new());
    let got = capped(resolve_with(
        &st,
        &name(180),
        TimerInstant::now(),
        gated(&gate, Ok(other_addr)),
    ))
    .await;
    assert!(matches!(got, Resolve::Pending), "got {got:?}");
    for n in 0..MAX_HELD {
        let sink = Sink::new(socket.clone(), other_stats.clone());
        assert_eq!(
            hold(&st, &name(180), TimerInstant::now(), &[n as u8], sink, None),
            Hold::Held
        );
    }
    let sink = Sink::new(socket, other_stats);
    assert_eq!(
        hold(&st, &name(180), TimerInstant::now(), &[0u8], sink, None),
        Hold::Duplicate
    );
    assert_eq!(held_len(&st, &name(180)), MAX_HELD);
    gate.notify_one();
}

/// One part of the stale-copy test: a stale entry at `old`, a refresh
/// held at the gate, and the `now` every call in the part uses.
async fn stale_part(
    st: &Arc<StdMutex<DnsState>>,
    key: &TransportAddr,
    old: SocketAddr,
    gate: &Arc<Notify>,
    answer: Result<SocketAddr, TransportError>,
) -> (TimerInstant, TimerInstant) {
    let t0 = TimerInstant::now();
    seed(st, key, old, t0);
    let now = just_expired(t0);
    let got = capped(resolve_with(st, key, now, gated(gate, answer))).await;
    assert!(matches!(got, Resolve::Stale(a) if a == old), "got {got:?}");
    (t0, now)
}

/// A send to a stale address is copied to the new one when the refresh
/// changes it, and a repeat during the refresh is refused.
#[tokio::test]
async fn stale_send_leaves_a_copy_that_goes_only_to_a_changed_address() {
    let (socket, from, _) = sender();
    let (old, old_addr) = receiver();
    let (new, new_addr) = receiver();
    let st = new_state();
    let stats = Arc::new(UdpStats::new());
    let gate = Arc::new(Notify::new());
    let (_, now) = stale_part(&st, &name(210), old_addr, &gate, Ok(new_addr)).await;
    let sink = Sink::new(socket.clone(), stats.clone());
    let first = hold(&st, &name(210), now, b"A", sink, Some(old_addr));
    assert_eq!(first.target(Some(old_addr)), Target::To(old_addr));
    assert_eq!(
        held_len(&st, &name(210)),
        1,
        "the stale send should leave a copy"
    );
    let sink = Sink::new(socket.clone(), stats.clone());
    let repeat = hold(&st, &name(210), now, b"A", sink, Some(old_addr));
    assert_eq!(repeat.target(Some(old_addr)), Target::Pending);
    gate.notify_one();
    let (bytes, src) = recv(&new).await;
    assert_eq!(bytes, b"A");
    assert_eq!(src, from);
    finished(&st, &name(210)).await;
    assert!(empty(&new), "the copy should arrive once");
    assert!(empty(&old), "the flush must not send to the old address");
    assert_eq!(sent(&stats), 1);
}

/// A copy is not sent twice to an address that already got it.
#[tokio::test]
async fn stale_send_copy_is_not_sent_again_when_the_refresh_returns_the_same_address() {
    let (socket, _, _) = sender();
    let (old, old_addr) = receiver();
    let st = new_state();
    let stats = Arc::new(UdpStats::new());
    let gate = Arc::new(Notify::new());
    let (_, now) = stale_part(&st, &name(211), old_addr, &gate, Ok(old_addr)).await;
    let sink = Sink::new(socket.clone(), stats.clone());
    let first = hold(&st, &name(211), now, b"A", sink, Some(old_addr));
    assert_eq!(first.target(Some(old_addr)), Target::To(old_addr));
    assert_eq!(
        held_len(&st, &name(211)),
        1,
        "the stale send should leave a copy"
    );
    gate.notify_one();
    finished(&st, &name(211)).await;
    assert!(
        empty(&old),
        "a copy already sent to this address is not sent again"
    );
    assert_eq!(sent(&stats), 0);
}

/// When the refresh fails the copy is dropped uncounted: the datagram
/// itself already went to the old address.
#[tokio::test]
async fn stale_send_copy_is_dropped_uncounted_when_the_refresh_fails() {
    let (socket, _, _) = sender();
    let (old, old_addr) = receiver();
    let (new, _) = receiver();
    let st = new_state();
    let stats = Arc::new(UdpStats::new());
    let gate = Arc::new(Notify::new());
    let failure = Err(TransportError::InvalidAddress(NXDOMAIN.into()));
    let (t0, now) = stale_part(&st, &name(212), old_addr, &gate, failure).await;
    let sink = Sink::new(socket.clone(), stats.clone());
    let first = hold(&st, &name(212), now, b"A", sink, Some(old_addr));
    assert_eq!(first.target(Some(old_addr)), Target::To(old_addr));
    assert_eq!(
        held_len(&st, &name(212)),
        1,
        "the stale send should leave a copy"
    );
    gate.notify_one();
    finished(&st, &name(212)).await;
    assert_eq!(send_errors(&stats), 0, "a copy is not a lost datagram");
    assert!(empty(&old));
    assert!(empty(&new));
    assert_eq!(
        lock(&st).names.known(&name(212)),
        Some((old_addr, t0)),
        "the stale entry should be kept with its old stamp"
    );
}

/// A send whose refresh has failed by the time it is held still has the old
/// address to go to.
#[tokio::test]
async fn stale_send_goes_to_the_old_address_when_its_refresh_has_failed_meanwhile() {
    let (socket, _, stats) = sender();
    let st = new_state();
    let gate = Arc::new(Notify::new());
    let failure = Err(TransportError::InvalidAddress(NXDOMAIN.into()));
    let (_, now) = stale_part(&st, &name(213), addr_a(), &gate, failure).await;
    gate.notify_one();
    finished(&st, &name(213)).await;

    let sink = Sink::new(socket, stats);
    let got = hold(&st, &name(213), now, b"A", sink, Some(addr_a()));
    assert_eq!(got.target(Some(addr_a())), Target::To(addr_a()));
}

// ---- Transport-level tests: the hold wired into a real `UdpTransport` ----

/// A started transport on loopback whose lookups answer `answer` once
/// `gate` is released, and the receiver of its inbound packets.
async fn gated_transport(
    gate: &Arc<Notify>,
    answer: SocketAddr,
) -> (UdpTransport, crate::transport::PacketRx) {
    let cfg = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1280),
        ..Default::default()
    };
    let (tx, rx) = packet_channel(100);
    let mut transport = UdpTransport::new(TransportId::new(1), None, cfg, tx);
    let gate = gate.clone();
    transport.hook_resolver(Arc::new(move |_| {
        let gate = gate.clone();
        Box::pin(async move {
            gate.notified().await;
            Ok(answer)
        })
    }));
    transport.start_async().await.expect("start transport");
    (transport, rx)
}

/// Stopping the transport must discard a send held on a running lookup,
/// or the lookup sends it through a socket the transport has given up.
#[tokio::test]
async fn transport_stop_discards_a_send_held_on_a_running_lookup() {
    let (rx, rx_addr) = receiver();
    let gate = Arc::new(Notify::new());
    let (mut transport, _packets) = gated_transport(&gate, rx_addr).await;
    let key = name(22);
    let n = capped(transport.send_async(&key, b"held"))
        .await
        .expect("a held send is not an error");
    assert_eq!(n, 4);
    assert_eq!(held_len(&transport.dns_cache, &key), 1);

    transport.stop_async().await.expect("stop transport");
    gate.notify_one();
    finished(&transport.dns_cache, &key).await;
    assert!(empty(&rx), "a datagram held at stop must not be sent");
    assert_eq!(sent(transport.stats()), 0);
}

/// The transport sends to a stale address at once, leaves one copy that
/// the refresh sends to the changed address, and refuses a repeat during
/// the refresh, so a handshake resend is neither sent nor counted twice.
#[tokio::test]
async fn transport_send_to_a_stale_address_leaves_one_copy_for_the_changed_address_and_refuses_a_repeat()
 {
    let (old, old_addr) = receiver();
    let (new, new_addr) = receiver();
    let gate = Arc::new(Notify::new());
    let (transport, _packets) = gated_transport(&gate, new_addr).await;
    let from = transport.local_addr().unwrap();
    let key = name(23);
    seed_expired(&transport, &key, old_addr);

    capped(transport.send_async(&key, b"A"))
        .await
        .expect("a stale send goes to the old address");
    let (bytes, src) = recv(&old).await;
    assert_eq!(bytes, b"A");
    assert_eq!(src, from);
    assert_eq!(
        held_len(&transport.dns_cache, &key),
        1,
        "the stale send should leave a copy"
    );
    match capped(transport.send_async(&key, b"A")).await {
        Err(TransportError::SendFailed(m)) => {
            assert!(m.contains("still pending"), "message was {m:?}")
        }
        other => panic!("a repeat should be refused as pending, got {other:?}"),
    }
    assert!(empty(&old), "a repeat during the refresh must not be sent");

    gate.notify_one();
    let (bytes, src) = recv(&new).await;
    assert_eq!(bytes, b"A");
    assert_eq!(src, from);
    finished(&transport.dns_cache, &key).await;
    assert!(empty(&new), "the copy should arrive once");
    assert!(empty(&old), "nothing more may go to the old address");
    assert_eq!(
        sent(transport.stats()),
        2,
        "one send to the old address and one copy"
    );
}

/// A refresh that finds the address the datagram already went to sends it no
/// second time.
#[tokio::test]
async fn transport_send_to_a_stale_address_goes_once_when_the_refresh_finds_the_same_one() {
    let (rx, rx_addr) = receiver();
    let gate = Arc::new(Notify::new());
    let (transport, _packets) = gated_transport(&gate, rx_addr).await;
    let key = name(29);
    seed_expired(&transport, &key, rx_addr);

    capped(transport.send_async(&key, b"A")).await.unwrap();
    assert_eq!(recv(&rx).await.0, b"A");
    assert_eq!(held_len(&transport.dns_cache, &key), 1, "a copy is left");

    gate.notify_one();
    finished(&transport.dns_cache, &key).await;
    assert!(empty(&rx), "the copy must not follow the datagram");
    assert_eq!(sent(transport.stats()), 1);
}

/// The transport refuses a send past the per-name cap as still pending,
/// not as a failed lookup, and sends every held datagram once the lookup
/// completes.
#[tokio::test]
async fn transport_send_past_the_hold_cap_fails_as_still_pending_and_the_held_sends_arrive() {
    let (rx, rx_addr) = receiver();
    let gate = Arc::new(Notify::new());
    let (transport, _packets) = gated_transport(&gate, rx_addr).await;
    let key = name(24);
    for n in 0..MAX_HELD {
        capped(transport.send_async(&key, &[n as u8]))
            .await
            .unwrap_or_else(|e| panic!("datagram {n} should be held, got {e:?}"));
    }
    assert_eq!(held_len(&transport.dns_cache, &key), MAX_HELD);
    match capped(transport.send_async(&key, b"one too many")).await {
        Err(TransportError::SendFailed(m)) => {
            assert!(m.contains("still pending"), "message was {m:?}")
        }
        other => panic!("a send past the cap should be refused as pending, got {other:?}"),
    }
    assert!(
        empty(&rx),
        "nothing may be sent before the lookup completes"
    );

    gate.notify_one();
    let mut got = Vec::new();
    for _ in 0..MAX_HELD {
        got.push(recv(&rx).await.0);
    }
    got.sort();
    let want: Vec<Vec<u8>> = (0..MAX_HELD).map(|n| vec![n as u8]).collect();
    assert_eq!(got, want);
    finished(&transport.dns_cache, &key).await;
    assert!(empty(&rx), "each held datagram should arrive once");
    assert_eq!(sent(transport.stats()) as usize, MAX_HELD);
}

/// Give `key` the address `old`, just past its TTL.
fn seed_expired(transport: &UdpTransport, key: &TransportAddr, old: SocketAddr) {
    let expired = TimerInstant::now()
        .checked_sub(TTL + Duration::from_secs(1))
        .expect("the clock has run for longer than the cache TTL");
    seed(&transport.dns_cache, key, old, expired);
}

/// With four copies already waiting on the refresh, another send still goes to
/// the old address, and leaves no copy.
#[tokio::test]
async fn transport_send_past_the_hold_cap_goes_to_a_stale_address_without_a_copy() {
    let (old, old_addr) = receiver();
    let (new, new_addr) = receiver();
    let gate = Arc::new(Notify::new());
    let (transport, _packets) = gated_transport(&gate, new_addr).await;
    let key = name(25);
    seed_expired(&transport, &key, old_addr);

    for n in 0..=MAX_HELD {
        capped(transport.send_async(&key, &[n as u8]))
            .await
            .unwrap_or_else(|e| panic!("datagram {n} should go to the old address: {e}"));
        assert_eq!(recv(&old).await.0, [n as u8]);
    }
    assert_eq!(held_len(&transport.dns_cache, &key), MAX_HELD);

    gate.notify_one();
    for n in 0..MAX_HELD {
        assert_eq!(recv(&new).await.0, [n as u8]);
    }
    finished(&transport.dns_cache, &key).await;
    assert!(empty(&new), "the send past the cap should leave no copy");
    assert!(empty(&old));
    assert_eq!(sent(transport.stats()) as usize, 2 * MAX_HELD + 1);
}

/// A send that went to the old address is logged as sent and not as held, and a
/// failed refresh warns of nothing, since nothing is lost with the copy.
#[tokio::test]
async fn transport_send_to_a_stale_address_is_logged_as_sent_and_its_failed_refresh_not_at_all() {
    let (old, old_addr) = receiver();
    let gate = Arc::new(Notify::new());
    let (transport, _packets) = gated_transport(&gate, old_addr).await;
    let opened = gate.clone();
    transport.hook_resolver(Arc::new(move |_| {
        let gate = opened.clone();
        Box::pin(async move {
            gate.notified().await;
            Err(TransportError::InvalidAddress(NXDOMAIN.into()))
        })
    }));
    let key = name(38);
    seed_expired(&transport, &key, old_addr);
    // The receive loop logs its start before the capture, not in it.
    run_spawned().await;
    let (logs, _guard) = capture_logs_scoped();

    capped(transport.send_async(&key, b"A")).await.unwrap();
    assert_eq!(recv(&old).await.0, b"A");
    assert_eq!(held_len(&transport.dns_cache, &key), 1, "a copy is left");
    gate.notify_one();
    finished(&transport.dns_cache, &key).await;
    assert_eq!(
        logs.lines(),
        [format!(
            "TRACE message=UDP packet sent transport_id=transport:1 \
             remote_addr={old_addr} bytes=1"
        )]
    );
    assert_eq!(send_errors(transport.stats()), 0);
}

/// One held datagram that cannot be sent does not keep the next from its turn.
/// The lookup answers an address this socket's family does not reach.
#[tokio::test]
async fn transport_tries_and_counts_each_held_send_when_the_address_cannot_be_reached() {
    let gate = Arc::new(Notify::new());
    let (transport, _packets) = gated_transport(&gate, "[::1]:9".parse().unwrap()).await;
    let key = name(39);
    for data in [b"one", b"two"] {
        capped(transport.send_async(&key, data)).await.unwrap();
    }
    assert_eq!(held_len(&transport.dns_cache, &key), 2);

    gate.notify_one();
    finished(&transport.dns_cache, &key).await;
    let stats = transport.stats();
    assert_eq!((sent(stats), send_errors(stats)), (0, 2));
}

/// Off the node's task an expired address is as good as on it while its refresh
/// runs, for the caller that starts the refresh and for the next.
#[tokio::test]
async fn resolve_for_off_task_gives_a_stale_address_while_its_refresh_hangs() {
    let gate = Arc::new(Notify::new());
    let (transport, _packets) = gated_transport(&gate, addr_b()).await;
    let key = name(40);
    seed_expired(&transport, &key, addr_a());
    for call in ["first", "second"] {
        let got = capped(transport.resolve_for_off_task(&key)).await;
        assert!(
            matches!(got, Ok(a) if a == addr_a()),
            "{call} call: {got:?}"
        );
    }
    assert!(inflight(&transport.dns_cache, &key), "the refresh runs on");
}

/// An instance without a socket still looks the name up, and then says that it
/// is not started, whatever the lookup came to. It holds and counts nothing.
#[tokio::test]
async fn transport_send_to_a_name_without_a_socket_is_not_started_and_holds_nothing() {
    let (rx, rx_addr) = receiver();
    let gate = Arc::new(Notify::new());
    let (transport, _packets) = gated_transport(&gate, rx_addr).await;
    // The slot is emptied as the binder does while the interface is away.
    drop(transport.binding.clear());
    let (unknown, stale) = (name(26), name(27));
    seed_expired(&transport, &stale, rx_addr);

    for key in [&unknown, &stale] {
        let got = capped(transport.send_async(key, b"lost")).await;
        assert!(
            matches!(got, Err(TransportError::NotStarted)),
            "{key}: {got:?}"
        );
        assert!(
            inflight(&transport.dns_cache, key),
            "{key} was not looked up"
        );
        assert_eq!(held_len(&transport.dns_cache, key), 0);
        gate.notify_one();
        finished(&transport.dns_cache, key).await;
        // The name now has a current address.
        let got = capped(transport.send_async(key, b"lost")).await;
        assert!(
            matches!(got, Err(TransportError::NotStarted)),
            "{key}: {got:?}"
        );
    }
    assert!(empty(&rx));
    let stats = transport.stats().snapshot();
    assert_eq!((stats.packets_sent, stats.send_errors), (0, 0));
}

/// A lookup outlives a stop and a start. What it held before is gone, and what
/// is held after the start goes out by the new socket.
#[tokio::test]
async fn transport_restarted_during_a_lookup_sends_only_what_it_held_since_by_its_new_socket() {
    let (rx, rx_addr) = receiver();
    let gate = Arc::new(Notify::new());
    let (mut transport, _packets) = gated_transport(&gate, rx_addr).await;
    let key = name(28);
    capped(transport.send_async(&key, b"before")).await.unwrap();
    transport.stop_async().await.expect("stop transport");
    transport.start_async().await.expect("start it again");
    capped(transport.send_async(&key, b"after")).await.unwrap();
    assert_eq!(held_len(&transport.dns_cache, &key), 1);

    gate.notify_one();
    let from = transport.local_addr().unwrap();
    assert_eq!(recv(&rx).await, (b"after".to_vec(), from));
    finished(&transport.dns_cache, &key).await;
    assert!(empty(&rx), "what was held at the stop must not be sent");
    assert_eq!(sent(transport.stats()), 1);
}
