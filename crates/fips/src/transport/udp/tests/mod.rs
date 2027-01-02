use super::*;
use crate::transport::packet_channel;
use tokio::time::{Duration, timeout};

#[tokio::test(start_paused = true)]
async fn receive_error_backoff_yields_then_sleeps_and_resets() {
    let mut backoff = ReceiveErrorBackoff::default();

    // Check both a new receive loop and one reset by a received datagram.
    for _ in 0..2 {
        let start = tokio::time::Instant::now();
        {
            let mut retry = Box::pin(backoff.wait_after_error());
            assert!(futures::poll!(retry.as_mut()).is_pending());
            assert!(futures::poll!(retry.as_mut()).is_ready());
        }
        assert_eq!(tokio::time::Instant::now(), start);

        for delay_ms in [100, 200, 400, 800, 1000, 1000] {
            let mut retry = Box::pin(backoff.wait_after_error());
            assert!(futures::poll!(retry.as_mut()).is_pending());
            tokio::time::advance(Duration::from_millis(delay_ms - 1)).await;
            assert!(futures::poll!(retry.as_mut()).is_pending());
            tokio::time::advance(Duration::from_millis(1)).await;
            assert!(futures::poll!(retry.as_mut()).is_ready());
        }

        backoff.reset();
    }
}

// Return true in the parent after the child passes; false in the child so
// it runs the test body. Re-exec before opening sockets: other tests can
// spawn processes whose inherited descriptors keep a dropped socket open
// until exec. A separate process also bounds executor-starving regressions.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_receive_loop_test_in_child(test_name: &str) -> bool {
    const CHILD: &str = "FIPS_TEST_UDP_RECV_LOOP_CHILD";
    if std::env::var(CHILD).is_ok_and(|name| name == test_name) {
        return false;
    }

    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .env(CHILD, test_name)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("{test_name} timed out in child process");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{test_name} failed in child process:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "child did not run {test_name}: {}",
        String::from_utf8_lossy(&output.stdout),
    );
    true
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(start_paused = true)]
async fn receive_loop_backs_off_persistent_errors_and_remains_cancellable() {
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::os::fd::OwnedFd;

    if run_receive_loop_test_in_child(
        "transport::udp::tests::receive_loop_backs_off_persistent_errors_and_remains_cancellable",
    ) {
        return;
    }

    // A pending TCP connection keeps the listener readable, but receiving
    // datagrams from it fails. This drives the real receive loop through
    // repeated socket errors without closing a descriptor it still owns.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let socket = UdpRawSocket::adopt(UdpSocket::from(OwnedFd::from(listener)), 65536, 65536)
        .unwrap()
        .into_async()
        .unwrap();
    let stats = Arc::new(UdpStats::new());
    let (tx, _rx) = packet_channel(1);
    let task = tokio::spawn(udp_receive_loop(
        socket,
        TransportId::new(1),
        tx,
        1280,
        stats.clone(),
        None,
    ));

    let deadline = Instant::now() + Duration::from_secs(1);
    while stats.snapshot().recv_errors < 2 {
        assert!(
            Instant::now() < deadline,
            "first receive error did not retry without sleeping",
        );
        tokio::task::yield_now().await;
    }
    assert_eq!(stats.snapshot().recv_errors, 2);

    for (index, delay_ms) in [100, 200, 400, 800, 1000, 1000].into_iter().enumerate() {
        tokio::time::advance(Duration::from_millis(delay_ms - 1)).await;
        tokio::task::yield_now().await;
        assert_eq!(stats.snapshot().recv_errors, index as u64 + 2);
        tokio::time::advance(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(stats.snapshot().recv_errors, index as u64 + 3);
    }

    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn receive_loop_resets_backoff_after_a_datagram() {
    use std::net::UdpSocket;

    if run_receive_loop_test_in_child(
        "transport::udp::tests::receive_loop_resets_backoff_after_a_datagram",
    ) {
        return;
    }

    // Sending to a closed loopback port queues ECONNREFUSED. Also queue a
    // datagram: EPOLLERR alone does not satisfy AsyncFd::readable(). The
    // receive syscall reports the error before draining the datagram.
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    let receiver_addr = receiver.local_addr().unwrap();
    receiver.connect(peer_addr).unwrap();
    let probe = receiver.try_clone().unwrap();
    let socket = UdpRawSocket::adopt(receiver, 65536, 65536)
        .unwrap()
        .into_async()
        .unwrap();
    let stats = Arc::new(UdpStats::new());
    let (tx, mut rx) = packet_channel(2);
    let mut receive_loop = Box::pin(udp_receive_loop(
        socket,
        TransportId::new(1),
        tx,
        1280,
        stats.clone(),
        None,
    ));
    drop(peer);

    async fn poll_until_errors(
        mut receive_loop: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
        stats: &UdpStats,
        count: u64,
    ) {
        let deadline = Instant::now() + Duration::from_secs(1);
        while stats.snapshot().recv_errors < count {
            assert!(
                Instant::now() < deadline,
                "missing ICMP receive error {count} (received {})",
                stats.snapshot().recv_errors,
            );
            assert!(futures::poll!(receive_loop.as_mut()).is_pending());
            tokio::task::yield_now().await;
        }
        assert_eq!(stats.snapshot().recv_errors, count);
    }

    probe.send(b"probe").unwrap();
    let peer = UdpSocket::bind(peer_addr).unwrap();
    peer.send_to(b"recovered", receiver_addr).unwrap();
    drop(peer);
    poll_until_errors(receive_loop.as_mut(), &stats, 1).await;
    // Poll explicitly so the first error's yield cannot drain the queued
    // datagram before a second error has been injected.
    probe.send(b"probe").unwrap();
    poll_until_errors(receive_loop.as_mut(), &stats, 2).await;
    tokio::time::advance(Duration::from_millis(99)).await;
    assert!(futures::poll!(receive_loop.as_mut()).is_pending());
    assert!(rx.try_recv().is_err());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(futures::poll!(receive_loop.as_mut()).is_pending());
    let packet = rx.try_recv().expect("receive loop did not recover");
    assert_eq!(packet.data, b"recovered");

    let start = tokio::time::Instant::now();
    probe.send(b"probe").unwrap();
    let peer = UdpSocket::bind(peer_addr).unwrap();
    peer.send_to(b"after reset", receiver_addr).unwrap();
    poll_until_errors(receive_loop.as_mut(), &stats, 3).await;
    assert!(rx.try_recv().is_err());
    assert!(futures::poll!(receive_loop.as_mut()).is_pending());
    let packet = rx
        .try_recv()
        .expect("first error after reset did not yield");
    assert_eq!(packet.data, b"after reset");
    assert_eq!(tokio::time::Instant::now(), start);
}

/// A distinct hostname key, so each store is a fresh entry.
fn dns_key(n: usize) -> TransportAddr {
    TransportAddr::from(format!("host{n}.example:2121"))
}

fn dns_value() -> SocketAddr {
    "198.51.100.1:2121".parse().unwrap()
}

/// The cache is keyed by strings a remote party can choose, so its size
/// has to be bounded no matter how many distinct names are dialed.
#[test]
fn dns_cache_store_refuses_to_exceed_the_cap() {
    const CAP: usize = 8;
    let now = Instant::now();
    let mut cache = HashMap::new();

    for n in 0..CAP + 5 {
        cache_store(&mut cache, dns_key(n), dns_value(), now, CAP);
        assert!(
            cache.len() <= CAP,
            "cache grew to {} entries past a cap of {CAP}",
            cache.len()
        );
    }
}

/// A stale entry used to be overwritten on the next dial of the same name
/// and otherwise never removed, so a name dialed once sat there forever.
#[test]
fn dns_cache_store_evicts_entries_past_the_stale_limit() {
    let t0 = Instant::now();
    let later = t0 + dns::DNS_CACHE_STALE_LIMIT + Duration::from_secs(1);
    let mut cache = HashMap::new();
    cache.insert(dns_key(0), (dns_value(), t0));

    cache_store(
        &mut cache,
        dns_key(1),
        dns_value(),
        later,
        DNS_CACHE_MAX_ENTRIES,
    );

    assert!(
        !cache.contains_key(&dns_key(0)),
        "an entry past the stale limit should be swept, not left to accumulate"
    );
    assert!(cache_lookup(&cache, &dns_key(0), later).is_none());
    assert!(cache_lookup(&cache, &dns_key(1), later).is_some());
}

/// With nothing expired, the cap is enforced by dropping the oldest entry.
/// The ages here are all well inside the TTL, so the expiry sweep cannot
/// be what makes room and the eviction branch is the one under test.
#[test]
fn dns_cache_store_evicts_the_oldest_entry_when_every_entry_is_fresh() {
    const CAP: usize = 4;
    let now = Instant::now();
    let mut cache = HashMap::new();
    for n in 0..CAP {
        let age = Duration::from_secs((CAP - n) as u64);
        assert!(age < DNS_CACHE_TTL, "fixture must stay inside the TTL");
        let cached_at = now.checked_sub(age).expect("monotonic clock");
        cache.insert(dns_key(n), (dns_value(), cached_at));
    }
    assert_eq!(cache.len(), CAP, "no entry should be expired going in");

    cache_store(&mut cache, dns_key(CAP), dns_value(), now, CAP);

    assert_eq!(cache.len(), CAP);
    assert!(
        !cache.contains_key(&dns_key(0)),
        "the oldest entry should be the one evicted"
    );
    for n in 1..=CAP {
        assert!(
            cache.contains_key(&dns_key(n)),
            "entry {n} should have survived"
        );
    }
}

/// Re-resolving a name already cached is the common case on a live node.
/// It must not cost another entry its place.
#[test]
fn dns_cache_store_refreshing_an_existing_key_evicts_nothing() {
    const CAP: usize = 4;
    let now = Instant::now();
    let mut cache = HashMap::new();
    for n in 0..CAP {
        let cached_at = now
            .checked_sub(Duration::from_secs((CAP - n) as u64))
            .expect("monotonic clock");
        cache.insert(dns_key(n), (dns_value(), cached_at));
    }

    cache_store(&mut cache, dns_key(0), dns_value(), now, CAP);

    assert_eq!(cache.len(), CAP);
    for n in 0..CAP {
        assert!(cache.contains_key(&dns_key(n)), "entry {n} should remain");
    }
    assert_eq!(cache_lookup(&cache, &dns_key(0), now), Some(dns_value()));
}

pub(super) fn make_config(port: u16) -> UdpConfig {
    UdpConfig {
        bind_addr: Some(format!("127.0.0.1:{}", port)),
        mtu: Some(1280),
        ..Default::default()
    }
}

#[tokio::test]
async fn test_start_stop() {
    let (tx, _rx) = packet_channel(100);
    let mut transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);

    assert_eq!(transport.state(), TransportState::Configured);

    transport.start_async().await.unwrap();
    assert_eq!(transport.state(), TransportState::Up);
    assert!(transport.local_addr().is_some());

    transport.stop_async().await.unwrap();
    assert_eq!(transport.state(), TransportState::Down);
}

#[tokio::test]
async fn test_double_start_fails() {
    let (tx, _rx) = packet_channel(100);
    let mut transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);

    transport.start_async().await.unwrap();

    let result = transport.start_async().await;
    assert!(matches!(result, Err(TransportError::AlreadyStarted)));

    transport.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_stop_not_started_fails() {
    let (tx, _rx) = packet_channel(100);
    let mut transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);

    let result = transport.stop_async().await;
    assert!(matches!(result, Err(TransportError::NotStarted)));
}

#[tokio::test]
async fn test_send_recv() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, mut rx2) = packet_channel(100);

    let mut t1 = UdpTransport::new(TransportId::new(1), None, make_config(0), tx1);
    let mut t2 = UdpTransport::new(TransportId::new(2), None, make_config(0), tx2);

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let addr1 = t1.local_addr().unwrap();
    let addr2 = t2.local_addr().unwrap();

    // Send from t1 to t2
    let data = b"hello world";
    let bytes_sent = t1
        .send_async(&TransportAddr::from_string(&addr2.to_string()), data)
        .await
        .unwrap();
    assert_eq!(bytes_sent, data.len());

    // Receive on t2
    let packet = timeout(Duration::from_secs(1), rx2.recv())
        .await
        .expect("timeout")
        .expect("channel closed");

    assert_eq!(packet.data, data);
    assert_eq!(
        packet.remote_addr.as_str(),
        Some(addr1.to_string().as_str())
    );

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_bidirectional() {
    let (tx1, mut rx1) = packet_channel(100);
    let (tx2, mut rx2) = packet_channel(100);

    let mut t1 = UdpTransport::new(TransportId::new(1), None, make_config(0), tx1);
    let mut t2 = UdpTransport::new(TransportId::new(2), None, make_config(0), tx2);

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let addr1 = TransportAddr::from_string(&t1.local_addr().unwrap().to_string());
    let addr2 = TransportAddr::from_string(&t2.local_addr().unwrap().to_string());

    // Send from t1 to t2
    t1.send_async(&addr2, b"ping").await.unwrap();

    // Receive on t2
    let packet = timeout(Duration::from_secs(1), rx2.recv())
        .await
        .expect("timeout")
        .expect("channel closed");
    assert_eq!(packet.data, b"ping");

    // Send from t2 to t1
    t2.send_async(&addr1, b"pong").await.unwrap();

    // Receive on t1
    let packet = timeout(Duration::from_secs(1), rx1.recv())
        .await
        .expect("timeout")
        .expect("channel closed");
    assert_eq!(packet.data, b"pong");

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_mtu_exceeded() {
    let (tx, _rx) = packet_channel(100);
    let mut transport = UdpTransport::new(
        TransportId::new(1),
        None,
        UdpConfig {
            mtu: Some(100),
            ..make_config(0)
        },
        tx,
    );

    transport.start_async().await.unwrap();

    let oversized = vec![0u8; 200];
    let result = transport
        .send_async(&TransportAddr::from_string("127.0.0.1:9999"), &oversized)
        .await;

    assert!(matches!(result, Err(TransportError::MtuExceeded { .. })));

    transport.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_send_not_started() {
    let (tx, _rx) = packet_channel(100);
    let transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);

    let result = transport
        .send_async(&TransportAddr::from_string("127.0.0.1:9999"), b"test")
        .await;

    assert!(matches!(result, Err(TransportError::NotStarted)));
}

#[tokio::test]
async fn test_discover_returns_empty() {
    let (tx, _rx) = packet_channel(100);
    let transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);

    // Discovery returns empty until multicast/DNS-SD is implemented
    let peers = transport.discover().unwrap();
    assert!(peers.is_empty());
}

#[test]
fn test_transport_type() {
    let (tx, _rx) = packet_channel(100);
    let transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);

    assert_eq!(transport.transport_type().name, "udp");
    assert!(!transport.transport_type().connection_oriented);
    assert!(!transport.transport_type().reliable);
}

#[test]
fn test_sync_methods_return_not_supported() {
    let (tx, _rx) = packet_channel(100);
    let mut transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);

    assert!(matches!(
        transport.start(),
        Err(TransportError::NotSupported(_))
    ));
    assert!(matches!(
        transport.stop(),
        Err(TransportError::NotSupported(_))
    ));
    assert!(matches!(
        transport.send(&TransportAddr::from_string("test"), b"data"),
        Err(TransportError::NotSupported(_))
    ));
}

#[tokio::test]
async fn test_resolve_socket_addr_ip() {
    let addr = TransportAddr::from_string("192.168.1.1:2121");
    let result = resolve_socket_addr_for(&addr, None).await.unwrap();
    assert_eq!(result.to_string(), "192.168.1.1:2121");
}

#[tokio::test]
async fn test_resolve_socket_addr_invalid() {
    let invalid = TransportAddr::from_string("nonexistent.invalid.:2121");
    assert!(resolve_socket_addr_for(&invalid, None).await.is_err());

    let binary = TransportAddr::new(vec![0xff, 0x80]);
    assert!(resolve_socket_addr_for(&binary, None).await.is_err());
}

#[tokio::test]
async fn test_resolve_socket_addr_hostname() {
    let addr = TransportAddr::from_string("localhost:2121");
    let result = resolve_socket_addr_for(&addr, None).await.unwrap();
    // localhost should resolve to 127.0.0.1 or [::1]
    assert!(result.ip().is_loopback());
    assert_eq!(result.port(), 2121);
}

/// An IPv4-bound transport asked to send to an IPv6 address must fail
/// with an error that names the family mismatch, not the kernel's
/// "Address family not supported by protocol".
#[tokio::test]
async fn an_ipv4_socket_sending_to_ipv6_is_a_named_error() {
    let (tx, _rx) = packet_channel(100);
    let mut transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);
    transport.start_async().await.unwrap();
    let err = transport
        .send_async(&TransportAddr::from_string("[::1]:9"), b"x")
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("IPv6") && msg.contains("IPv4"), "{msg}");
    assert!(!msg.contains("os error"), "{msg}");
    transport.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_congestion_reports_kernel_drops() {
    let (tx, _rx) = packet_channel(100);
    let transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);

    // Before start, congestion should still report (from stats)
    let cong = transport.congestion();
    assert_eq!(cong.recv_drops, Some(0));
}

#[test]
fn test_accept_connections_default_true() {
    let (tx, _rx) = packet_channel(100);
    let transport = UdpTransport::new(TransportId::new(1), None, make_config(0), tx);
    // Default UdpConfig has accept_connections unset → true.
    assert!(transport.accept_connections());
}

#[test]
fn test_accept_connections_false_when_configured() {
    let (tx, _rx) = packet_channel(100);
    let transport = UdpTransport::new(
        TransportId::new(1),
        None,
        UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            accept_connections: Some(false),
            ..Default::default()
        },
        tx,
    );
    assert!(!transport.accept_connections());
}

#[test]
fn test_accept_connections_forced_false_in_outbound_only() {
    let (tx, _rx) = packet_channel(100);
    let transport = UdpTransport::new(
        TransportId::new(1),
        None,
        UdpConfig {
            outbound_only: Some(true),
            accept_connections: Some(true), // explicit true; outbound_only wins
            ..Default::default()
        },
        tx,
    );
    assert!(!transport.accept_connections());
}

#[tokio::test]
async fn test_outbound_only_binds_ephemeral() {
    // outbound_only=true must override bind_addr to 0.0.0.0:0 so the
    // kernel picks a source port and there is no listener on a known
    // port. The runtime should bind successfully even if `bind_addr`
    // is explicitly set in the config (a warn fires; not asserted
    // here).
    let (tx, _rx) = packet_channel(100);
    let mut transport = UdpTransport::new(
        TransportId::new(1),
        None,
        UdpConfig {
            bind_addr: Some("127.0.0.1:65535".to_string()),
            outbound_only: Some(true),
            ..Default::default()
        },
        tx,
    );

    transport.start_async().await.unwrap();
    let local = transport.local_addr().unwrap();
    // Ephemeral port: kernel-assigned, non-zero, never matches the
    // configured 65535 (since outbound_only ignored bind_addr).
    assert_ne!(local.port(), 65535);
    assert!(local.port() > 0);
    // Source IP picked by the kernel; v4 INADDR_ANY before binding,
    // resolves to 0.0.0.0 on the local end.
    assert!(local.ip().is_unspecified());
    transport.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_punch_probe_dropped() {
    let (tx_recv, mut rx_recv) = packet_channel(100);
    let (tx_send, _rx_send) = packet_channel(100);

    let mut t_recv = UdpTransport::new(TransportId::new(1), None, make_config(0), tx_recv);
    let mut t_send = UdpTransport::new(TransportId::new(2), None, make_config(0), tx_send);

    t_recv.start_async().await.unwrap();
    t_send.start_async().await.unwrap();

    let recv_addr = t_recv.local_addr().unwrap();
    let recv_addr_str = TransportAddr::from_string(&recv_addr.to_string());

    // Probe (PUNCH_MAGIC = "NPTC", be) followed by sequence + payload.
    let mut probe = vec![0u8; 16];
    probe[..4].copy_from_slice(&0x4E505443u32.to_be_bytes());
    t_send.send_async(&recv_addr_str, &probe).await.unwrap();

    // Ack (PUNCH_ACK_MAGIC = "NPTA", be).
    let mut ack = vec![0u8; 16];
    ack[..4].copy_from_slice(&0x4E505441u32.to_be_bytes());
    t_send.send_async(&recv_addr_str, &ack).await.unwrap();

    // A real (non-punch) packet must still arrive.
    let real = b"valid-fmp-frame";
    t_send.send_async(&recv_addr_str, real).await.unwrap();

    // First message read should be the real one — punch probe + ack
    // both filtered silently.
    let packet = timeout(Duration::from_secs(1), rx_recv.recv())
        .await
        .expect("timeout waiting for real packet")
        .expect("channel closed");
    assert_eq!(packet.data, real);

    // No further packets should be queued (probe + ack dropped).
    let no_more = timeout(Duration::from_millis(200), rx_recv.recv()).await;
    assert!(no_more.is_err(), "punch probe/ack leaked through filter");

    t_recv.stop_async().await.unwrap();
    t_send.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_send_recv_ip_string() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, mut rx2) = packet_channel(100);

    let mut t1 = UdpTransport::new(TransportId::new(1), None, make_config(0), tx1);
    let mut t2 = UdpTransport::new(TransportId::new(2), None, make_config(0), tx2);

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let port2 = t2.local_addr().unwrap().port();

    // Send using IP string address
    let data = b"hello via ip string";
    let bytes_sent = t1
        .send_async(
            &TransportAddr::from_string(&format!("127.0.0.1:{}", port2)),
            data,
        )
        .await
        .unwrap();
    assert_eq!(bytes_sent, data.len());

    // Receive on t2
    let packet = timeout(Duration::from_secs(1), rx2.recv())
        .await
        .expect("timeout")
        .expect("channel closed");

    assert_eq!(packet.data, data);

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

/// Burst more than one datagram into the kernel queue before yielding to
/// the receive loop, then assert all are delivered in arrival order. On
/// Linux/macOS this exercises the recvmmsg / recvmsg_x batching path
/// (multiple datagrams reaped per syscall); on other unix targets it
/// degrades to N single-packet recvmsg calls and still must pass.
#[tokio::test]
async fn test_burst_recv_batch() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, mut rx2) = packet_channel(100);

    let mut t1 = UdpTransport::new(TransportId::new(1), None, make_config(0), tx1);
    let mut t2 = UdpTransport::new(TransportId::new(2), None, make_config(0), tx2);

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let addr2 = TransportAddr::from_string(&t2.local_addr().unwrap().to_string());

    // Fire BURST datagrams back-to-back. Each carries its index in the
    // first 4 bytes so we can verify per-datagram boundaries (recvmsg_x
    // must not coalesce them).
    const BURST: u32 = 10;
    for i in 0..BURST {
        let mut payload = vec![0u8; 32];
        payload[..4].copy_from_slice(&i.to_be_bytes());
        payload[4..].fill(b'x');
        t1.send_async(&addr2, &payload).await.unwrap();
    }

    // Drain. Order must match send order (UDP loopback is in-order, and
    // recvmmsg/recvmsg_x preserve it across the batch).
    for expected in 0..BURST {
        let packet = timeout(Duration::from_secs(1), rx2.recv())
            .await
            .expect("timeout draining burst")
            .expect("channel closed");
        assert_eq!(packet.data.len(), 32);
        let got = u32::from_be_bytes(packet.data[..4].try_into().unwrap());
        assert_eq!(got, expected, "datagram out of order");
    }

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}
