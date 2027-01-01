//! Sending: which connection carries a frame, and what a sender is told when
//! none does or when the peer has stopped reading.

use super::test_common::{hand_made, lines_with, make_config, make_outbound_config};
use super::*;
use crate::testutil::wait_until;
use crate::transport::framing::{build_established_frame, build_msg1_frame, build_msg2_frame};
use crate::transport::packet_channel;
use crate::transport::test_dial::connected;
use fips_core::transport::stream::table::Next;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

#[tokio::test]
async fn test_send_not_started() {
    let (tx, _rx) = packet_channel(100);
    let transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);

    let result = transport
        .send_async(&TransportAddr::from_string("127.0.0.1:9999"), b"test")
        .await;

    assert!(matches!(result, Err(TransportError::NotStarted)));
}

#[tokio::test]
async fn test_send_recv() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, mut rx2) = packet_channel(100);

    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    let mut t2 = TcpTransport::new(TransportId::new(2), None, make_config(), tx2);

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let remote = TransportAddr::from_string(&t2.local_addr().unwrap().to_string());

    let frame = build_established_frame(4);
    connected(&t1, &remote).await;
    let bytes_sent = t1.send_async(&remote, &frame).await.unwrap();
    assert_eq!(bytes_sent, frame.len());

    // Receive on t2
    let packet = timeout(Duration::from_secs(2), rx2.recv())
        .await
        .expect("timeout")
        .expect("channel closed");

    assert_eq!(packet.data, frame);

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

#[tokio::test]
async fn test_bidirectional() {
    let (tx1, mut rx1) = packet_channel(100);
    let (tx2, mut rx2) = packet_channel(100);

    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_config(), tx1);
    let mut t2 = TcpTransport::new(TransportId::new(2), None, make_config(), tx2);

    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();

    let addr1 = TransportAddr::from_string(&t1.local_addr().unwrap().to_string());
    let addr2 = TransportAddr::from_string(&t2.local_addr().unwrap().to_string());

    // Build valid FMP msg1 frame (114 bytes)
    let msg1_frame = build_msg1_frame();

    // Send from t1 to t2
    connected(&t1, &addr2).await;
    t1.send_async(&addr2, &msg1_frame).await.unwrap();

    let packet = timeout(Duration::from_secs(2), rx2.recv())
        .await
        .expect("timeout")
        .expect("channel closed");
    assert_eq!(packet.data, msg1_frame);

    // Build valid FMP msg2 frame (69 bytes)
    let msg2_frame = build_msg2_frame();

    // Send from t2 to t1
    connected(&t2, &addr1).await;
    t2.send_async(&addr1, &msg2_frame).await.unwrap();

    let packet = timeout(Duration::from_secs(2), rx1.recv())
        .await
        .expect("timeout")
        .expect("channel closed");
    assert_eq!(packet.data, msg2_frame);

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

/// **The property this transport's send path exists to guarantee.**
///
/// A peer that stops reading fills its receive window, then this node's
/// kernel send buffer, and from that moment `write_all` blocks until the
/// peer drains or the connection dies. The callers are the rx loop's tick
/// handlers — the heartbeat sweep among them — so a blocking send holds
/// every other arm of the select behind it: control RPCs, forwarding,
/// every other peer's liveness. A medium change is precisely the condition
/// that produces such a peer, which is how this was found.
///
/// The writer task owns the write half, so `send_async` can only ever
/// enqueue. This drives a peer that accepts the connection and then never
/// reads, pushes far more than any socket buffer will hold, and asserts
/// every call returns promptly — failing once the queue fills, rather than
/// blocking on a peer that is not listening.
#[tokio::test]
async fn a_peer_that_stops_reading_cannot_block_the_sender() {
    let (tx1, _rx1) = packet_channel(100);
    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    t1.start_async().await.unwrap();

    // A listener that accepts and then never reads a byte. Holding the
    // stream is the point: dropping it would close the connection and turn
    // the writes into fast errors, which is not the case under test.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let deaf = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop(stream);
    });
    let remote = TransportAddr::from_string(&listen_addr.to_string());
    connected(&t1, &remote).await;

    // Enough to overrun any plausible socket buffer plus the queue behind
    // it, so the blocking case cannot be missed by sending too little.
    let frame = vec![0xAB; 1400];
    let mut queued = 0usize;
    let mut refused = 0usize;
    for _ in 0..8000 {
        // The budget is per call and generous: a healthy enqueue is
        // microseconds, while the old unbounded write parked here until
        // the peer drained, which it never does.
        match timeout(Duration::from_secs(2), t1.send_async(&remote, &frame)).await {
            Ok(Ok(_)) => queued += 1,
            Ok(Err(_)) => refused += 1,
            Err(_) => panic!(
                "send blocked on a peer that stopped reading; \
                 the write is back on the caller's task"
            ),
        }
    }

    assert!(queued > 0, "the first sends must be accepted");
    assert!(
        refused > 0,
        "a peer that never drains must eventually have sends refused rather than \
         queued without bound: queued={queued}"
    );

    deaf.abort();
}

/// A reply addressed to an inbound peer goes back over the connection that
/// peer opened, rather than dialing its ephemeral port.
///
/// An inbound entry is keyed by the four-tuple, but a caller answering a
/// received packet knows only the remote address it came from. The pool has
/// to resolve that address to the entry; if it does not, the send fails.
#[tokio::test]
async fn a_reply_to_an_inbound_peer_uses_the_connection_it_arrived_on() {
    let (tx, mut rx) = packet_channel(100);
    let mut transport = TcpTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.start_async().await.unwrap();
    let listen = transport.local_addr().unwrap();

    let mut peer = TcpStream::connect(listen).await.unwrap();
    peer.write_all(&build_msg1_frame()).await.unwrap();
    let packet = timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout waiting for the inbound frame")
        .expect("packet channel closed");

    let reply = build_msg2_frame();
    transport
        .send_async(&packet.remote_addr, &reply)
        .await
        .expect("a reply to an inbound peer should use its connection");

    let mut received = vec![0u8; reply.len()];
    timeout(Duration::from_secs(2), peer.read_exact(&mut received))
        .await
        .expect("timeout waiting for the reply")
        .expect("reply read failed");
    assert_eq!(received, reply);

    drop(peer);
    transport.stop_async().await.unwrap();
}

/// With no pooled connection and no connect under way, `send_existing`
/// fails with `NotConnected` and opens nothing.
#[tokio::test]
async fn send_existing_without_connection_fails_fast_and_dials_nothing() {
    let (tx1, _rx1) = packet_channel(100);
    let (tx2, _rx2) = packet_channel(100);
    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    let mut t2 = TcpTransport::new(TransportId::new(2), None, make_config(), tx2);
    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();
    // Reachable, so a send that dialed would succeed.
    let remote = TransportAddr::from_string(&t2.local_addr().unwrap().to_string());

    let result = t1.send_existing(&remote, &build_msg1_frame()).await;

    assert!(
        matches!(result, Err(TransportError::NotConnected)),
        "expected NotConnected, got {result:?}"
    );
    assert!(
        t1.pool.lock().table().dial(&remote).is_none(),
        "a connect was started"
    );
    assert_eq!(t1.connection_state_sync(&remote), ConnectionState::None);
    assert_eq!(t1.stats().snapshot().connections_established, 0);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        t2.stats().snapshot().connections_accepted,
        0,
        "the remote saw a connection"
    );

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

/// A pooled connection that cannot take a frame is still reported, as
/// `send_existing` finds it and fails on the enqueue rather than with
/// `NotConnected`. Reporting it as absent would let an off-link msg1 be answered
/// as a rekey whose reply cannot be sent.
#[tokio::test]
async fn has_connection_reports_a_pooled_connection_whose_queue_is_full() {
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let remote = TransportAddr::from_string("127.0.0.1:9");
    let key = PoolKey::outbound(remote.clone());
    t.pool.lock().join(key, None, |_| hand_made(1234));
    for _ in 0..64 {
        t.send_existing(&remote, &build_msg1_frame()).await.unwrap();
    }

    assert!(
        matches!(
            t.send_existing(&remote, &build_msg1_frame()).await,
            Err(TransportError::SendFailed(_))
        ),
        "a full queue fails the enqueue, not the lookup"
    );
    assert!(
        t.has_connection(&remote).await,
        "a pooled connection with a full queue is reported"
    );

    t.stop_async().await.unwrap();
}

/// A loop that ends without having said why, as by a panic, takes its connection
/// with it: the other loop stops, there is one close line, and a send finds no
/// connection, so that the caller may open another. Left in the pool, it would
/// take frames that nobody writes, or never notice that its peer has gone.
#[tokio::test]
async fn a_connection_one_of_whose_loops_has_ended_without_a_word_is_gone() {
    for name in ["writer", "reader"] {
        let (logs, guard) = crate::testutil::capture_logs_scoped();
        let (mut t, remote, mut far) = connected_pair().await;
        // Each has to run before it can be ended in its middle.
        let frame = build_msg1_frame();
        t.send_existing(&remote, &frame).await.unwrap();
        reads(&mut far, std::iter::once(frame.clone())).await;
        let (ends, other) = {
            let shared = t.pool.lock();
            let conn = shared.find(&remote).expect("precondition: it is pooled");
            let (writer, reader) = (&conn.send_task, &conn.recv_task);
            let (ends, other) = match name {
                "writer" => (writer, reader),
                _ => (reader, writer),
            };
            (ends.abort_handle(), other.abort_handle())
        };

        ends.abort();
        assert!(
            wait_until(|| other.is_finished(), Duration::from_secs(3)).await,
            "defect: after the {name} the other loop goes on"
        );
        drop(guard);
        let sent = t.send_existing(&remote, &frame).await;
        assert!(
            matches!(sent, Err(TransportError::NotConnected)),
            "defect: after the {name} a send answers {sent:?}"
        );
        assert!(
            !t.has_connection(&remote).await,
            "defect: after the {name} the connection is reported"
        );
        assert_eq!(t.stats().snapshot().pool_outbound, 0, "defect: {name}");
        assert_eq!(
            lines_with(&logs, "Closed TCP connection").len(),
            1,
            "defect: close lines after the {name}"
        );
        assert_eq!(
            t.connection_state_sync(&remote),
            ConnectionState::None,
            "defect: after the {name} nothing may be dialled"
        );
        t.stop_async().await.unwrap();
    }
}

/// The moment between the writer's question and its wait, taken apart: the test
/// is the writer here. A frame queued in that moment, and a close in it, leave a
/// wake-up behind, so the wait ends at once.
#[tokio::test]
async fn a_writer_told_to_wait_is_woken_by_what_happened_before_it_waits() {
    let (tx, _rx) = packet_channel(1);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let remote = TransportAddr::from_string("127.0.0.1:9");
    let mut own = None;
    t.pool
        .lock()
        .join(PoolKey::outbound(remote.clone()), None, |id| {
            own = Some(id);
            hand_made(0)
        });
    let id = own.expect("it was given an id");
    let wake = t.pool.lock().find(&remote).unwrap().wake.clone();
    let ask = || t.pool.lock().next_frame(id);
    let woken = || timeout(Duration::from_secs(1), wake.notified());

    let frame = build_msg1_frame();
    assert_eq!(ask(), Next::Wait, "precondition: nothing is queued");
    t.send_existing(&remote, &frame).await.unwrap();
    woken()
        .await
        .expect("defect: the writer sleeps on a queued frame");
    assert_eq!(ask(), Next::Write(frame));

    assert_eq!(ask(), Next::Wait);
    t.close_connection_async(&remote).await;
    woken().await.expect("defect: the writer sleeps on a close");
    assert_eq!(ask(), Next::Stop);

    t.stop_async().await.unwrap();
}

/// A reply to a peer that connected in goes back on that inbound
/// connection.
#[tokio::test]
async fn send_existing_replies_on_a_live_inbound_connection() {
    let (tx1, mut rx1) = packet_channel(100);
    let (tx2, mut rx2) = packet_channel(100);
    let mut t1 = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx1);
    let mut t2 = TcpTransport::new(TransportId::new(2), None, make_config(), tx2);
    t1.start_async().await.unwrap();
    t2.start_async().await.unwrap();
    let remote = TransportAddr::from_string(&t2.local_addr().unwrap().to_string());

    connected(&t1, &remote).await;
    t1.send_async(&remote, &build_msg1_frame()).await.unwrap();
    let inbound = timeout(Duration::from_secs(2), rx2.recv())
        .await
        .expect("timeout")
        .expect("channel closed");
    // The frame is only forwarded once the accept loop has pooled the
    // connection, so a reply to its address finds it.
    let reply = build_msg2_frame();
    t2.send_existing(&inbound.remote_addr, &reply)
        .await
        .unwrap();

    let packet = timeout(Duration::from_secs(2), rx1.recv())
        .await
        .expect("timeout")
        .expect("channel closed");
    assert_eq!(packet.data, reply);
    assert_eq!(
        t2.stats().snapshot().connections_established,
        0,
        "the reply dialed"
    );

    t1.stop_async().await.unwrap();
    t2.stop_async().await.unwrap();
}

/// A frame that is like no other of a test: `lane` and `n` in front, and a
/// length and a filling of its own.
fn numbered(lane: Lane, n: u8) -> Vec<u8> {
    let mut frame = vec![n; 40 + 3 * usize::from(n)];
    frame[0] = lane as u8;
    frame
}

/// A started transport with a connection to a far end that reads nothing by
/// itself, and that end.
async fn connected_pair() -> (TcpTransport, TransportAddr, TcpStream) {
    let (tx, _rx) = packet_channel(1);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = TransportAddr::from_socket_addr(listener.local_addr().unwrap());
    connected(&t, &remote).await;
    let (far, _) = listener.accept().await.unwrap();
    (t, remote, far)
}

/// Offer frames 0 to 99 of `lane` without letting the writer run in between:
/// how many were taken before the first refusal.
async fn fill(t: &TcpTransport, lane: Lane, to: &TransportAddr) -> u8 {
    for n in 0..100 {
        match t.send_lane(lane, to, &numbered(lane, n)).await {
            Ok(_) => {}
            Err(TransportError::SendFailed(_)) => return n,
            Err(other) => panic!("defect: a full queue answers {other:?}"),
        }
    }
    100
}

/// Read what `frames` are together from `far`, which must be exactly them.
async fn reads(far: &mut TcpStream, frames: impl Iterator<Item = Vec<u8>>) {
    for (at, frame) in frames.enumerate() {
        let mut read = vec![0; frame.len()];
        timeout(Duration::from_secs(5), far.read_exact(&mut read))
            .await
            .unwrap_or_else(|_| panic!("defect: frame {at} never came"))
            .unwrap();
        let differs = read.iter().zip(&frame).position(|(a, b)| a != b);
        assert_eq!(
            differs, None,
            "defect: frame {at} is another one, or torn: the first byte that differs"
        );
    }
}

/// The exact point at which a sender is refused: 64 frames wait for a writer
/// that has not run, the next one does not. The refusal is counted once, costs
/// none of the frames before it, and ends when the writer has taken some.
///
/// The test's runtime has one thread and a send never yields, so the writer
/// cannot run between two of them.
#[tokio::test]
async fn a_connection_takes_64_data_frames_before_its_writer_runs_and_refuses_the_next() {
    let (mut t, remote, mut far) = connected_pair().await;

    let taken = fill(&t, Lane::Data, &remote).await;
    let stats = t.stats().snapshot();
    assert_eq!(
        stats.packets_sent, 0,
        "precondition: the writer has not run"
    );
    assert_eq!(taken, 64, "defect: frames taken before the first refusal");
    assert_eq!(
        stats.send_errors, 1,
        "defect: one refusal is one send error"
    );

    reads(&mut far, (0..64).map(|n| numbered(Lane::Data, n))).await;
    let last = numbered(Lane::Data, 99);
    t.send_existing(&remote, &last)
        .await
        .expect("defect: refused although the writer has taken every frame");
    reads(&mut far, std::iter::once(last)).await;

    t.stop_async().await.unwrap();
}

/// What waits in both queues goes out path messages first, each queue in the
/// order it was filled, and every frame whole. The two are bounded apart: 64
/// frames of data take none of the 8 places for path messages.
#[tokio::test]
async fn the_writer_sends_waiting_path_messages_and_then_data_each_in_order_and_whole() {
    let (mut t, remote, mut far) = connected_pair().await;

    let data = fill(&t, Lane::Data, &remote).await;
    let paths = fill(&t, Lane::Path, &remote).await;
    let stats = t.stats().snapshot();
    assert_eq!(
        stats.packets_sent, 0,
        "precondition: the writer has not run"
    );
    assert_eq!(
        (data, paths),
        (64, 8),
        "defect: (data, path messages) taken"
    );
    assert_eq!(stats.send_errors, 2, "defect: a refusal in each queue");

    let paths = (0..8).map(|n| numbered(Lane::Path, n));
    let data = (0..64).map(|n| numbered(Lane::Data, n));
    reads(&mut far, paths.chain(data)).await;

    t.stop_async().await.unwrap();
}

/// A frame queued at the very moment the writer finds nothing to write and goes
/// to sleep is written as well. A writer that missed it would sleep on it until
/// the next one, and a handshake message has no next one.
///
/// Each frame is sent as soon as the one before is counted, which is the last
/// thing the writer does before it looks again. The moment is some nanoseconds
/// long, so a writer that can miss a frame there is caught in most runs and not
/// in every one.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_frame_queued_as_the_writer_goes_idle_is_written_at_once() {
    const ROUNDS: u64 = 40_000;
    let (mut t, remote, far) = connected_pair().await;
    let far = far.into_std().unwrap();
    far.set_nonblocking(false).unwrap();
    let far = std::thread::spawn(move || {
        std::io::copy(&mut { far }, &mut std::io::sink()).expect("the far end reads")
    });
    let frame = build_established_frame(8);

    for n in 0..ROUNDS {
        t.send_existing(&remote, &frame).await.unwrap();
        let since = std::time::Instant::now();
        while t.stats().snapshot().packets_sent <= n {
            assert!(
                since.elapsed() < Duration::from_secs(3),
                "defect: frame {n} waits, and nothing wakes its writer"
            );
            // On a host with one processor the writer needs this one's.
            if since.elapsed() > Duration::from_micros(50) {
                std::thread::yield_now();
            }
        }
        for _ in 0..n % 4 {
            std::hint::spin_loop();
        }
    }

    t.close_connection_async(&remote).await;
    let read = tokio::task::spawn_blocking(|| far.join().unwrap())
        .await
        .unwrap();
    assert_eq!(read, ROUNDS * frame.len() as u64);
    t.stop_async().await.unwrap();
}
