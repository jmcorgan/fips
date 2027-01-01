//! Sending: which connection carries a frame, and what a sender is told when
//! none does or when the peer has stopped reading.

use super::test_common::{make_config, make_outbound_config, msg1_frame, msg2_frame};
use super::*;
use crate::transport::framing::build_msg1_frame;
use crate::transport::packet_channel;
use tokio::io::AsyncWriteExt;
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

    let addr2 = t2.local_addr().unwrap();

    // Build a valid FMP established frame to send
    // [ver+phase:1][flags:1][payload_len:2 LE][12 bytes header][payload bytes][16 bytes tag]
    let payload_len = 4u16;
    let total = 4 + 12 + payload_len as usize + 16;
    let mut frame = vec![0u8; total];
    frame[0] = 0x00; // ver=0, phase=0 (established)
    frame[1] = 0x00; // flags
    frame[2..4].copy_from_slice(&payload_len.to_le_bytes());
    // Fill the rest with a recognizable pattern
    for (i, byte) in frame[4..total].iter_mut().enumerate() {
        *byte = ((4 + i) & 0xFF) as u8;
    }

    let bytes_sent = t1
        .send_async(&TransportAddr::from_string(&addr2.to_string()), &frame)
        .await
        .unwrap();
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

    let addr1 = t1.local_addr().unwrap();
    let addr2 = t2.local_addr().unwrap();

    // Build valid FMP msg1 frame (114 bytes)
    let mut msg1_frame = vec![0xAA; 114];
    msg1_frame[0] = 0x01; // phase=msg1
    msg1_frame[1] = 0x00;
    msg1_frame[2..4].copy_from_slice(&110u16.to_le_bytes()); // payload_len = 110

    // Send from t1 to t2
    t1.send_async(&TransportAddr::from_string(&addr2.to_string()), &msg1_frame)
        .await
        .unwrap();

    let packet = timeout(Duration::from_secs(2), rx2.recv())
        .await
        .expect("timeout")
        .expect("channel closed");
    assert_eq!(packet.data, msg1_frame);

    // Build valid FMP msg2 frame (69 bytes)
    let mut msg2_frame = vec![0xBB; 69];
    msg2_frame[0] = 0x02; // phase=msg2
    msg2_frame[1] = 0x00;
    msg2_frame[2..4].copy_from_slice(&65u16.to_le_bytes()); // payload_len = 65

    // Send from t2 to t1
    t2.send_async(&TransportAddr::from_string(&addr1.to_string()), &msg2_frame)
        .await
        .unwrap();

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
/// to resolve that address to the entry; if it does not, the send falls
/// through to connect-on-send against the peer's ephemeral port and fails.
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

    let mut reply = vec![0xBB; 69];
    reply[0] = 0x02;
    reply[1] = 0x00;
    reply[2..4].copy_from_slice(&65u16.to_le_bytes());
    transport
        .send_async(&packet.remote_addr, &reply)
        .await
        .expect("a reply to an inbound peer should use its connection");

    let mut received = vec![0u8; reply.len()];
    timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read_exact(&mut peer, &mut received),
    )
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

    let result = t1.send_existing(&remote, &msg1_frame()).await;

    assert!(
        matches!(result, Err(TransportError::NotConnected)),
        "expected NotConnected, got {result:?}"
    );
    assert!(
        t1.connecting.lock().await.is_empty(),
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
/// `NotConnected`. Holds for a full queue and for a writer that has gone
/// but not yet removed its entry. Reporting either as absent would let an
/// off-link msg1 be answered as a rekey whose reply cannot be sent.
#[tokio::test]
async fn has_connection_reports_a_pooled_connection_whose_queue_is_full_or_closed() {
    let (tx, _rx) = packet_channel(100);
    let mut t = TcpTransport::new(TransportId::new(1), None, make_outbound_config(), tx);
    t.start_async().await.unwrap();
    let remote = TransportAddr::from_string("127.0.0.1:9");

    let (send_tx, send_rx) = mpsc::channel(1);
    send_tx.try_send(vec![0]).unwrap();
    t.pool.lock().await.insert(
        PoolKey::outbound(remote.clone()),
        TcpConnection {
            send_tx,
            path_tx: mpsc::channel(1).0,
            send_task: tokio::spawn(async {}),
            recv_task: tokio::spawn(async {}),
            mtu: 1234,
            established_at: Instant::now(),
            direction: Direction::Outbound,
            id: next_conn_id(),
        },
    );

    assert!(
        matches!(
            t.send_existing(&remote, &msg1_frame()).await,
            Err(TransportError::SendFailed(_))
        ),
        "a full queue fails the enqueue, not the lookup"
    );
    assert!(
        t.has_connection(&remote).await,
        "a pooled connection with a full queue is reported"
    );

    drop(send_rx);
    assert!(
        matches!(
            t.send_existing(&remote, &msg1_frame()).await,
            Err(TransportError::SendFailed(_))
        ),
        "a gone writer fails the enqueue, not the lookup"
    );
    assert!(
        t.has_connection(&remote).await,
        "a pooled connection whose writer has gone is reported"
    );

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

    t1.send_async(&remote, &msg1_frame()).await.unwrap();
    let inbound = timeout(Duration::from_secs(2), rx2.recv())
        .await
        .expect("timeout")
        .expect("channel closed");
    // The frame is only forwarded once the accept loop has pooled the
    // connection, so a reply to its address finds it.
    let reply = msg2_frame();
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
