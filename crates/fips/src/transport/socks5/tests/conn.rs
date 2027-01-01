//! How the writer and the receive loop of a proxied connection end, what each
//! takes out of the pool with it, and what becomes of a dial that ends late.
//!
//! The loops are run without a transport and without a proxy: the far end is a
//! plain socket, and the pool one of the test's own.

use super::*;
use crate::testutil::wait_until;
use crate::transport::framing::build_msg1_frame;
use crate::transport::pool::PoolCounts;
use crate::transport::stream::park_writer;
use crate::transport::{PacketRx, TransportError, packet_channel};
use fips_core::transport::stream::SEND_QUEUE_DEPTH;
use portable_atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

/// Longest wait for something a loop does on its own.
const LIMIT: Duration = Duration::from_secs(5);

/// What the loops count, and what the pool holds.
#[derive(Default)]
struct Counts {
    sent: AtomicU64,
    received: AtomicU64,
    send_errors: AtomicU64,
    recv_errors: AtomicU64,
    held: AtomicU64,
}

impl ProxiedStats for Counts {
    fn record_recv(&self, _bytes: usize) {
        self.received.fetch_add(1, Ordering::Relaxed);
    }
    fn record_recv_error(&self) {
        self.recv_errors.fetch_add(1, Ordering::Relaxed);
    }
    fn record_send(&self, _bytes: usize) {
        self.sent.fetch_add(1, Ordering::Relaxed);
    }
    fn record_send_error(&self) {
        self.send_errors.fetch_add(1, Ordering::Relaxed);
    }
    fn record_connection_established(&self) {}
}

impl PoolCounts for Counts {
    fn hold(&self, inbound: u64, outbound: u64) {
        self.held.store(inbound + outbound, Ordering::Relaxed);
    }
}

/// What the connections of a test have in common, and where their frames go.
fn conns() -> (Proxied<Counts>, PacketRx) {
    let (packet_tx, rx) = packet_channel(10);
    let stats = Arc::new(Counts::default());
    let of = Proxied {
        label: "Test",
        transport_id: TransportId::new(1),
        packet_tx,
        pool: Arc::new(Pool::new(stats.clone())),
        stats,
        stopped: |_, _| {},
    };
    (of, rx)
}

/// A connected pair of sockets, near end first. The far end keeps a small receive
/// buffer, so the kernel holds little for it.
async fn sockets() -> (TcpStream, TcpStream) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(64 * 1024).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(8).unwrap();
    let near = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    socket2::SockRef::from(&near)
        .set_send_buffer_size(64 * 1024)
        .unwrap();
    let (far, _) = listener.accept().await.unwrap();
    (near, far)
}

fn remote() -> TransportAddr {
    TransportAddr::from_string("192.0.2.1:9")
}

/// Put a connection to [`remote`] into the pool whose tasks have ended without a
/// word, known by its MTU, and return its id.
fn by_hand(of: &Proxied<Counts>, mtu: u16) -> ConnId {
    let mut given = None;
    let key = PoolKey::outbound(remote());
    of.pool.lock().join(key, None, |id| {
        given = Some(id);
        Connection {
            wake: Arc::default(),
            send_task: tokio::spawn(async {}),
            recv_task: tokio::spawn(async {}),
            mtu,
        }
    });
    given.expect("it was given an id")
}

/// The MTU of the connection that [`remote`] stands for.
fn pooled(of: &Proxied<Counts>) -> Option<u16> {
    of.pool.lock().find(&remote()).map(|c| c.mtu)
}

/// A writer whose write fails must not remove a newer connection that has taken
/// its address in the pool, nor change the count of them.
///
/// The newer one joins while the writer waits in a write to a peer that does not
/// read, and the peer then resets. It takes many frames to make the writer wait on
/// every system: Windows takes one frame of any size whole while its send buffer
/// is empty.
#[tokio::test]
async fn a_writer_whose_write_fails_leaves_a_newer_connection_at_the_same_address() {
    let (of, _rx) = conns();
    let (near, far) = sockets().await;
    let (_read_half, write_half) = near.into_split();
    let id = by_hand(&of, 0);
    let wake = of.pool.lock().find(&remote()).unwrap().wake.clone();
    let key = PoolKey::outbound(remote());
    let writer = tokio::spawn(send_loop(of.clone(), write_half, key, id, wake));
    let queued = park_writer(
        async || send(of.pool.lock(), &remote(), Lane::Data, vec![0; 1400]).is_ok(),
        async || of.pool.lock().table().room(&remote(), Lane::Data),
    )
    .await;
    assert_eq!(
        queued - of.stats.sent.load(Ordering::Relaxed) as usize,
        1 + SEND_QUEUE_DEPTH,
        "precondition: the writer has a frame in hand"
    );
    by_hand(&of, 1234);

    socket2::SockRef::from(&far)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(far);
    timeout(LIMIT, writer)
        .await
        .expect("the writer never hit a write error")
        .unwrap();
    assert_eq!(of.stats.send_errors.load(Ordering::Relaxed), 1);
    assert_eq!(
        (pooled(&of), of.stats.held.load(Ordering::Relaxed)),
        (Some(1234), 1),
        "defect: a failed writer removed the newer connection at its address"
    );
}

/// The same for a receive loop that ends.
#[tokio::test]
async fn a_receive_loop_that_ends_leaves_a_newer_connection_at_the_same_address() {
    let (of, _rx) = conns();
    let (near, far) = sockets().await;
    let (read_half, _write_half) = near.into_split();
    let id = by_hand(&of, 0);
    let key = PoolKey::outbound(remote());
    let reader = tokio::spawn(receive_loop(of.clone(), read_half, key, id));
    // It waits for a frame by now, and is not stopped as its place is taken.
    tokio::time::sleep(Duration::from_millis(20)).await;
    by_hand(&of, 1234);

    drop(far);
    timeout(LIMIT, reader)
        .await
        .expect("the loop ends with the stream")
        .unwrap();
    assert_eq!(
        of.stats.recv_errors.load(Ordering::Relaxed),
        1,
        "precondition: the loop read the end of the stream"
    );
    assert_eq!(
        (pooled(&of), of.stats.held.load(Ordering::Relaxed)),
        (Some(1234), 1),
        "defect: the loop removed the newer connection at its address"
    );
}

/// A receive loop that ends with the stream must stop its writer rather than
/// leave it writing to a peer that has gone.
///
/// The writer is parked on a peer that does not read, with a full queue.
/// The peer then half-closes, which ends the receive loop, and only
/// afterwards reads. A writer left running delivers every frame it had
/// queued; a stopped one delivers fewer.
#[tokio::test]
async fn a_receive_loop_that_ends_stops_a_writer_that_is_busy() {
    let (of, _rx) = conns();
    let (near, mut far) = sockets().await;
    of.join_dialled(&mut of.pool.lock(), &remote(), near, 1400);
    let frame = vec![0xAB; 1400];
    let queued = park_writer(
        async || send(of.pool.lock(), &remote(), Lane::Data, frame.clone()).is_ok(),
        async || of.pool.lock().table().room(&remote(), Lane::Data),
    )
    .await;

    far.shutdown().await.unwrap();
    assert!(
        wait_until(|| of.stats.held.load(Ordering::Relaxed) == 0, LIMIT).await,
        "defect: the receive loop left the connection in the pool"
    );
    let mut read = Vec::new();
    timeout(LIMIT, far.read_to_end(&mut read))
        .await
        .expect("defect: the connection was never closed toward the peer")
        .unwrap();
    assert!(!read.is_empty(), "the kernel buffers held written frames");
    assert!(
        read.len() < queued * frame.len(),
        "defect: the writer kept writing after its receive loop had ended: \
         read={} queued_bytes={}",
        read.len(),
        queued * frame.len()
    );
}

/// It also stops a writer that has nothing to write. That one sleeps and asks the
/// table for nothing, so only the loop can end it. Left asleep it would hold a
/// task and a socket for every connection a peer closes, and the peer would never
/// read the end of the stream.
#[tokio::test]
async fn a_receive_loop_that_ends_stops_a_writer_that_sleeps() {
    let (of, _rx) = conns();
    let (near, mut far) = sockets().await;
    of.join_dialled(&mut of.pool.lock(), &remote(), near, 1400);
    let frame = build_msg1_frame();
    // The writer counts a frame and goes to sleep in one step, and this test
    // shares its thread, so it sleeps once the count is seen.
    send(of.pool.lock(), &remote(), Lane::Data, frame.clone()).unwrap();
    assert!(
        wait_until(|| of.stats.sent.load(Ordering::Relaxed) == 1, LIMIT).await,
        "precondition: the frame was written"
    );

    far.shutdown().await.unwrap();
    let mut read = Vec::new();
    timeout(LIMIT, far.read_to_end(&mut read))
        .await
        .expect("defect: the socket stays open towards a peer that has closed")
        .unwrap();
    assert_eq!(read, frame);
}

/// A connection one of whose loops has ended without a word, as by a panic, is
/// gone, and its other loop is stopped. Left in the pool it would take frames that
/// nobody writes, or stay open with nobody reading.
#[tokio::test]
async fn a_connection_one_of_whose_loops_has_ended_without_a_word_is_gone() {
    for name in ["writer", "reader"] {
        let (of, _rx) = conns();
        let (near, _far) = sockets().await;
        of.join_dialled(&mut of.pool.lock(), &remote(), near, 1400);
        // Each has to run before it can be ended in its middle.
        tokio::time::sleep(Duration::from_millis(10)).await;
        let (ends, other) = {
            let shared = of.pool.lock();
            let conn = shared.find(&remote()).expect("precondition: it is pooled");
            let (writer, reader) = (&conn.send_task, &conn.recv_task);
            match name {
                "writer" => (writer.abort_handle(), reader.abort_handle()),
                _ => (reader.abort_handle(), writer.abort_handle()),
            }
        };
        ends.abort();
        assert!(
            wait_until(|| other.is_finished(), LIMIT).await,
            "defect: after the {name} the other loop goes on"
        );
        assert_eq!(
            send(of.pool.lock(), &remote(), Lane::Data, build_msg1_frame()),
            Err(Unsent::NotConnected),
            "defect: after the {name} a frame is taken in"
        );
        assert_eq!(of.stats.held.load(Ordering::Relaxed), 0, "{name}");
    }
}

/// A frame that comes once its connection has been taken out is nobody's: the
/// loop neither delivers nor counts it, and ends.
///
/// The loop is run by hand and stopped by nobody, as if the close had not
/// reached it yet.
#[tokio::test]
async fn a_frame_read_after_its_connection_has_left_is_dropped() {
    let (of, mut rx) = conns();
    let (near, mut far) = sockets().await;
    let (read_half, _write_half) = near.into_split();
    let id = by_hand(&of, 1400);
    let key = PoolKey::outbound(remote());
    let reader = tokio::spawn(receive_loop(of.clone(), read_half, key, id));

    // Once its first frame is here, the loop waits for the next one.
    far.write_all(&build_msg1_frame()).await.unwrap();
    timeout(LIMIT, rx.recv())
        .await
        .expect("precondition: a frame of a pooled connection is delivered")
        .expect("precondition: the loop runs");
    assert!(of.pool.lock().ended(id, End::Local).is_some());

    far.write_all(&build_msg1_frame()).await.unwrap();
    timeout(LIMIT, reader)
        .await
        .expect("defect: the loop still runs")
        .unwrap();
    assert!(rx.try_recv().is_err(), "defect: the frame was delivered");
    assert_eq!(
        of.stats.received.load(Ordering::Relaxed),
        1,
        "defect: it was counted"
    );
}

/// Start a dial to [`remote`] that never ends by itself.
fn starts_a_dial(of: &Proxied<Counts>) -> ConnId {
    let mut given = None;
    of.pool.lock().dial(&remote(), |id| {
        given = Some(id);
        tokio::spawn(std::future::pending())
    });
    given.expect("precondition: a dial may start")
}

/// A connection that opens as the transport stops belongs to nobody. It is closed,
/// and is not taken for what a later dial to the same address opened.
#[tokio::test]
async fn a_connection_that_opens_after_a_stop_is_closed() {
    let (of, _rx) = conns();
    let stopped = starts_a_dial(&of);
    assert_eq!(of.pool.lock().drain_dials().len(), 1);
    starts_a_dial(&of);

    let (near, mut far) = sockets().await;
    assert!(
        !of.dialled(stopped, &remote(), Ok((near, 1400))),
        "defect: the late connection was taken in"
    );
    let mut read = Vec::new();
    timeout(LIMIT, far.read_to_end(&mut read))
        .await
        .expect("defect: the late connection was kept")
        .unwrap();
    assert_eq!(of.stats.held.load(Ordering::Relaxed), 0);
    assert_eq!(
        of.pool.lock().ask(&remote()),
        ConnectionState::Connecting,
        "defect: the late connection ended the dial that runs"
    );
}

/// The failure of a dial is kept for whoever asks, and a send that meets it is
/// someone who has.
#[tokio::test]
async fn a_failed_dial_is_told_to_the_first_send_and_then_forgotten() {
    let (of, _rx) = conns();
    let id = starts_a_dial(&of);
    assert!(!of.dialled(id, &remote(), Err(TransportError::Timeout)));
    let (sent, logs) = crate::testutil::capture_logs(|| {
        send(of.pool.lock(), &remote(), Lane::Data, build_msg1_frame())
    });
    assert_eq!(sent, Err(Unsent::NotConnected));
    let line = logs.line("Background SOCKS5 connect failed, nothing to send on");
    let line = line.expect("defect: the failure is not logged");
    assert!(line.contains(" error=transport timeout"), "{line}");
    assert_eq!(of.pool.lock().ask(&remote()), ConnectionState::None);
}

/// A runtime that has shut down drops a task as it is started, on the thread
/// that starts it, which holds the pool's lock. Were anything in the task to
/// take that lock when dropped, the thread would wait for itself.
#[test]
fn a_connection_whose_runtime_has_shut_down_joins_without_a_deadlock() {
    let (done, answer) = std::sync::mpsc::channel();
    // On a thread of its own, so that a deadlock fails the test.
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let handle = rt.handle().clone();
        let (of, dial, near, _far) = rt.block_on(async {
            let (of, _rx) = conns();
            let dial = starts_a_dial(&of);
            let (near, far) = sockets().await;
            (of, dial, near, far)
        });
        rt.shutdown_timeout(Duration::from_secs(1));
        let _in = handle.enter();
        done.send(of.dialled(dial, &remote(), Ok((near, 1400))))
            .unwrap();
    });
    assert_eq!(
        answer.recv_timeout(Duration::from_secs(10)),
        Ok(true),
        "defect: a dropped task waited for the lock its own thread holds"
    );
}
