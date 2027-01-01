//! A client that resets its connection and connects again from the same
//! address and port before the first connection has been cleaned up. The
//! second connection takes the first one's pool entry, so the accept loop has
//! to end the first one's tasks and let the second keep its inbound slot: the
//! first one's receive loop would find an entry that is not its own and give
//! nothing back.
//!
//! The overlap is made certain, not raced for: the first receive loop is held
//! by a packet channel that nothing reads.

use super::test_common::{field, lines_with};
use super::*;
use crate::testutil::{capture_logs_scoped, log_field, wait_until};
use crate::transport::framing::{build_established_frame, build_msg1_frame};
use crate::transport::{PacketRx, packet_channel};
use socket2::{Domain, SockRef, Socket, Type};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpSocket;
use tokio::time::Instant;

const LIMIT: Duration = Duration::from_secs(5);

/// One client address and port, used for several connections in turn.
///
/// The bound socket keeps the port from any other test between two
/// connections. It never connects or listens, so with `SO_REUSEADDR` on both,
/// Linux lets each client bind beside it.
struct Client {
    _held: Socket,
    from: SocketAddr,
}

impl Client {
    fn new() -> Self {
        let held = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        held.set_reuse_address(true).unwrap();
        held.bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        let from = held.local_addr().unwrap().as_socket().unwrap();
        Self { _held: held, from }
    }

    /// Connect from the client's port.
    ///
    /// A process that another test starts at the same moment holds a copy of
    /// this one's sockets until it runs its own program, so a connection just
    /// reset can still be open and the port not yet free. That passes.
    async fn dial(&self, to: SocketAddr) -> TcpStream {
        let start = Instant::now();
        loop {
            let socket = TcpSocket::new_v4().unwrap();
            socket.set_reuseaddr(true).unwrap();
            socket.bind(self.from).unwrap();
            match socket.connect(to).await {
                Err(e)
                    if e.kind() == std::io::ErrorKind::AddrNotAvailable
                        && start.elapsed() < LIMIT =>
                {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                connected => return connected.unwrap(),
            }
        }
    }
}

/// Close `stream` with a reset, which leaves its port free at once.
fn reset(stream: TcpStream) {
    SockRef::from(&stream)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
}

/// A listening transport with `cap` inbound slots, all open to one source,
/// and a packet channel that holds one packet.
async fn listening(cap: usize) -> (TcpTransport, SocketAddr, PacketRx) {
    let (tx, rx) = packet_channel(1);
    let config = TcpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        max_inbound_connections: Some(cap),
        max_inbound_per_source: Some(cap),
        ..Default::default()
    };
    let mut transport = TcpTransport::new(TransportId::new(1), None, config, tx);
    transport.start_async().await.unwrap();
    let to = transport.local_addr().unwrap();
    (transport, to, rx)
}

async fn accepted(transport: &TcpTransport, n: u64) -> bool {
    wait_until(
        || transport.stats().snapshot().connections_accepted == n,
        LIMIT,
    )
    .await
}

async fn received(transport: &TcpTransport, n: u64) -> bool {
    wait_until(|| transport.stats().snapshot().packets_recv == n, LIMIT).await
}

async fn next_frame(rx: &mut PacketRx) -> Vec<u8> {
    tokio::time::timeout(LIMIT, rx.recv())
        .await
        .expect("a frame should have been delivered")
        .expect("the packet channel closed")
        .data
}

#[tokio::test]
async fn a_client_back_on_the_same_port_takes_over_the_slot_of_its_reset_connection() {
    let (mut transport, to, mut rx) = listening(4).await;
    let client = Client::new();

    // The first frame fills the packet channel and the second holds the
    // receive loop, so it cannot see the reset.
    let mut first = client.dial(to).await;
    first.write_all(&build_msg1_frame()).await.unwrap();
    first.write_all(&build_msg1_frame()).await.unwrap();
    assert!(
        received(&transport, 2).await,
        "precondition: the first receive loop is held"
    );
    let old_loop = {
        let shared = transport.pool.lock();
        let from = TransportAddr::from_socket_addr(client.from);
        assert_eq!(
            shared.table().total(),
            1,
            "precondition: the first is pooled"
        );
        shared.find(&from).unwrap().recv_task.abort_handle()
    };
    reset(first);

    let (logs, guard) = capture_logs_scoped();
    let mut second = client.dial(to).await;
    assert!(
        accepted(&transport, 2).await,
        "precondition: the second connection was accepted"
    );
    let lines = logs.lines();
    let line = lines
        .iter()
        .find(|l| l.contains("Accepted inbound TCP connection"))
        .expect("precondition: the accept was logged");
    assert_eq!(
        (
            log_field(line, "open_from_source"),
            log_field(line, "open_total")
        ),
        (Some("1"), Some("1")),
        "the accept line should count one connection: {line}"
    );
    assert_eq!(
        (
            transport.stats().pool_inbound_count(),
            transport.pool.lock().table().total()
        ),
        (1, 1),
        "(slots counted, connections pooled)"
    );
    assert!(
        wait_until(|| old_loop.is_finished(), LIMIT).await,
        "the replaced connection's receive loop was left running"
    );
    drop(guard);
    let ended = lines_with(&logs, "Closed TCP connection");
    let told = ended.iter().map(|l| {
        (
            field(l, "remote_addr"),
            field(l, "reason"),
            field(l, "frames"),
        )
    });
    assert_eq!(
        told.collect::<Vec<_>>(),
        [(client.from.to_string(), "local".into(), "2".into())],
        "defect: the replaced connection should have one close line"
    );

    // What the first connection left in the channel, then the second's own.
    assert_eq!(next_frame(&mut rx).await, build_msg1_frame());
    let frame = build_established_frame(32);
    second.write_all(&frame).await.unwrap();
    assert_eq!(next_frame(&mut rx).await, frame);

    // The slot comes back once more when the second connection ends.
    drop(second);
    assert!(
        wait_until(|| transport.stats().pool_inbound_count() == 0, LIMIT).await,
        "the second connection's slot was not given back"
    );
    assert_eq!(transport.pool.lock().table().total(), 0);
    transport.stop_async().await.unwrap();
}

/// The writer of a replaced entry is stopped too. A real one ends by itself
/// once its queues are dropped, unless it is waiting in a write, so the entry
/// here is made by hand with a writer that never ends.
#[tokio::test]
async fn the_writer_of_a_replaced_connection_is_stopped() {
    let (mut transport, to, _rx) = listening(4).await;
    let client = Client::new();
    let remote = TransportAddr::from_string(&client.from.to_string());
    let send_task = tokio::spawn(std::future::pending::<()>());
    let writer = send_task.abort_handle();
    transport
        .pool
        .lock()
        .join(PoolKey::inbound(remote, to), Some(client.from.ip()), |_| {
            TcpConnection {
                wake: Arc::default(),
                send_task,
                recv_task: tokio::spawn(std::future::pending::<()>()),
                mtu: 1400,
            }
        });

    let _again = client.dial(to).await;
    assert!(
        accepted(&transport, 1).await,
        "precondition: the connection was accepted"
    );
    assert_eq!(
        transport.pool.lock().table().total(),
        1,
        "precondition: it took the entry made by hand"
    );
    assert!(
        wait_until(|| writer.is_finished(), LIMIT).await,
        "the replaced connection's writer was left running"
    );
    transport.stop_async().await.unwrap();
}

#[tokio::test]
async fn as_many_reconnects_from_one_port_as_there_are_slots_use_up_only_one() {
    const CAP: usize = 4;
    let (mut transport, to, _rx) = listening(CAP).await;
    let client = Client::new();

    // One frame fills the packet channel; from then on each connection's own
    // frame holds its receive loop.
    let mut last = client.dial(to).await;
    last.write_all(&build_msg1_frame()).await.unwrap();
    last.write_all(&build_msg1_frame()).await.unwrap();
    assert!(received(&transport, 2).await, "precondition: held");
    for n in 2..=CAP as u64 {
        reset(last);
        last = client.dial(to).await;
        assert!(accepted(&transport, n).await, "precondition: accept {n}");
        last.write_all(&build_msg1_frame()).await.unwrap();
        assert!(received(&transport, n + 1).await, "precondition: held");
    }

    // The client holds one slot, so every other one is open to fresh peers.
    let mut peers = Vec::new();
    for n in 1..CAP {
        peers.push(TcpStream::connect(to).await.unwrap());
        assert!(
            accepted(&transport, (CAP + n) as u64).await,
            "fresh peer {n} was refused, with {} slots counted and {} connections pooled",
            transport.stats().pool_inbound_count(),
            transport.pool.lock().table().total()
        );
    }

    // And the cap still holds: no slot was given back twice.
    peers.push(TcpStream::connect(to).await.unwrap());
    assert!(
        wait_until(
            || transport.stats().snapshot().connections_rejected == 1,
            LIMIT
        )
        .await,
        "a connection past the cap was not refused"
    );
    assert_eq!(transport.stats().pool_inbound_count(), CAP as u64);
    drop((last, peers));
    transport.stop_async().await.unwrap();
}
