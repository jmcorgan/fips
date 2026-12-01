//! Per-peer connected UDP sockets against the in-line decrypt path.
//!
//! A `connect(2)`-ed UDP socket is pinned to one 5-tuple. When the peer
//! moves, the address the socket was opened against is gone, but the
//! socket is still installed and the send path prefers it over the
//! wildcard listen socket. `ActivePeer::set_current_addr` returns
//! whether the address actually changed precisely so the caller can
//! drop the stale socket, and both post-decrypt paths have to act on
//! that return: the decrypt-worker completion path
//! (`process_authentic_fmp_plaintext`) and the in-line one
//! (`handle_encrypted_frame`). These tests cover the in-line path,
//! which is the one the worker path's own coverage does not reach.
//!
//! `bool` carries no `#[must_use]`, so discarding the return here is
//! silent under `-D warnings`; the assertions below are what makes the
//! difference between binding it and dropping it observable.
//!
//! The tests after those check that datagrams the node receives through a
//! connected socket's drain, and sends through the encrypt workers on
//! either kind of socket, are counted once in the UDP transport's stats,
//! and that the encrypt-worker path refuses a frame over the UDP MTU as the
//! inline path does.
//!
//! The last ones check the receive side against the configured MTU: a
//! connected socket's drain reads a frame as long as `udp.mtu` allows whole,
//! and at least 1600 bytes at a smaller MTU, and on both the drain and the wildcard listen socket a datagram too long
//! for its buffer is dropped and counted in `recv_truncated` rather than
//! handed to FMP cut short.

use super::*;
use crate::noise::NoiseSession;
use crate::proto::fmp::wire::{build_encrypted, build_established_header, prepend_inner_header};

/// The address `seed_completed_connection` promotes a peer on, and so
/// the peer's `current_addr` before anything rotates it.
const PROMOTED_ADDR: &str = "127.0.0.1:5000";

/// The address the peer is made to move to.
const ROAMED_ADDR: &str = "127.0.0.1:5001";

/// Build a promoted peer and hand back the far side's Noise session.
///
/// [`seed_completed_connection`] runs both legs of the handshake and
/// then drops the responder, so nothing outside it can produce a frame
/// the node will actually authenticate. This is the same seeding with
/// the responder's session kept, which is what lets these tests reach
/// the post-decrypt side effects rather than stopping at the AEAD.
///
/// Returns the node, the peer's `NodeAddr`, the session index an
/// inbound frame must name to be routed to that peer, and the session
/// to encrypt those frames with.
fn promoted_peer_with_the_far_side_session(
    transport_id: TransportId,
) -> (Node, NodeAddr, SessionIndex, NoiseSession) {
    let mut node = make_node();
    let link_id = LinkId::new(1);

    let peer_identity_full = Identity::generate();
    // from_pubkey_full, not from_pubkey: the ECDH needs the parity bit.
    let peer_identity = PeerIdentity::from_pubkey_full(peer_identity_full.pubkey_full());

    let our_index = node.index_allocator.allocate().unwrap();
    node.seed_handshake_machine(
        HandshakeSeed::outbound(link_id, peer_identity, 1_000)
            .with_our_index(our_index)
            .with_their_index(SessionIndex::new(42))
            .with_transport_id(transport_id)
            .with_source_addr(TransportAddr::from_string(PROMOTED_ADDR)),
    )
    .unwrap();

    let our_keypair = node.identity().keypair();
    let startup_epoch = node.startup_epoch();
    let msg1 = node
        .peer_machines
        .get_mut(&link_id)
        .unwrap()
        .start_handshake(our_keypair, startup_epoch, 1_000)
        .unwrap();

    let mut responder = inbound_leg(LinkId::new(999), 1_000);
    let mut responder_epoch = [0u8; 8];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut responder_epoch);
    let msg2 = responder
        .receive_handshake_init(peer_identity_full.keypair(), responder_epoch, &msg1, 1_000)
        .unwrap();

    node.peer_machines
        .get_mut(&link_id)
        .unwrap()
        .complete_handshake(&msg2, 1_000)
        .unwrap();

    let far_side_session = responder
        .take_session()
        .expect("the responder holds a session once it has written msg2");

    node.promote_connection(link_id, peer_identity, 2_000)
        .unwrap();
    let node_addr = *peer_identity.node_addr();
    let our_index = node
        .get_peer(&node_addr)
        .and_then(|p| p.our_index())
        .expect("a promoted peer carries the index it was allocated");

    (node, node_addr, our_index, far_side_session)
}

/// Encrypt one well-formed established frame from the far side.
///
/// The link message is a heartbeat (`0x51`), which the dispatcher
/// handles as a no-op — these tests are about the side effects that run
/// before the dispatch, so the message must not have any of its own.
fn far_side_frame(session: &mut NoiseSession, receiver_idx: SessionIndex) -> Vec<u8> {
    let inner = prepend_inner_header(0, &[0x51]);
    let counter = session.current_send_counter();
    let header = build_established_header(receiver_idx, counter, 0, inner.len() as u16);
    let ciphertext = session.encrypt_with_aad(&inner, &header).unwrap();
    build_encrypted(&header, &ciphertext)
}

/// Install a real `connect()`-ed UDP socket on a peer, the way the
/// tick-driven activation in `dataplane::connected_udp` does.
///
/// The socket is opened against the loopback discard port: nothing is
/// ever sent through it, and the tests only care whether the handle is
/// still installed afterwards.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn install_connected_udp(node: &mut Node, addr: &NodeAddr, transport_id: TransportId) {
    let local: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    let peer_sa: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();

    let owned = crate::transport::udp::open_connected_fd(local, peer_sa, 65_536, 65_536)
        .expect("open a connected UDP socket");
    let socket = std::sync::Arc::new(crate::transport::udp::ConnectedPeerSocket::from_fd(
        owned, peer_sa, local,
    ));
    let (packet_tx, _packet_rx) = packet_channel(8);
    let drain = crate::transport::udp::PeerRecvDrain::spawn(
        socket.clone(),
        transport_id,
        peer_sa,
        1357,
        packet_tx,
        std::sync::Arc::new(crate::transport::udp::UdpStats::new()),
    )
    .expect("spawn the peer recv drain");

    node.get_peer_mut(addr)
        .expect("peer present")
        .set_connected_udp(socket, drain);
}

/// **The defect.**
///
/// The in-line decrypt path called `set_current_addr` as a bare
/// statement and dropped its return, so a peer could roam, have its
/// `current_addr` updated, and keep a connected socket pinned to the
/// 5-tuple it had just left. The send path prefers that socket while it
/// is installed, so every frame after the move goes out to an address
/// the peer is no longer at.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn a_peer_that_roams_loses_the_connected_socket_pinned_to_the_address_it_left() {
    let transport_id = TransportId::new(1);
    let (mut node, node_addr, our_index, mut far_side) =
        promoted_peer_with_the_far_side_session(transport_id);

    install_connected_udp(&mut node, &node_addr, transport_id);
    assert!(
        node.get_peer(&node_addr).unwrap().connected_udp().is_some(),
        "precondition: the peer holds a connected socket before it moves"
    );

    let frame = far_side_frame(&mut far_side, our_index);
    node.handle_encrypted_frame(ReceivedPacket::new(
        transport_id,
        TransportAddr::from_string(ROAMED_ADDR),
        frame,
    ))
    .await;

    let peer = node
        .get_peer(&node_addr)
        .expect("the peer survives an authentic frame");
    assert_eq!(
        peer.current_addr(),
        Some(&TransportAddr::from_string(ROAMED_ADDR)),
        "precondition for the assertion below: the frame must have been \
         authenticated and the rotation recorded, or the test proves nothing"
    );
    assert!(
        peer.connected_udp().is_none(),
        "a socket pinned to the address the peer has left must not survive \
         the rotation"
    );
}

/// **The healthy path.**
///
/// A frame from the address the peer is already on changes nothing, so
/// the connected socket has to stay. A fix that cleared unconditionally
/// would tear down and reopen the socket on every single frame.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn a_frame_from_the_address_the_peer_is_already_on_keeps_the_connected_socket() {
    let transport_id = TransportId::new(1);
    let (mut node, node_addr, our_index, mut far_side) =
        promoted_peer_with_the_far_side_session(transport_id);

    install_connected_udp(&mut node, &node_addr, transport_id);

    let frame = far_side_frame(&mut far_side, our_index);
    node.handle_encrypted_frame(ReceivedPacket::new(
        transport_id,
        TransportAddr::from_string(PROMOTED_ADDR),
        frame,
    ))
    .await;

    let peer = node
        .get_peer(&node_addr)
        .expect("the peer survives an authentic frame");
    assert_eq!(
        peer.current_addr(),
        Some(&TransportAddr::from_string(PROMOTED_ADDR)),
        "the peer has not moved"
    );
    assert!(
        peer.connected_udp().is_some(),
        "a frame from the address already in use must leave the socket alone"
    );
}

/// Datagrams a peer sends after its connected socket is installed reach
/// the node through that socket's drain thread, not the wildcard listen
/// socket, and must still be counted in the UDP transport's own stats:
/// `packets_recv` means datagrams received on this transport.
///
/// The runtime thread is blocked while the count is read, so the
/// wildcard socket's receive task (a task on this runtime) cannot be the
/// one counting; only the drain thread can.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn datagrams_on_a_peers_connected_socket_are_counted_in_the_udp_transport_stats() {
    use crate::config::UdpConfig;
    use crate::transport::udp::UdpTransport;

    const SENT: u64 = 5;
    let transport_id = TransportId::new(1);
    let (mut node, node_addr, _, _) = promoted_peer_with_the_far_side_session(transport_id);
    let (tx, mut rx) = packet_channel(64);
    let udp_cfg = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    };
    let mut udp = UdpTransport::new(transport_id, None, udp_cfg, tx);
    udp.start_async().await.unwrap();
    let local = udp.local_addr().unwrap();
    let stats = udp.stats().clone();
    node.transports
        .insert(transport_id, TransportHandle::Udp(udp));

    let remote = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    node.get_peer_mut(&node_addr).unwrap().set_current_addr(
        transport_id,
        TransportAddr::from_string(&remote.local_addr().unwrap().to_string()),
    );
    node.activate_connected_udp_sessions().await;
    assert!(
        node.get_peer(&node_addr).unwrap().connected_udp().is_some(),
        "precondition: the tick activation installed a connected socket"
    );

    for i in 0..SENT {
        remote.send_to(&[i as u8; 8], local).unwrap();
    }
    // Block the runtime thread: the wildcard receive task cannot run.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while stats.snapshot().packets_recv < SENT && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let counted = stats.snapshot();
    assert_eq!(
        counted.packets_recv, SENT,
        "datagrams read by the connected socket's drain were not counted"
    );
    assert_eq!(counted.bytes_recv, SENT * 8);

    for _ in 0..SENT {
        let packet = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("a counted datagram was not delivered")
            .expect("packet channel closed");
        assert_eq!(packet.transport_id, transport_id);
    }
    node.clear_connected_udp_for_peer(&node_addr);
    for (_, t) in node.transports.iter_mut() {
        t.stop().await.ok();
    }
}

/// A promoted peer reached over a real UDP transport on loopback, with an
/// encrypt worker pool, so the node's sends to it take the worker path
/// rather than `UdpTransport::send_async`. Returns the node, the peer's
/// address, the UDP transport's stats, and the plain socket standing in
/// for the peer.
#[cfg(unix)]
async fn peer_behind_the_encrypt_workers() -> (
    Node,
    NodeAddr,
    std::sync::Arc<crate::transport::udp::UdpStats>,
    std::net::UdpSocket,
) {
    use crate::config::UdpConfig;
    use crate::transport::udp::UdpTransport;

    let transport_id = TransportId::new(1);
    let (mut node, node_addr, _, _) = promoted_peer_with_the_far_side_session(transport_id);
    let (tx, _rx) = packet_channel(64);
    let udp_cfg = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    };
    let mut udp = UdpTransport::new(transport_id, None, udp_cfg, tx);
    udp.start_async().await.unwrap();
    let stats = udp.stats().clone();
    node.transports
        .insert(transport_id, TransportHandle::Udp(udp));
    node.supervisor.encrypt_workers =
        Some(crate::node::encrypt_worker::EncryptWorkerPool::spawn(1));

    let remote = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    remote
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    node.get_peer_mut(&node_addr).unwrap().set_current_addr(
        transport_id,
        TransportAddr::from_string(&remote.local_addr().unwrap().to_string()),
    );
    (node, node_addr, stats, remote)
}

/// Wait for the encrypt worker to count `sent` datagrams, then a little
/// longer so a second count of any of them would show. The worker counts
/// after its send returns, so a datagram can reach the peer just before
/// its count lands.
#[cfg(unix)]
fn settle_sent(stats: &crate::transport::udp::UdpStats, sent: u64) {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while stats.snapshot().packets_sent < sent && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(50));
}

/// A link message the encrypt worker sends counts once in the UDP
/// transport's own stats, whether it leaves on the wildcard socket or on
/// the peer's connected socket: `packets_sent` means datagrams sent on
/// this transport, and the worker's sends never pass through
/// `UdpTransport::send_async`, which counts the rest.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn a_link_message_the_encrypt_worker_sends_counts_once_in_the_udp_transport_stats() {
    let (mut node, node_addr, stats, remote) = peer_behind_the_encrypt_workers().await;
    let mut buf = [0u8; 2048];
    // One tick publishes the transport rows `show transports` serves off
    // the rx loop; no tick runs after this.
    node.record_stats_history();
    let handle = node.control_read_handle();

    node.send_encrypted_link_message(&node_addr, &[0x51])
        .await
        .expect("send on the wildcard socket");
    let (wildcard_len, _) = remote.recv_from(&mut buf).expect("the peer receives it");
    settle_sent(&stats, 1);
    let counted = stats.snapshot();
    assert_eq!(
        counted.packets_sent, 1,
        "a datagram the worker sent on the wildcard socket must count once"
    );
    assert_eq!(counted.bytes_sent, wildcard_len as u64);

    node.activate_connected_udp_sessions().await;
    assert!(
        node.get_peer(&node_addr).unwrap().connected_udp().is_some(),
        "precondition: the tick activation installed a connected socket"
    );
    node.send_encrypted_link_message(&node_addr, &[0x51])
        .await
        .expect("send on the connected socket");
    let (connected_len, _) = remote.recv_from(&mut buf).expect("the peer receives it");
    settle_sent(&stats, 2);
    let counted = stats.snapshot();
    assert_eq!(
        counted.packets_sent, 2,
        "a datagram the worker sent on the connected socket must count once"
    );
    assert_eq!(counted.bytes_sent, (wildcard_len + connected_len) as u64);
    assert_eq!(counted.send_errors, 0);

    // `show transports`, on the rx loop and off it, reports the same counts.
    let off_loop = crate::control::queries::show_transports_from_handle(&handle);
    assert_eq!(off_loop, crate::control::queries::show_transports(&node));
    let row = off_loop["transports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["transport_id"] == 1)
        .unwrap_or_else(|| panic!("no row for the UDP transport: {off_loop}"))
        .clone();
    assert_eq!(
        row["stats"]["packets_sent"], 2,
        "show transports must report the datagrams the worker sent"
    );
    assert_eq!(
        row["stats"]["bytes_sent"],
        (wildcard_len + connected_len) as u64
    );

    node.clear_connected_udp_for_peer(&node_addr);
    for (_, t) in node.transports.iter_mut() {
        t.stop().await.ok();
    }
}

/// Session data takes the pipelined path, where the worker seals both
/// layers and sends; its datagram counts once in the UDP transport's
/// stats, as a link message's does.
#[cfg(unix)]
#[tokio::test]
async fn session_data_the_encrypt_worker_sends_counts_once_in_the_udp_transport_stats() {
    use crate::node::session::{EndToEndState, SessionEntry};

    let (mut node, node_addr, stats, remote) = peer_behind_the_encrypt_workers().await;
    let far_side = Identity::generate();
    let session = super::session::make_noise_session(node.identity(), &far_side);
    node.sessions.insert(
        node_addr,
        SessionEntry::new(
            node_addr,
            far_side.pubkey_full(),
            EndToEndState::Established(session),
            1_000,
            true,
        ),
    );

    node.send_session_data(&node_addr, 0, 0, b"counted once")
        .await
        .expect("send session data");
    let mut buf = [0u8; 2048];
    let (len, _) = remote.recv_from(&mut buf).expect("the peer receives it");
    settle_sent(&stats, 1);
    let counted = stats.snapshot();
    assert_eq!(
        counted.packets_sent, 1,
        "a session datagram the worker sent must count once"
    );
    assert_eq!(counted.bytes_sent, len as u64);
    assert_eq!(counted.send_errors, 0);

    for (_, t) in node.transports.iter_mut() {
        t.stop().await.ok();
    }
}

/// The UDP transport's MTU in the encrypt-worker fixture. Tests size their
/// frames from it rather than from the default, so they keep testing the
/// boundary if the default changes.
#[cfg(unix)]
fn udp_mtu(node: &Node) -> u16 {
    node.transports
        .get(&TransportId::new(1))
        .expect("the fixture's UDP transport")
        .mtu()
}

/// The established frame around a link message is the 16-byte header, the
/// 4-byte inner timestamp, the message, and the 16-byte AEAD tag.
#[cfg(unix)]
const FRAME_OVERHEAD: usize = 36;

/// A link message whose frame exceeds the UDP transport's MTU is refused on
/// the encrypt-worker path with `MtuExceeded`, as `UdpTransport::send_async`
/// refuses it on the inline path, and nothing reaches the peer. A frame of
/// exactly the MTU is still sent.
#[cfg(unix)]
#[tokio::test]
async fn a_link_message_over_the_udp_mtu_is_refused_on_the_encrypt_worker_path() {
    let (mut node, node_addr, stats, remote) = peer_behind_the_encrypt_workers().await;
    let mtu = udp_mtu(&node);
    let mut buf = [0u8; 4096];

    let over = vec![0x51u8; mtu as usize + 1 - FRAME_OVERHEAD];
    let result = node.send_encrypted_link_message(&node_addr, &over).await;
    match result {
        Err(NodeError::MtuExceeded {
            packet_size,
            mtu: reported,
            ..
        }) => {
            assert_eq!(packet_size, mtu as usize + 1);
            assert_eq!(reported, mtu);
        }
        other => panic!("a frame of mtu + 1 bytes must be refused, got {other:?}"),
    }
    assert_eq!(stats.snapshot().mtu_exceeded, 1);
    remote
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    assert!(
        remote.recv_from(&mut buf).is_err(),
        "a refused frame must not reach the peer"
    );

    let at_mtu = vec![0x51u8; mtu as usize - FRAME_OVERHEAD];
    node.send_encrypted_link_message(&node_addr, &at_mtu)
        .await
        .expect("a frame of exactly the MTU is sent");
    remote
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let (len, _) = remote.recv_from(&mut buf).expect("the peer receives it");
    assert_eq!(len, mtu as usize);
    assert_eq!(stats.snapshot().mtu_exceeded, 1);

    for (_, t) in node.transports.iter_mut() {
        t.stop().await.ok();
    }
}

/// A transit forward onto the encrypt-worker path whose frame exceeds the
/// UDP next hop's MTU is counted as an MTU reject, not as forwarded, and the
/// source is sent an MtuExceeded signal instead of the oversize frame. The
/// datagram names the peer as both source and destination so the signal has
/// a route back over the same link.
#[cfg(unix)]
#[tokio::test]
async fn a_transit_forward_onto_the_encrypt_worker_path_over_the_udp_mtu_signals_mtu_exceeded() {
    use crate::proto::link::{SESSION_DATAGRAM_HEADER_SIZE, SessionDatagram};

    let (mut node, node_addr, _stats, remote) = peer_behind_the_encrypt_workers().await;
    let mtu = udp_mtu(&node);
    let payload_len = mtu as usize + 1 - FRAME_OVERHEAD - SESSION_DATAGRAM_HEADER_SIZE;
    let encoded = SessionDatagram::new(node_addr, node_addr, vec![0u8; payload_len]).encode();
    assert_eq!(encoded.len() + FRAME_OVERHEAD, mtu as usize + 1);

    let before = node.metrics().forwarding.snapshot();
    node.handle_session_datagram(&node_addr, &encoded[1..], false)
        .await;
    let after = node.metrics().forwarding.snapshot();
    assert_eq!(
        after.drop_mtu_exceeded_packets,
        before.drop_mtu_exceeded_packets + 1,
        "the oversize forward must be counted as an MTU reject"
    );
    assert_eq!(
        after.forwarded_packets, before.forwarded_packets,
        "the oversize forward must not be counted as forwarded"
    );

    let mut buf = [0u8; 4096];
    remote
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let (len, _) = remote
        .recv_from(&mut buf)
        .expect("the source receives the MtuExceeded signal");
    assert!(
        len < mtu as usize,
        "the peer must receive the small MtuExceeded signal, not the {len}-byte frame"
    );
    remote
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    assert!(
        remote.recv_from(&mut buf).is_err(),
        "nothing else may reach the peer"
    );

    for (_, t) in node.transports.iter_mut() {
        t.stop().await.ok();
    }
}

/// A promoted peer on a real loopback UDP transport with the given MTU,
/// and a plain socket standing in for the peer. With `connected` set, the
/// node's own tick activation installs the peer's connected socket, so the
/// peer's datagrams are read by its drain thread rather than by the wildcard
/// listen socket. Returns the node, the peer's address, the transport's local
/// address and stats, the packet channel it feeds, and the peer's socket.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn udp_peer_with_mtu(
    mtu: u16,
    connected: bool,
) -> (
    Node,
    NodeAddr,
    std::net::SocketAddr,
    std::sync::Arc<crate::transport::udp::UdpStats>,
    crate::transport::PacketRx,
    std::net::UdpSocket,
) {
    use crate::config::UdpConfig;
    use crate::transport::udp::UdpTransport;

    let transport_id = TransportId::new(1);
    let (mut node, node_addr, _, _) = promoted_peer_with_the_far_side_session(transport_id);
    let (tx, rx) = packet_channel(64);
    let udp_cfg = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(mtu),
        ..Default::default()
    };
    let mut udp = UdpTransport::new(transport_id, None, udp_cfg, tx);
    udp.start_async().await.unwrap();
    let local = udp.local_addr().unwrap();
    let stats = udp.stats().clone();
    node.transports
        .insert(transport_id, TransportHandle::Udp(udp));

    let remote = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    node.get_peer_mut(&node_addr).unwrap().set_current_addr(
        transport_id,
        TransportAddr::from_string(&remote.local_addr().unwrap().to_string()),
    );
    if connected {
        node.activate_connected_udp_sessions().await;
        assert!(
            node.get_peer(&node_addr).unwrap().connected_udp().is_some(),
            "precondition: the tick activation installed a connected socket"
        );
    }
    (node, node_addr, local, stats, rx, remote)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn stop_udp_peer(mut node: Node, node_addr: NodeAddr) {
    node.clear_connected_udp_for_peer(&node_addr);
    for (_, t) in node.transports.iter_mut() {
        t.stop().await.ok();
    }
}

/// Every datagram the transport delivers within `wait`, as lengths.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn delivered_lengths(rx: &mut crate::transport::PacketRx, wait: Duration) -> Vec<usize> {
    let mut lens = Vec::new();
    while let Ok(Some(packet)) = tokio::time::timeout(wait, rx.recv()).await {
        lens.push(packet.data.len());
    }
    lens
}

/// With `udp.mtu` above 1600 on both ends, a frame over 1600 bytes from an
/// established peer arrives whole once the peer's connected socket is
/// installed, as it does on the wildcard listen socket before that.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_2000_byte_frame_on_a_peers_connected_socket_arrives_whole_with_a_2100_byte_udp_mtu() {
    let (node, node_addr, local, _stats, mut rx, remote) = udp_peer_with_mtu(2100, true).await;

    let frame: Vec<u8> = (0..2000u32).map(|i| i as u8).collect();
    remote.send_to(&frame, local).unwrap();
    let packet = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("the frame was not delivered")
        .expect("packet channel closed");
    assert_eq!(
        packet.data.len(),
        frame.len(),
        "the connected socket's drain cut the frame short"
    );
    assert_eq!(packet.data, frame);
    stop_udp_peer(node, node_addr).await;
}

/// At the default `udp.mtu` the connected drain still reads a 1600-byte frame
/// whole, as it did before its buffers were sized from the MTU: a peer
/// configured somewhat larger than this node loses nothing once its connected
/// socket is installed.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_1600_byte_frame_on_a_peers_connected_socket_arrives_whole_at_the_default_udp_mtu() {
    let (node, node_addr, local, stats, mut rx, remote) = udp_peer_with_mtu(1357, true).await;

    let frame: Vec<u8> = (0..1600u32).map(|i| i as u8).collect();
    remote.send_to(&frame, local).unwrap();
    let packet = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("the frame was not delivered")
        .expect("packet channel closed");
    assert_eq!(packet.data, frame, "the frame arrives whole");
    let counted = stats.snapshot();
    assert_eq!(counted.recv_truncated, 0, "nothing was cut");
    assert_eq!(counted.packets_recv, 1);
    stop_udp_peer(node, node_addr).await;
}

/// A datagram longer than the connected drain's buffer is not handed on cut
/// short: it would fail its AEAD check and vanish with nothing to say why.
/// It is counted as truncated instead, and not as a receive.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_datagram_longer_than_the_connected_drains_buffer_is_dropped_and_counted_as_truncated() {
    let (node, node_addr, local, stats, mut rx, remote) = udp_peer_with_mtu(1357, true).await;

    remote.send_to(&[0x5A; 9000], local).unwrap();
    remote.send_to(&[0xA5; 100], local).unwrap();
    assert_eq!(
        delivered_lengths(&mut rx, Duration::from_millis(500)).await,
        vec![100],
        "only the datagram that fit may be delivered"
    );
    let counted = stats.snapshot();
    assert_eq!(counted.recv_truncated, 1, "the dropped datagram is counted");
    assert_eq!(counted.packets_recv, 1, "and is not counted as a receive");
    stop_udp_peer(node, node_addr).await;
}

/// The same on the wildcard listen socket, whose buffers are sized from the
/// local MTU, for a peer configured with a larger MTU. A datagram of exactly
/// the buffer's length still arrives.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_datagram_longer_than_the_listen_sockets_buffer_is_dropped_and_counted_as_truncated() {
    let (node, node_addr, local, stats, mut rx, remote) = udp_peer_with_mtu(1357, false).await;

    remote.send_to(&[0x5A; 1357 + 100 + 1], local).unwrap();
    remote.send_to(&[0xA5; 1357 + 100], local).unwrap();
    assert_eq!(
        delivered_lengths(&mut rx, Duration::from_millis(500)).await,
        vec![1357 + 100],
        "only the datagram that fit may be delivered"
    );
    let counted = stats.snapshot();
    assert_eq!(counted.recv_truncated, 1, "the dropped datagram is counted");
    assert_eq!(counted.packets_recv, 1, "and is not counted as a receive");
    stop_udp_peer(node, node_addr).await;
}
