//! Characterization tests for the inbound-handshake (`handle_msg1`) establish
//! branches.
//!
//! These lock in the *current* observable behavior of the undertested inbound
//! classification paths by driving a REAL framed msg1 into `handle_msg1`
//! (constructing a genuine Noise IK msg1 and delivering it as a
//! `ReceivedPacket`), rather than poking rekey state directly the way the
//! `arm_rekey` helper does. They are an oracle for any refactor of these
//! paths: assertions capture what happens now, surprising or not.
//!
//! Coverage map (branch → test):
//!   * epoch-restart              → `chartest_msg1_epoch_restart_replaces_active_peer`
//!   * duplicate (pre-crypto)     → `chartest_msg1_duplicate_pending_resends_stored_msg2`
//!   * setup resend (post-crypto) → `chartest_msg1_duplicate_active_same_epoch_resends_stored_msg2`
//!   * cross-connection precedence→ `chartest_msg1_inbound_promote_defers_pending_outbound_to_same_identity`
//!   * max-peers cap (crossed)    → `chartest_msg1_at_cap_with_pending_outbound_is_dropped_without_a_msg2`
//!   * max-peers cap (same addr)  → `chartest_msg1_at_cap_from_the_address_we_are_dialing_leaves_our_dial_intact`
//!   * tie-break (winner+loser)   → `chartest_cross_connection_tiebreak_winner_and_loser`
//!   * rekey-responder            → `chartest_msg1_rekey_responder_stores_pending_session`
//!   * rekey dual-init (we win)   → `chartest_msg1_rekey_dual_init_we_win_drops_their_msg1`
//!   * rekey dual-init (we lose)  → `chartest_msg1_rekey_dual_init_we_lose_becomes_responder`
//!
//! The three rekey branches sit behind the hardcoded
//! `existing_link_age_secs >= 30` and `existing_session_age_secs >= 10`
//! guards in `handle_msg1`, resolved from `ActivePeer::link_established_at()`
//! and `session_established_at()` (monotonic `std::time::Instant`s with no
//! natural test seam — the fields are private and `tokio::time` cannot
//! advance a std `Instant`). They are unblocked by the `#[cfg(test)]` seam
//! `ActivePeer::test_backdate_session_established(age)`, which only shifts
//! those private timestamps — it changes no decision logic and no threshold,
//! and is compiled out of release builds.

use super::*;
use crate::config::UdpConfig;
use crate::peer::ActivePeer;
use crate::transport::udp::UdpTransport;
use crate::transport::{TransportHandle, packet_channel};
use tokio::time::timeout;

/// Build a genuine wire-format Noise IK msg1 addressed to `node`, carrying a
/// chosen startup `epoch` and `sender_index`, from `sender`'s identity. Returns
/// the opaque wire bytes ready to place in a `ReceivedPacket`.
pub(super) fn craft_msg1_wire(
    node: &Node,
    sender: &Identity,
    epoch: [u8; 8],
    sender_index: SessionIndex,
    ts: u64,
) -> Vec<u8> {
    use crate::proto::fmp::wire::build_msg1;
    let peer_b_identity = PeerIdentity::from_pubkey_full(node.identity().pubkey_full());
    let mut conn = outbound_leg(peer_b_identity, ts);
    let noise_msg1 = conn
        .start_handshake(sender.keypair(), epoch, LegStamp::at(ts))
        .expect("start_handshake produces noise msg1");
    build_msg1(sender_index, &noise_msg1)
}

/// A copy of the framed `msg1` with the first byte of its ephemeral key
/// changed from `0x02` to `0x03` or back. The handshake does not bind that
/// byte, so the copy authenticates as the original does.
pub(super) fn with_other_parity(msg1: &[u8]) -> Vec<u8> {
    use crate::proto::fmp::wire::Msg1Header;
    let at = Msg1Header::parse(msg1).expect("a msg1").noise_msg1_offset;
    let mut copy = msg1.to_vec();
    copy[at] ^= 1;
    copy
}

/// Register a real UDP transport on `node` and return an independent socket
/// (plus its addr) that plays the peer: the node's msg2 responses are sent to
/// this addr, so a test can observe wire-level output.
pub(super) async fn register_udp_with_peer_socket(
    node: &mut Node,
    transport_id: TransportId,
) -> (tokio::net::UdpSocket, TransportAddr) {
    let peer_sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind peer socket");
    let peer_addr = TransportAddr::from_string(&peer_sock.local_addr().unwrap().to_string());

    let cfg = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1280),
        ..Default::default()
    };
    let (tx, _rx) = packet_channel(64);
    let mut transport = UdpTransport::new(transport_id, None, cfg, tx);
    transport.start_async().await.unwrap();
    node.runtime
        .transports
        .insert(transport_id, TransportHandle::Udp(transport));
    (peer_sock, peer_addr)
}

/// Local re-impl of the `unit.rs` dummy-peer injector (that one is private to
/// its module). Fills the peer table with distinct identities so cap tests can
/// reach saturation, each on a link id the node allocates, so none shares a
/// link with one a test opens.
fn inject_dummy_peers(node: &mut Node, count: usize) {
    for _ in 0..count {
        let identity = make_peer_identity();
        let addr = *identity.node_addr();
        let link = node.allocate_link_id();
        let peer = ActivePeer::new(identity, link, 0);
        node.peers.raw().insert(addr, peer);
    }
}

/// Epoch-restart: an inbound msg1 from an already-active peer that carries a
/// DIFFERENT startup epoch is treated as a peer restart. It is answered into
/// a leg beside the stale peer, and at the leg's first frame (as the node
/// takes it once authenticated, [`prove_leg`]) the stale peer is torn down
/// and the fresh handshake is promoted in its place.
///
/// Oracle: after the push, the identity is still present but is a NEW peer —
/// it holds a live Noise session, its stored remote epoch has advanced to the
/// restart value, and it occupies a fresh link and session index. `schedule_reconnect` is a no-op under a bare test config
/// (no auto-connect peer configured), so `retry_pending` stays empty.
#[tokio::test]
async fn chartest_msg1_epoch_restart_replaces_active_peer() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let (peer_sock, peer_addr) = register_udp_with_peer_socket(&mut node, transport_id).await;

    let sender = Identity::generate();
    let sender_pid = PeerIdentity::from_pubkey_full(sender.pubkey_full());
    let sender_addr = *sender_pid.node_addr();

    let old_epoch = [1u8; 8];
    let new_epoch = [2u8; 8];
    let old_link = LinkId::new(4242);

    // Pre-existing active peer at the OLD epoch, keyed (a peer's epoch lives
    // with its keys). `current_addr` makes `should_admit_msg1` recognize the
    // source as an established peer.
    let mut old_peer = keyed_peer(&node, &sender, old_link, 1000);
    // Promoted, and last heard, long before the restart's msg1.
    old_peer.test_backdate_promoted(Duration::from_secs(60));
    old_peer.test_backdate_heard(Duration::from_secs(60));
    old_peer.set_remote_epoch(Some(old_epoch));
    old_peer.set_current_addr(transport_id, peer_addr.clone());
    node.peers.raw().insert(sender_addr, old_peer);
    assert_eq!(
        node.get_peer(&sender_addr).unwrap().remote_epoch(),
        Some(old_epoch)
    );

    // Real msg1 carrying the NEW (restart) epoch.
    let data = craft_msg1_wire(&node, &sender, new_epoch, SessionIndex::new(0x77), 2000);
    let packet = ReceivedPacket {
        transport_id,
        remote_addr: peer_addr.clone(),
        data,
        timestamp_ms: timeline_ms(2000),
    };
    node.handle_msg1(packet).await;
    assert_eq!(
        node.get_peer(&sender_addr).map(|p| p.link_id()),
        Some(old_link),
        "the restart is held as a leg beside the stale peer until its first frame"
    );
    assert!(
        prove_leg(&mut node, &sender_addr).await,
        "the restart is answered into a leg"
    );

    let peer = node
        .get_peer(&sender_addr)
        .expect("restarted peer must remain present (replaced, not dropped)");
    assert!(
        peer.has_session(),
        "restart promotes a fresh handshake, so the new peer holds a session"
    );
    assert_eq!(
        peer.remote_epoch(),
        Some(new_epoch),
        "stored remote epoch advances to the restart value"
    );
    assert_ne!(
        peer.link_id(),
        old_link,
        "restart replaces the link with the freshly allocated one"
    );
    let our_index = peer.our_index().expect("promoted peer has our_index");
    assert!(
        node.peers.by_index().contains_key(&our_index.as_u32()),
        "fresh session index registered in peers_by_index"
    );
    assert_eq!(node.peer_count(), 1, "old peer removed, new peer added");
    assert!(
        node.peering.reconciler.retry_pending.is_empty(),
        "schedule_reconnect is a no-op with no auto-connect config"
    );

    // A msg2 response was emitted to the restarting peer.
    let mut buf = [0u8; 2048];
    let got = timeout(Duration::from_millis(500), peer_sock.recv_from(&mut buf)).await;
    assert!(
        got.is_ok(),
        "restart path must emit a msg2 response to the peer"
    );
}

/// Duplicate msg1, pre-crypto short-circuit: a second msg1 from an address that
/// already has a genuinely-pending (not yet promoted) inbound link resends the
/// stored msg2 without paying the crypto cost or touching registry state.
///
/// Oracle: the exact stored msg2 bytes are resent verbatim, a pending leg that
/// has learned no identity is not promoted, the pending connection is left
/// intact, and the msg1 rate limiter rebalances (start then complete) to
/// baseline.
#[tokio::test]
async fn chartest_msg1_duplicate_pending_resends_stored_msg2() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let (peer_sock, peer_addr) = register_udp_with_peer_socket(&mut node, transport_id).await;

    // A pending inbound connection with a stored msg2, keyed in addr_to_link,
    // NOT promoted to an active peer.
    let link_id = node.allocate_link_id();
    let stored_msg2 = vec![0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
    let link = Link::connectionless(
        link_id,
        transport_id,
        peer_addr.clone(),
        LinkDirection::Inbound,
        Duration::from_millis(100),
    );
    node.peers.raw_links().raw().insert(link_id, link);
    node.peers
        .raw_links()
        .raw_index()
        .insert((transport_id, peer_addr.clone()), link_id);
    // The index the node drew for the answer before it wrote the msg2.
    let lease = node.peers.lease().unwrap();
    node.seed_handshake(
        HandshakeSeed::inbound(link_id, 1000)
            .with_our_index(lease)
            .with_transport_id(transport_id)
            .with_source_addr(peer_addr.clone()),
    )
    .unwrap();
    // The stored msg2 lives on the answer's leg (the resend source for a
    // duplicate msg1 while pending), mirroring the inbound establish path.
    node.plant_answer_at(link_id, stored_msg2.clone());
    assert_eq!(node.peer_count(), 0);

    let before_pending = node.peers.limiter().pending_count();

    // Duplicate msg1 from the same address. Content is irrelevant past a valid
    // header — the pre-crypto branch fires before any decrypt.
    let sender = Identity::generate();
    let data = craft_msg1_wire(&node, &sender, [9u8; 8], SessionIndex::new(5), 2000);
    let packet = ReceivedPacket {
        transport_id,
        remote_addr: peer_addr.clone(),
        data,
        timestamp_ms: timeline_ms(2000),
    };
    node.handle_msg1(packet).await;

    let mut buf = [0u8; 2048];
    let (n, _) = timeout(Duration::from_millis(500), peer_sock.recv_from(&mut buf))
        .await
        .expect("stored msg2 must be resent")
        .expect("recv_from");
    assert_eq!(
        &buf[..n],
        &stored_msg2[..],
        "the exact stored msg2 is resent for a duplicate msg1"
    );
    assert_eq!(
        node.peer_count(),
        0,
        "a resend for a pending leg that has learned no identity promotes nothing"
    );
    assert!(
        node.has_pending_leg(&link_id),
        "pending connection is left intact"
    );
    assert_eq!(
        node.peers.limiter().pending_count(),
        before_pending,
        "rate limiter rebalances to baseline"
    );
}

/// Resend of the setup msg1, post-crypto same-epoch path: an inbound msg1 from
/// an active peer at the SAME epoch, on a session too young (< 30s) to be a
/// rekey, that is the msg1 the peering was promoted from. The peer's stored
/// msg2 is resent.
///
/// Oracle: the active peer's stored msg2 is resent, no new peer or session
/// index is allocated, and the existing peer is untouched.
#[tokio::test]
async fn chartest_msg1_duplicate_active_same_epoch_resends_stored_msg2() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let (peer_sock, peer_addr) = register_udp_with_peer_socket(&mut node, transport_id).await;

    let sender = Identity::generate();
    let sender_pid = PeerIdentity::from_pubkey_full(sender.pubkey_full());
    let sender_addr = *sender_pid.node_addr();

    let epoch = [7u8; 8];
    let stored_msg2 = vec![0xD0, 0xD1, 0xD2, 0xD3];
    let link_id = LinkId::new(555);
    let data = craft_msg1_wire(&node, &sender, epoch, SessionIndex::new(0x33), 2000);
    let mut peer = keyed_peer(&node, &sender, link_id, 1000);
    peer.set_remote_epoch(Some(epoch));
    peer.set_current_addr(transport_id, peer_addr.clone());
    peer.set_handshake_msg2(stored_msg2.clone());
    peer.note_setup(&data, &stored_msg2);
    node.peers.raw().insert(sender_addr, peer);
    // Session age is ~0 (< 30s) → the rekey gate is false → a same-epoch msg1
    // classifies as a duplicate, not a rekey initiation.
    let _ = sender_pid;

    let packet = ReceivedPacket {
        transport_id,
        remote_addr: peer_addr.clone(),
        data,
        timestamp_ms: timeline_ms(2000),
    };
    node.handle_msg1(packet).await;

    let mut buf = [0u8; 2048];
    let (n, _) = timeout(Duration::from_millis(500), peer_sock.recv_from(&mut buf))
        .await
        .expect("stored msg2 must be resent")
        .expect("recv_from");
    assert_eq!(&buf[..n], &stored_msg2[..]);
    assert_eq!(node.peer_count(), 1);
    assert_eq!(
        node.get_peer(&sender_addr).unwrap().link_id(),
        link_id,
        "existing peer untouched by a duplicate msg1"
    );
    assert!(
        node.peers.by_index().is_empty(),
        "no new session index allocated on the duplicate path"
    );
}

/// Cross-connection precedence: an inbound establish that promotes a peer while
/// a concurrent PENDING OUTBOUND connection to the SAME identity exists must NOT
/// tear that outbound down — it is deferred (kept alive so its later msg2 can
/// update `their_index` on the promoted peer).
///
/// Oracle: the inbound msg1 promotes the peer (with a live session), and both
/// the pending outbound connection and its `pending_outbound` index entry are
/// preserved.
#[tokio::test]
async fn chartest_msg1_inbound_promote_defers_pending_outbound_to_same_identity() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let (_peer_sock, inbound_addr) = register_udp_with_peer_socket(&mut node, transport_id).await;

    let sender = Identity::generate();
    let sender_pid = PeerIdentity::from_pubkey_full(sender.pubkey_full());
    let sender_addr = *sender_pid.node_addr();

    // A concurrent pending OUTBOUND connection to the same identity, at a
    // different source address.
    let out_link = node.allocate_link_id();
    let out_addr = TransportAddr::from_string("10.0.0.9:2121");
    let out_index_lease = node.peers.lease().unwrap();
    let out_index = fips_core::utils::index::SessionIndex::new(out_index_lease.index());
    node.seed_handshake(
        HandshakeSeed::outbound(out_link, sender_pid, 1000)
            .with_our_index(out_index_lease)
            .with_transport_id(transport_id)
            .with_source_addr(out_addr.clone()),
    )
    .unwrap();
    let our_keypair = node.identity().keypair();
    let startup_epoch = node.startup_epoch();
    let _ = node
        .peers
        .handshake_mut(&out_link)
        .unwrap()
        .start_handshake(our_keypair, startup_epoch, LegStamp::at(1000))
        .unwrap();
    let out_l = Link::connectionless(
        out_link,
        transport_id,
        out_addr.clone(),
        LinkDirection::Outbound,
        Duration::from_millis(100),
    );
    node.peers.raw_links().raw().insert(out_link, out_l);
    node.peers
        .raw_links()
        .raw_index()
        .insert((transport_id, out_addr.clone()), out_link);
    node.plant_dial_at((transport_id, out_index.as_u32()), out_link, None);
    assert_eq!(node.peer_count(), 0);

    // Inbound msg1 from the same identity, different source addr.
    let data = craft_msg1_wire(&node, &sender, [3u8; 8], SessionIndex::new(0x22), 2000);
    let packet = ReceivedPacket {
        transport_id,
        remote_addr: inbound_addr.clone(),
        data,
        timestamp_ms: timeline_ms(2000),
    };
    node.handle_msg1(packet).await;

    let peer = node
        .get_peer(&sender_addr)
        .expect("inbound establish must promote the peer");
    assert!(peer.has_session());
    assert_eq!(node.peer_count(), 1);
    assert!(
        node.has_pending_leg(&out_link),
        "pending outbound to the same identity must be preserved (deferred cleanup)"
    );
    assert!(
        node.pending_outbound()
            .contains_key(&(transport_id, out_index.as_u32())),
        "the outbound pending_outbound entry is preserved for msg2 index-learning"
    );
}

/// Seed a pending outbound dial from `node` to `peer`, started at `addr` on
/// `transport_id`, as a dial begun before the node reached its peer cap. The
/// dial's link and address mapping are installed too, as a real dial to that
/// address leaves them. Returns the dial's link and index.
fn seed_dial(
    node: &mut Node,
    peer: PeerIdentity,
    transport_id: TransportId,
    addr: &TransportAddr,
) -> (LinkId, SessionIndex) {
    let out_link = node.allocate_link_id();
    let lease = node.peers.lease().unwrap();
    let out_index = SessionIndex::new(lease.index());
    node.seed_handshake(
        HandshakeSeed::outbound(out_link, peer, 1000)
            .with_our_index(lease)
            .with_transport_id(transport_id)
            .with_source_addr(addr.clone()),
    )
    .unwrap();
    let our_keypair = node.identity().keypair();
    let startup_epoch = node.startup_epoch();
    let _ = node
        .peers
        .handshake_mut(&out_link)
        .unwrap()
        .start_handshake(our_keypair, startup_epoch, LegStamp::at(1000))
        .unwrap();
    let link = Link::connectionless(
        out_link,
        transport_id,
        addr.clone(),
        LinkDirection::Outbound,
        Duration::from_millis(100),
    );
    node.peers.raw_links().raw().insert(out_link, link);
    node.peers
        .raw_links()
        .raw_index()
        .insert((transport_id, addr.clone()), out_link);
    node.plant_dial_at((transport_id, out_index.as_u32()), out_link, None);
    (out_link, out_index)
}

/// A configured auto-connect peer that restarts: its accepted restart msg1,
/// held as a leg, replaces the peering at the leg's first frame, the node
/// notes the old peering's loss for the
/// peer's retry, as for a link that died, and the promotion that follows
/// takes the retry off the schedule, since the peer is held again. The
/// settlement core beside the node decides the same retry at the restart,
/// so the live audit's comparison finds them alike; a core that retried no
/// restarted peer differs here.
#[tokio::test]
async fn an_accepted_restart_of_an_auto_connect_peer_notes_its_retry_and_clears_it_at_the_promotion()
 {
    let sender = Identity::generate();
    let mut config = Config::new();
    config.peers = vec![crate::config::PeerConfig {
        npub: sender.npub(),
        alias: None,
        addresses: vec![crate::config::PeerAddress::new("udp", "127.0.0.1:9")],
        connect_policy: crate::config::ConnectPolicy::AutoConnect,
        auto_reconnect: true,
        via_nostr: false,
    }];
    let mut node = make_node_with(config);
    let transport_id = TransportId::new(1);
    let (_peer_sock, peer_addr) = register_udp_with_peer_socket(&mut node, transport_id).await;
    let sender_pid = PeerIdentity::from_pubkey_full(sender.pubkey_full());
    let sender_addr = *sender_pid.node_addr();

    let link = node.allocate_link_id();
    let mut old_peer = keyed_peer(&node, &sender, link, 1000);
    old_peer.test_backdate_promoted(Duration::from_secs(60));
    old_peer.test_backdate_heard(Duration::from_secs(60));
    old_peer.set_remote_epoch(Some([1u8; 8]));
    old_peer.set_current_addr(transport_id, peer_addr.clone());
    node.peers.raw().insert(sender_addr, old_peer);
    assert!(
        node.peering.reconciler.retry_pending.is_empty(),
        "precondition: nothing is scheduled before the restart"
    );

    let data = craft_msg1_wire(&node, &sender, [2u8; 8], SessionIndex::new(0x77), 2000);
    node.handle_msg1(ReceivedPacket {
        transport_id,
        remote_addr: peer_addr.clone(),
        data,
        timestamp_ms: timeline_ms(2000),
    })
    .await;
    assert!(
        prove_leg(&mut node, &sender_addr).await,
        "precondition: the restart is held as a leg"
    );

    let restarted = node
        .get_peer(&sender_addr)
        .is_some_and(|p| p.remote_epoch() == Some([2u8; 8]));
    assert!(
        restarted,
        "precondition: the restart replaced the peering at its first frame"
    );
    assert!(
        !node
            .peering
            .reconciler
            .retry_pending
            .contains_key(&sender_addr),
        "defect: the restart of an auto-connect peer left a retry scheduled for the peer it holds"
    );
}

/// Max-peers cap with the node's own dial to the sender in flight: the cap is
/// absolute, so a msg1 from an identity the node does not hold is discarded
/// silently whatever dials are in flight. No msg2 goes back (a msg2 here would
/// leave the sender a link whose frames go unanswered, since the promotion is
/// refused at the cap), no peer is adopted, and the node's own dial is left
/// pending.
///
/// Discriminator: the msg2 on the wire. With the pending-dial exception in the
/// early gate, a msg2 is sent before the late gate refuses the promotion.
#[tokio::test]
async fn chartest_msg1_at_cap_with_pending_outbound_is_dropped_without_a_msg2() {
    let mut node = make_node_with_max_peers(2);
    let transport_id = TransportId::new(1);
    let (peer_sock, peer_addr) = register_udp_with_peer_socket(&mut node, transport_id).await;

    inject_dummy_peers(&mut node, 2);
    assert_eq!(node.peer_count(), 2, "precondition: at cap");

    let sender = Identity::generate();
    let sender_pid = PeerIdentity::from_pubkey_full(sender.pubkey_full());
    let sender_addr = *sender_pid.node_addr();
    let out_addr = TransportAddr::from_string("10.0.0.9:2121");
    let (out_link, out_index) = seed_dial(&mut node, sender_pid, transport_id, &out_addr);

    let rejects_before = node.stats().handshake.max_peers;
    let links_before = node.link_count();
    let data = craft_msg1_wire(&node, &sender, [4u8; 8], SessionIndex::new(0x44), 2000);
    let packet = ReceivedPacket {
        transport_id,
        remote_addr: peer_addr.clone(),
        data,
        timestamp_ms: timeline_ms(2000),
    };
    node.handle_msg1(packet).await;

    let mut buf = [0u8; 2048];
    let got = timeout(Duration::from_millis(500), peer_sock.recv_from(&mut buf)).await;
    let answered = got.ok().and_then(|r| r.ok()).map(|(n, _)| n);
    assert!(
        answered.is_none(),
        "a msg1 at the cap must be dropped without a msg2 even while our own dial \
         to the sender is in flight; observed a {answered:?}-byte reply"
    );
    assert_eq!(node.peer_count(), 2, "no peer adopted at the cap");
    assert!(!node.peers.contains_key(&sender_addr));
    assert_eq!(
        node.link_count(),
        links_before,
        "no inbound link left behind"
    );
    assert_eq!(
        node.stats().handshake.max_peers - rejects_before,
        1,
        "the drop is counted once, as a max_peers refusal"
    );
    assert!(
        node.has_pending_leg(&out_link),
        "our own dial to the sender is left pending"
    );
    assert!(
        node.pending_outbound()
            .contains_key(&(transport_id, out_index.as_u32())),
        "our own dial keeps its index entry for its msg2"
    );
}

/// The crossed dial in its common form: the sender's msg1 arrives from the
/// very address the node is dialing it at, so the node's own pending dial
/// holds that address's mapping. At the cap the msg1 is dropped without a
/// msg2, and the dial keeps its link and address mapping.
///
/// Discriminators: the msg2 on the wire, and the mapping. With the pending-dial
/// exception, the inbound leg is registered under the shared address, then torn
/// down when the promotion is refused at the cap, taking the dial's mapping
/// with it.
#[tokio::test]
async fn chartest_msg1_at_cap_from_the_address_we_are_dialing_leaves_our_dial_intact() {
    let mut node = make_node_with_max_peers(2);
    let transport_id = TransportId::new(1);
    let (peer_sock, peer_addr) = register_udp_with_peer_socket(&mut node, transport_id).await;

    inject_dummy_peers(&mut node, 2);
    assert_eq!(node.peer_count(), 2, "precondition: at cap");

    let sender = Identity::generate();
    let sender_pid = PeerIdentity::from_pubkey_full(sender.pubkey_full());
    let (out_link, out_index) = seed_dial(&mut node, sender_pid, transport_id, &peer_addr);

    let data = craft_msg1_wire(&node, &sender, [5u8; 8], SessionIndex::new(0x55), 2000);
    let packet = ReceivedPacket {
        transport_id,
        remote_addr: peer_addr.clone(),
        data,
        timestamp_ms: timeline_ms(2000),
    };
    node.handle_msg1(packet).await;

    let mut buf = [0u8; 2048];
    let got = timeout(Duration::from_millis(500), peer_sock.recv_from(&mut buf)).await;
    let answered = got.ok().and_then(|r| r.ok()).map(|(n, _)| n);
    assert!(
        answered.is_none(),
        "a msg1 at the cap must be dropped without a msg2; observed a {answered:?}-byte reply"
    );
    assert_eq!(node.peer_count(), 2, "no peer adopted at the cap");
    assert_eq!(
        node.peers
            .links()
            .index()
            .get(&(transport_id, peer_addr.clone())),
        Some(&out_link),
        "our own dial keeps the address mapping it was registered under"
    );
    assert!(
        node.peers.links().contains_key(&out_link),
        "our own dial keeps its link"
    );
    assert!(node.has_pending_leg(&out_link));
    assert!(
        node.pending_outbound()
            .contains_key(&(transport_id, out_index.as_u32()))
    );
}

/// Cross-connection tie-break, winner AND loser in one deterministic run: both
/// nodes initiate to each other (simultaneous cross-connection). The rule is
/// "the smaller node_addr's OUTBOUND wins" (`cross_connection_winner`). After
/// both sides exchange msg1 (promote inbound) and msg2 (resolve), the winner has
/// swapped to its outbound session index while the loser keeps the inbound index
/// it assigned during its own msg1 handling.
///
/// Oracle: the smaller-addr node's peer.our_index equals the OUTBOUND index it
/// allocated at setup; the larger-addr node's peer.our_index equals the INBOUND
/// index it assigned while promoting the peer's msg1.
#[tokio::test]
async fn chartest_cross_connection_tiebreak_winner_and_loser() {
    use crate::proto::fmp::wire::build_msg1;

    let mut node_a = make_node();
    let mut node_b = make_node();

    let transport_id_a = TransportId::new(1);
    let transport_id_b = TransportId::new(1);

    let udp_config = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1280),
        ..Default::default()
    };

    let (packet_tx_a, mut packet_rx_a) = packet_channel(64);
    let (packet_tx_b, mut packet_rx_b) = packet_channel(64);

    let mut transport_a = UdpTransport::new(transport_id_a, None, udp_config.clone(), packet_tx_a);
    let mut transport_b = UdpTransport::new(transport_id_b, None, udp_config, packet_tx_b);
    transport_a.start_async().await.unwrap();
    transport_b.start_async().await.unwrap();

    let addr_a = transport_a.local_addr().unwrap();
    let addr_b = transport_b.local_addr().unwrap();
    let remote_addr_b = TransportAddr::from_string(&addr_b.to_string());
    let remote_addr_a = TransportAddr::from_string(&addr_a.to_string());

    node_a
        .runtime
        .transports
        .insert(transport_id_a, TransportHandle::Udp(transport_a));
    node_b
        .runtime
        .transports
        .insert(transport_id_b, TransportHandle::Udp(transport_b));

    let peer_b_identity = PeerIdentity::from_pubkey_full(node_b.identity().pubkey_full());
    let peer_a_identity = PeerIdentity::from_pubkey_full(node_a.identity().pubkey_full());
    let node_a_addr = *node_a.node_addr();
    let node_b_addr = *node_b.node_addr();

    // A initiates to B.
    let link_a_out = node_a.allocate_link_id();
    let out_index_a_lease = node_a.peers.lease().unwrap();
    let out_index_a = fips_core::utils::index::SessionIndex::new(out_index_a_lease.index());
    node_a
        .seed_handshake(
            HandshakeSeed::outbound(link_a_out, peer_b_identity, 1000)
                .with_our_index(out_index_a_lease)
                .with_transport_id(transport_id_a)
                .with_source_addr(remote_addr_b.clone()),
        )
        .unwrap();
    let keypair_a = node_a.identity().keypair();
    let epoch_a = node_a.startup_epoch();
    let noise_msg1_a = node_a
        .peers
        .handshake_mut(&link_a_out)
        .unwrap()
        .start_handshake(keypair_a, epoch_a, LegStamp::at(1000))
        .unwrap();
    let wire_msg1_a = build_msg1(out_index_a, &noise_msg1_a);
    node_a.peers.raw_links().raw().insert(
        link_a_out,
        Link::connectionless(
            link_a_out,
            transport_id_a,
            remote_addr_b.clone(),
            LinkDirection::Outbound,
            Duration::from_millis(100),
        ),
    );
    node_a
        .peers
        .raw_links()
        .raw_index()
        .insert((transport_id_a, remote_addr_b.clone()), link_a_out);
    node_a.plant_dial_at((transport_id_a, out_index_a.as_u32()), link_a_out, None);

    // B initiates to A.
    let link_b_out = node_b.allocate_link_id();
    let out_index_b_lease = node_b.peers.lease().unwrap();
    let out_index_b = fips_core::utils::index::SessionIndex::new(out_index_b_lease.index());
    node_b
        .seed_handshake(
            HandshakeSeed::outbound(link_b_out, peer_a_identity, 1000)
                .with_our_index(out_index_b_lease)
                .with_transport_id(transport_id_b)
                .with_source_addr(remote_addr_a.clone()),
        )
        .unwrap();
    let keypair_b = node_b.identity().keypair();
    let epoch_b = node_b.startup_epoch();
    let noise_msg1_b = node_b
        .peers
        .handshake_mut(&link_b_out)
        .unwrap()
        .start_handshake(keypair_b, epoch_b, LegStamp::at(1000))
        .unwrap();
    let wire_msg1_b = build_msg1(out_index_b, &noise_msg1_b);
    node_b.peers.raw_links().raw().insert(
        link_b_out,
        Link::connectionless(
            link_b_out,
            transport_id_b,
            remote_addr_a.clone(),
            LinkDirection::Outbound,
            Duration::from_millis(100),
        ),
    );
    node_b
        .peers
        .raw_links()
        .raw_index()
        .insert((transport_id_b, remote_addr_a.clone()), link_b_out);
    node_b.plant_dial_at((transport_id_b, out_index_b.as_u32()), link_b_out, None);

    // Both put msg1 on the wire.
    node_a
        .runtime
        .transports
        .get(&transport_id_a)
        .unwrap()
        .send(&remote_addr_b, &wire_msg1_a)
        .await
        .unwrap();
    node_b
        .runtime
        .transports
        .get(&transport_id_b)
        .unwrap()
        .send(&remote_addr_a, &wire_msg1_b)
        .await
        .unwrap();

    // Each processes the other's msg1 (promotes inbound, assigns an inbound index).
    let pkt_at_b = timeout(Duration::from_secs(1), packet_rx_b.recv())
        .await
        .unwrap()
        .unwrap();
    node_b.handle_msg1(pkt_at_b).await;
    let pkt_at_a = timeout(Duration::from_secs(1), packet_rx_a.recv())
        .await
        .unwrap()
        .unwrap();
    node_a.handle_msg1(pkt_at_a).await;

    // Inbound indices assigned during promotion (before resolution).
    let inbound_index_a = node_a.get_peer(&node_b_addr).unwrap().our_index().unwrap();
    let inbound_index_b = node_b.get_peer(&node_a_addr).unwrap().our_index().unwrap();

    // Each processes the other's msg2 (cross-connection resolution).
    let msg2_at_a = timeout(Duration::from_secs(1), packet_rx_a.recv())
        .await
        .unwrap()
        .unwrap();
    node_a.handle_msg2(msg2_at_a).await;
    let msg2_at_b = timeout(Duration::from_secs(1), packet_rx_b.recv())
        .await
        .unwrap()
        .unwrap();
    node_b.handle_msg2(msg2_at_b).await;

    // Rule: smaller node_addr's OUTBOUND wins → that node swaps to its outbound
    // index; the larger node keeps the inbound index from its own msg1 handling.
    let a_is_winner = node_a_addr < node_b_addr;
    let final_our_index_a = node_a.get_peer(&node_b_addr).unwrap().our_index().unwrap();
    let final_our_index_b = node_b.get_peer(&node_a_addr).unwrap().our_index().unwrap();

    if a_is_winner {
        assert_eq!(
            final_our_index_a, out_index_a,
            "winner (smaller addr) swaps to its outbound session index"
        );
        assert_eq!(
            final_our_index_b, inbound_index_b,
            "loser (larger addr) keeps the inbound index from its msg1 handling"
        );
    } else {
        assert_eq!(
            final_our_index_b, out_index_b,
            "winner (smaller addr) swaps to its outbound session index"
        );
        assert_eq!(
            final_our_index_a, inbound_index_a,
            "loser (larger addr) keeps the inbound index from its msg1 handling"
        );
    }

    // Both remain single peers after resolution.
    assert_eq!(node_a.peer_count(), 1);
    assert_eq!(node_b.peer_count(), 1);

    for (_, t) in node_a.runtime.transports.iter_mut() {
        t.stop().await.ok();
    }
    for (_, t) in node_b.runtime.transports.iter_mut() {
        t.stop().await.ok();
    }
}

// ===========================================================================
// Rekey establish branches (unblocked by the `#[cfg(test)]`
// `ActivePeer::test_backdate_session_established` seam that lets a test age a
// real link and session past the hardcoded rekey gates in `handle_msg1`).
// ===========================================================================

/// Drive a real inbound msg1 through `handle_msg1` so `node` promotes an active
/// peer for `sender` at startup `epoch`, draining the msg2 the promotion emits.
/// Returns the sender's NodeAddr.
pub(super) async fn establish_active_peer_via_msg1(
    node: &mut Node,
    sender: &Identity,
    epoch: [u8; 8],
    transport_id: TransportId,
    peer_addr: &TransportAddr,
    peer_sock: &tokio::net::UdpSocket,
    ts: u64,
) -> NodeAddr {
    let sender_addr = *PeerIdentity::from_pubkey_full(sender.pubkey_full()).node_addr();
    let data = craft_msg1_wire(node, sender, epoch, SessionIndex::new(0x01), ts);
    let packet = ReceivedPacket {
        transport_id,
        remote_addr: peer_addr.clone(),
        data,
        timestamp_ms: timeline_ms(ts),
    };
    node.handle_msg1(packet).await;
    // Promotion emits a msg2 AND an initial TreeAnnounce; drain every queued
    // datagram so a later recv observes only the rekey response (or its
    // absence), never a leftover from establishment.
    let mut buf = [0u8; 2048];
    while timeout(Duration::from_millis(150), peer_sock.recv_from(&mut buf))
        .await
        .is_ok()
    {}
    sender_addr
}

/// Draw a fresh sender identity whose NodeAddr is greater-than (`want_greater`)
/// or less-than the node's own NodeAddr, so the dual-init tie-break outcome is
/// deterministic. The comparison invariant is enforced, so the test outcome is
/// deterministic even though the identity draw is random.
pub(super) fn sender_with_addr_relation(node: &Node, want_greater: bool) -> Identity {
    let node_addr = *node.node_addr();
    loop {
        let s = Identity::generate();
        let a = *PeerIdentity::from_pubkey_full(s.pubkey_full()).node_addr();
        if a != node_addr && (a > node_addr) == want_greater {
            return s;
        }
    }
}

/// Arm a local in-flight (initiator) rekey on `node`'s link to `sender`, as
/// its link machine starts one, whatever the link's age: its index bound in
/// `peers.by_index` for msg2 dispatch and its msg1 sent on the link. Returns
/// the attempt's index.
pub(super) async fn arm_local_rekey(
    node: &mut Node,
    _sender: &Identity,
    sender_addr: &NodeAddr,
    _transport_id: TransportId,
) -> SessionIndex {
    super::start_link_rekey(node, sender_addr).await
}

/// Rekey-responder: a genuine rekey msg1 (a fresh IK handshake at the SAME
/// epoch) arriving for an active peer whose session is past the 30s gate is
/// processed as a rekey. The responder extracts the new session and holds it as
/// PENDING (awaiting K-bit cutover) without disturbing the live session.
///
/// Oracle: the new session lands in `pending_new_session` with a freshly
/// allocated `pending_our_index` and `pending_their_index` == the rekey msg1
/// sender index; the current session/index stay live and registered; the new
/// index is additionally registered in `peers.by_index`; and a rekey msg2 is
/// emitted. The peer is neither replaced nor left `rekey_in_progress`.
#[tokio::test]
async fn chartest_msg1_rekey_responder_stores_pending_session() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let (peer_sock, peer_addr) = register_udp_with_peer_socket(&mut node, transport_id).await;

    let sender = Identity::generate();
    let epoch = [5u8; 8];
    let sender_addr = establish_active_peer_via_msg1(
        &mut node,
        &sender,
        epoch,
        transport_id,
        &peer_addr,
        &peer_sock,
        1000,
    )
    .await;

    let old_index = {
        let p = node.get_peer(&sender_addr).expect("peer established");
        assert!(p.has_session());
        assert_eq!(p.remote_epoch(), Some(epoch));
        assert!(!p.rekey_in_progress());
        assert!(p.pending_new_session().is_none());
        p.our_index().unwrap()
    };
    assert!(node.peers.by_index().contains_key(&old_index.as_u32()));
    let index_count_before = node.peers.indices().count();

    // Age the live session past the 30s rekey gate (test-only seam).
    node.get_peer_mut(&sender_addr)
        .unwrap()
        .test_backdate_session_established(Duration::from_secs(31));

    // A genuine rekey msg1 (fresh IK handshake, SAME epoch) arrives.
    let rekey_sender_index = SessionIndex::new(0xBEEF);
    let data = craft_msg1_wire(&node, &sender, epoch, rekey_sender_index, 2000);
    let packet = ReceivedPacket {
        transport_id,
        remote_addr: peer_addr.clone(),
        data,
        timestamp_ms: timeline_ms(2000),
    };
    node.handle_msg1(packet).await;

    let p = node
        .get_peer(&sender_addr)
        .expect("peer still present (not replaced)");
    assert_eq!(
        node.peer_count(),
        1,
        "rekey neither adds nor replaces the peer"
    );
    assert!(
        p.pending_new_session().is_some(),
        "new session held as pending"
    );
    let new_index = p.pending_our_index().expect("pending our_index allocated");
    assert_eq!(
        p.pending_their_index(),
        Some(rekey_sender_index),
        "pending their_index = the rekey msg1 sender index"
    );
    assert!(
        !p.rekey_in_progress(),
        "set_pending_session clears rekey_in_progress"
    );
    assert_eq!(
        p.our_index(),
        Some(old_index),
        "current session index stays live until cutover"
    );
    assert!(p.has_session(), "current session remains live");

    assert!(
        node.peers.by_index().contains_key(&old_index.as_u32()),
        "current index still registered"
    );
    assert!(
        node.peers.by_index().contains_key(&new_index.as_u32()),
        "new pending index registered"
    );
    assert_eq!(
        node.peers.indices().count(),
        index_count_before + 1,
        "exactly one extra index allocated for the pending session"
    );

    let mut buf = [0u8; 2048];
    let got = timeout(Duration::from_millis(500), peer_sock.recv_from(&mut buf)).await;
    assert!(
        got.is_ok() && got.unwrap().is_ok(),
        "rekey responder emits a rekey msg2"
    );
}

/// Rekey dual-init, WE WIN: with a local rekey in flight, a simultaneous rekey
/// msg1 arrives from a peer whose NodeAddr is larger than ours. The tie-break
/// ("smaller NodeAddr wins as initiator") makes us the winner, so we DROP their
/// msg1 and keep driving our own rekey.
///
/// Oracle: our in-flight rekey is untouched (`rekey_in_progress` stays true, our
/// rekey index retained and still registered), no responder session is stored,
/// no responder index is allocated, and no rekey msg2 is emitted.
#[tokio::test]
async fn chartest_msg1_rekey_dual_init_we_win_drops_their_msg1() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let (peer_sock, peer_addr) = register_udp_with_peer_socket(&mut node, transport_id).await;

    // We win when our node_addr < peer's → pick a sender greater than us.
    let sender = sender_with_addr_relation(&node, true);
    let epoch = [6u8; 8];
    let sender_addr = establish_active_peer_via_msg1(
        &mut node,
        &sender,
        epoch,
        transport_id,
        &peer_addr,
        &peer_sock,
        1000,
    )
    .await;
    assert!(
        *node.node_addr() < sender_addr,
        "precondition: node wins the tie-break"
    );

    node.get_peer_mut(&sender_addr)
        .unwrap()
        .test_backdate_session_established(Duration::from_secs(31));
    let rekey_index = arm_local_rekey(&mut node, &sender, &sender_addr, transport_id).await;
    assert!(node.get_peer(&sender_addr).unwrap().rekey_in_progress());
    let index_count_before = node.peers.indices().count();
    // Our own rekey msg1 went out to the peer's socket; take it off.
    let mut buf = [0u8; 2048];
    let ours = timeout(Duration::from_millis(500), peer_sock.recv_from(&mut buf)).await;
    assert!(
        ours.is_ok_and(|r| r.is_ok()),
        "control: our rekey msg1 went out"
    );

    // Their simultaneous rekey msg1 arrives.
    let data = craft_msg1_wire(&node, &sender, epoch, SessionIndex::new(0xAAAA), 2000);
    let packet = ReceivedPacket {
        transport_id,
        remote_addr: peer_addr.clone(),
        data,
        timestamp_ms: timeline_ms(2000),
    };
    node.handle_msg1(packet).await;

    let p = node.get_peer(&sender_addr).expect("peer present");
    assert!(
        p.rekey_in_progress(),
        "our rekey survives; the winner does not abandon it"
    );
    assert!(
        p.pending_new_session().is_none(),
        "no responder session stored on the winner path"
    );
    assert_eq!(
        p.rekey_our_index(),
        Some(rekey_index),
        "our rekey index retained"
    );
    assert!(
        node.peers.by_index().contains_key(&rekey_index.as_u32()),
        "our rekey index still registered in peers_by_index"
    );
    assert_eq!(
        node.peers.indices().count(),
        index_count_before,
        "no responder index allocated on the winner path"
    );

    let mut buf = [0u8; 2048];
    let got = timeout(Duration::from_millis(300), peer_sock.recv_from(&mut buf)).await;
    assert!(
        got.is_err(),
        "winner emits no msg2 in response to the dropped rekey msg1"
    );
    let handshake = &node.stats().handshake;
    assert_eq!(
        (handshake.rekey_tiebreak, handshake.bad_state),
        (1, 0),
        "the dropped msg1 is counted as a tie-break refusal, not as bad state"
    );
}

/// Rekey dual-init, WE LOSE: with a local rekey in flight, a simultaneous rekey
/// msg1 arrives from a peer whose NodeAddr is smaller than ours. The tie-break
/// makes us the loser, so we ABANDON our own rekey and respond as the rekey
/// responder.
///
/// Oracle: our in-flight rekey is abandoned (`rekey_in_progress` cleared, the
/// abandoned index freed and unregistered from `peers.by_index`), the new
/// session is stored as pending with `pending_their_index` == the rekey msg1
/// sender index, the pending index is registered, and a rekey msg2 is emitted.
#[tokio::test]
async fn chartest_msg1_rekey_dual_init_we_lose_becomes_responder() {
    let mut node = make_node();
    let transport_id = TransportId::new(1);
    let (peer_sock, peer_addr) = register_udp_with_peer_socket(&mut node, transport_id).await;

    // We lose when our node_addr > peer's → pick a sender smaller than us.
    let sender = sender_with_addr_relation(&node, false);
    let epoch = [6u8; 8];
    let sender_addr = establish_active_peer_via_msg1(
        &mut node,
        &sender,
        epoch,
        transport_id,
        &peer_addr,
        &peer_sock,
        1000,
    )
    .await;
    assert!(
        *node.node_addr() > sender_addr,
        "precondition: node loses the tie-break"
    );

    node.get_peer_mut(&sender_addr)
        .unwrap()
        .test_backdate_session_established(Duration::from_secs(31));
    let rekey_index = arm_local_rekey(&mut node, &sender, &sender_addr, transport_id).await;
    assert!(node.get_peer(&sender_addr).unwrap().rekey_in_progress());
    // Our own rekey msg1 went out to the peer's socket; take it off.
    let mut buf = [0u8; 2048];
    let ours = timeout(Duration::from_millis(500), peer_sock.recv_from(&mut buf)).await;
    assert!(
        ours.is_ok_and(|r| r.is_ok()),
        "control: our rekey msg1 went out"
    );

    // Their simultaneous rekey msg1 arrives.
    let rekey_sender_index = SessionIndex::new(0xCCCC);
    let data = craft_msg1_wire(&node, &sender, epoch, rekey_sender_index, 2000);
    let packet = ReceivedPacket {
        transport_id,
        remote_addr: peer_addr.clone(),
        data,
        timestamp_ms: timeline_ms(2000),
    };
    node.handle_msg1(packet).await;

    let p = node.get_peer(&sender_addr).expect("peer present");
    assert!(
        !p.rekey_in_progress(),
        "we abandoned our rekey and became responder"
    );
    assert!(
        p.pending_new_session().is_some(),
        "responder stores the new session as pending"
    );
    assert_eq!(
        p.pending_their_index(),
        Some(rekey_sender_index),
        "pending their_index = the rekey msg1 sender index"
    );
    let new_index = p
        .pending_our_index()
        .expect("responder allocated a pending index");

    assert!(
        !node.peers.by_index().contains_key(&rekey_index.as_u32()),
        "abandoned rekey index unregistered"
    );
    assert!(
        !node.peers.indices().is_allocated(rekey_index),
        "abandoned rekey index freed"
    );
    assert!(
        node.peers.by_index().contains_key(&new_index.as_u32()),
        "new pending index registered"
    );

    let mut buf = [0u8; 2048];
    let got = timeout(Duration::from_millis(500), peer_sock.recv_from(&mut buf)).await;
    assert!(
        got.is_ok() && got.unwrap().is_ok(),
        "loser (now responder) emits a rekey msg2"
    );
}

// ===========================================================================
// Rekey abandon (the tick-loop budget path). Not a `handle_msg1` branch, but it
// reuses this module's rekey arming and establish helpers, so it lives here.
// ===========================================================================

/// A rekey cycle abandoned at its attempt deadline must return its session
/// index to the allocator and clear its dispatch registration, leaving the
/// live session untouched.
///
/// With `handshake_max_resends = 0` the msg1 is never resent and the attempt
/// ends one tick after its first copy.
#[tokio::test]
async fn abandoned_rekey_frees_its_index_and_clears_both_registries() {
    let mut config = Config::new();
    config.node.rate_limit.handshake_max_resends = 0;
    let mut node = make_node_with(config);
    let transport_id = TransportId::new(1);
    let (peer_sock, peer_addr) = register_udp_with_peer_socket(&mut node, transport_id).await;

    let sender = Identity::generate();
    let sender_addr = establish_active_peer_via_msg1(
        &mut node,
        &sender,
        [9u8; 8],
        transport_id,
        &peer_addr,
        &peer_sock,
        1000,
    )
    .await;

    let session_index = node
        .get_peer(&sender_addr)
        .expect("peer established")
        .our_index()
        .expect("the established peer holds a session index");
    let rekey_index = arm_local_rekey(&mut node, &sender, &sender_addr, transport_id).await;
    let allocated_before = node.peers.indices().count();

    // Controls: without these the assertions after the abandon could pass
    // against state that was never set up.
    assert!(
        node.peers.indices().is_allocated(rekey_index),
        "control: the armed rekey holds an index"
    );
    assert!(
        node.peers.by_index().contains_key(&rekey_index.as_u32()),
        "control: the rekey index is registered for dispatch"
    );

    // The rekey msg2 never arrives; the first poll past the deadline ends
    // the attempt.
    crate::time::advance(Duration::from_millis(1_100));
    node.poll_link_rekeys().await;

    let p = node.get_peer(&sender_addr).expect("peer still present");
    assert!(
        !p.rekey_in_progress(),
        "control: the abandon actually fired"
    );
    assert!(p.rekey_our_index().is_none());

    assert!(
        !node.peers.indices().is_allocated(rekey_index),
        "the abandoned cycle must return its index"
    );
    assert_eq!(
        node.peers.indices().count(),
        allocated_before - 1,
        "and must free exactly one"
    );
    assert!(
        !node.peers.by_index().contains_key(&rekey_index.as_u32()),
        "the abandoned cycle must clear its dispatch registration"
    );

    // The limb that catches a fix binding the wrong index: the live session is
    // untouched.
    assert_eq!(node.peer_count(), 1, "the session survives");
    assert!(
        node.peers.indices().is_allocated(session_index),
        "the established session's own index must not be freed"
    );
    assert!(
        node.peers.by_index().contains_key(&session_index.as_u32()),
        "the established session stays registered for dispatch"
    );
}
