//! What each packet of a session costs and leaves behind: how much a data
//! message allocates on its way out, from the hold too, and in, that a frame's
//! keys are moved to before what it carries is delivered, that what a session
//! sends of itself shows its size as its data does, which flags the link's frame
//! has around data that a worker seals, and which counters are spent, and recorded
//! as sent on nothing, when a message cannot leave.

use super::connected_udp::peer_behind_the_encrypt_workers;
use super::paths::loopback;
use super::session::{
    drop_queued, establish_pair_session, make_noise_session, make_test_node_udp, rekey_pair,
    start_rekey,
};
use super::spanning_tree::*;
use super::*;
use crate::ipv6tun::link::PeerKey;
use crate::native::registry::FlowKey;
use crate::node::session::effect::WarmupFor;
use crate::node::session::{SessionEntry, session_at};
use crate::node::unsent::Unsent;
use crate::proto::fmp::wire::{CommonPrefix, FLAG_KEY_EPOCH, PHASE_ESTABLISHED};
use crate::proto::fsp::SessionMessageType;
use crate::proto::fsp::wire::{FSP_PORT_IPV6_SHIM, build_fsp_encrypted, build_fsp_header};
use crate::testutil::{allocations, capture_logs_acting};
use std::sync::{Arc, Mutex};

/// Packets counted for one figure. The first carry coordinates or fill a cache,
/// and a channel takes a block now and then, so the figure is what the packet in
/// the middle takes.
const PACKETS: usize = 65;

/// What the packet in the middle of `each` allocated.
fn usual(mut each: Vec<u64>) -> u64 {
    assert_eq!(each.len(), PACKETS, "precondition");
    each.sort_unstable();
    each[PACKETS / 2]
}

/// Two linked nodes with a session from nodes[0], over UDP and with an encrypt
/// worker there if `worker`.
async fn pair(worker: bool) -> Vec<TestNode> {
    let mut nodes = Vec::new();
    for _ in 0..2 {
        nodes.push(if worker {
            make_test_node_udp(1472).await
        } else {
            make_test_node().await
        });
    }
    initiate_handshake(&mut nodes, 0, 1).await;
    drain_all_packets(&mut nodes, false).await;
    populate_all_coord_caches(&mut nodes);
    establish_pair_session(&mut nodes).await;
    drain_all_packets(&mut nodes, false).await;
    if worker {
        assert!(nodes[0].node.start_encrypt_workers(1).up);
    }
    nodes
}

/// What a datagram of a native application's allocates in nodes[0] on its way
/// out, beside the datagram itself.
async fn native_send(nodes: &mut [TestNode]) -> u64 {
    let key = nodes[1].node.identity().pubkey();
    let flow = FlowKey {
        peer: *nodes[1].node.node_addr(),
        remote: 7,
        local: 9,
    };
    let mut each = Vec::with_capacity(PACKETS);
    for _ in 0..PACKETS {
        let payload = vec![0xa5; 64];
        let before = allocations();
        nodes[0]
            .node
            .handle_native_outbound(flow, key, payload)
            .await;
        each.push(allocations() - before);
    }
    let sent = nodes[0].node.metrics().native.sent_datagrams.get();
    assert_eq!(sent, PACKETS as u64, "precondition: all were sent");
    usual(each)
}

/// The body with its ports, the plaintext and the wire buffer, and nothing for
/// having come in by the native door. The worker's own are on its thread.
#[tokio::test]
async fn a_datagram_a_worker_seals_allocates_three_times_on_the_loop() {
    let mut nodes = pair(true).await;
    let before = nodes[0].node.frames_to_encrypt();
    let sent = native_send(&mut nodes).await;
    assert_eq!(
        nodes[0].node.frames_to_encrypt() - before,
        PACKETS as u64,
        "precondition: the worker took them all"
    );
    assert_eq!(sent, 3, "defect: a datagram allocates more or less");
    cleanup_nodes(&mut nodes).await;
}

/// Sealed on the loop, the message and its frame are each written out whole at
/// both layers.
#[tokio::test]
async fn a_datagram_sealed_on_the_loop_allocates_at_most_nine_times() {
    let mut nodes = pair(false).await;
    let sent = native_send(&mut nodes).await;
    assert!((4..=9).contains(&sent), "defect: it allocates {sent} times");
    cleanup_nodes(&mut nodes).await;
}

/// Over a stream link whose send queue is full, nearly every packet of the host's
/// is sent from the hold, and most of those sends are refused. One allocation
/// beside those of the send itself is for reading the packet again, which may be
/// a TCP SYN to clamp.
#[tokio::test]
async fn a_packet_sent_from_the_hold_allocates_once_more_than_its_send_taken_or_refused() {
    let mut nodes = pair(false).await;
    let to = *nodes[1].node.node_addr();
    let peer = PeerKey::from_xonly(&nodes[1].node.identity().pubkey());
    let payload = [0; 64];
    for refused in [false, true] {
        let every = if refused { usize::MAX } else { 0 };
        loopback(&nodes[0], nodes[0].transport_id).set_taking(every);
        let node = &mut nodes[0].node;
        let (mut sends, mut flushes) = (Vec::new(), Vec::new());
        for _ in 0..PACKETS {
            let before = allocations();
            let sent = node.send_shim(&to, &payload).await;
            sends.push(allocations() - before);
            assert_eq!(sent.is_err(), refused, "precondition");
        }
        for _ in 0..PACKETS {
            let _ = node.tun_hold.forget(&to);
            node.test_hold(to, peer, payload.to_vec());
            let before = allocations();
            node.flush_pending_packets(&to).await;
            flushes.push(allocations() - before);
            assert_eq!(node.tun_hold.holds(&to), refused, "precondition");
        }
        let (send, flush) = (usual(sends), usual(flushes));
        assert_eq!(flush, send + 1, "defect: refused {refused}");
        drop_queued(&mut nodes[1]);
    }
    cleanup_nodes(&mut nodes).await;
}

/// The frame that its session opens in place, and the packet for the host. What
/// the link makes of a frame before that is not the session's, and a debug build
/// adds an audit there.
#[tokio::test]
async fn a_datagram_received_on_a_session_allocates_twice() {
    let mut nodes = pair(false).await;
    let [a, b] = [0, 1].map(|i| *nodes[i].node.node_addr());
    let ports = [FSP_PORT_IPV6_SHIM.to_le_bytes(); 2].concat();
    let body = [&ports[..], &[0xa5; 64]].concat();
    let received = |nodes: &[TestNode]| {
        let entry = nodes[1].node.get_session(&a).expect("the session");
        entry.traffic_counters().1
    };
    let arrived = received(&nodes);
    let mut each = Vec::with_capacity(PACKETS);
    for _ in 0..PACKETS {
        let entry = nodes[0].node.sessions.get_mut(&b).expect("the session");
        let of = SessionMessageType::DataPacket.to_byte();
        let sealed = entry.seal_frame(Node::session_now(), 0, of, &body);
        let sealed = sealed.expect("the message is sealed");
        let frame = build_fsp_encrypted(&sealed.header, &sealed.ciphertext);
        let node = &mut nodes[1].node;
        let before = allocations();
        node.handle_session_payload(&a, &a, &frame, 1280, false)
            .await;
        each.push(allocations() - before);
    }
    assert_eq!(
        received(&nodes) - arrived,
        PACKETS as u64,
        "precondition: all were taken"
    );
    assert_eq!(usual(each), 2, "defect: it allocates more or less");
    cleanup_nodes(&mut nodes).await;
}

/// Anyone can send a frame that names no session, so one costs no copy of what
/// it carries.
#[tokio::test]
async fn a_frame_for_an_unknown_session_is_not_copied() {
    let mut node = make_node();
    let (src, link_peer) = (make_node_addr(0xAA), make_node_addr(0xFE));
    let header = build_fsp_header(5, 0, 1184);
    let frame = build_fsp_encrypted(&header, &[0xa5; 1200]);
    let before = allocations();
    node.handle_session_payload(&src, &link_peer, &frame, 1280, false)
        .await;
    let made = allocations() - before;
    assert_eq!(
        node.sessions.stats().unknown_session,
        1,
        "precondition: it was refused for that"
    );
    assert_eq!(made, 0, "defect: it allocates");

    let before = allocations();
    std::hint::black_box(frame.to_vec());
    assert_eq!(allocations() - before, 1, "control: a copy is counted");
}

/// A transit that refuses one of these for its size says so as it does of data,
/// and is believed by the largest frame that went out.
#[tokio::test]
async fn a_message_the_session_sends_of_its_own_accord_is_evidence_of_its_size() {
    let mut nodes = pair(false).await;
    let b = *nodes[1].node.node_addr();
    let entry = nodes[0].node.get_session_mut(&b).expect("the session");
    entry.clear_sent_wire_len();
    nodes[0].node.send_warmup(b, WarmupFor::Data).await;
    let frame = nodes[1].packet_rx.try_recv().expect("the warmup sent");
    let entry = nodes[0].node.get_session(&b).expect("the session");
    assert_eq!(
        usize::from(entry.max_sent_wire_len()),
        frame.data.len(),
        "defect: what is known of the largest frame"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The frame that shows the peer moved to new keys moves this node too, and
/// that comes before anything it carries is handed on.
#[tokio::test]
async fn a_frame_that_moves_the_session_to_new_keys_does_so_before_it_is_delivered() {
    let mut nodes = rekey_pair([true, false], None).await;
    let [a, b] = [0, 1].map(|i| *nodes[i].node.node_addr());
    start_rekey(&mut nodes, 0).await;
    for at in [1, 0, 1] {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes[at..=at]).await;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        drop_queued(&mut nodes[0]) > 0,
        "precondition: the prompt is lost"
    );
    let waits = |nodes: &[TestNode]| {
        let entry = nodes[0].node.get_session(&b).expect("the session");
        entry.pending_new_session().is_some()
    };
    assert!(waits(&nodes), "precondition: node 0 waits for its peer");

    let metrics = nodes[0].node.metrics.clone();
    let arrived = move || {
        let native = &metrics.native;
        native.received_datagrams.get() + native.drop_no_port.get()
    };
    let (before, at_line) = (arrived(), Arc::new(Mutex::new(None)));
    let sent = nodes[1].node.send_session_data(&a, 7, 9, b"under the new");
    sent.await.expect("send session data");
    let moved = "FSP rekey cutover complete (initiator), new session keys current";
    let (_, guard) = {
        let (arrived, at_line) = (arrived.clone(), at_line.clone());
        capture_logs_acting(moved, move || {
            *at_line.lock().unwrap() = Some(arrived());
        })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    process_available_packets(&mut nodes[0..=0]).await;
    drop(guard);

    assert!(!waits(&nodes), "precondition: the frame moved node 0");
    assert_eq!(arrived(), before + 1, "precondition: it was delivered");
    assert_eq!(
        *at_line.lock().unwrap(),
        Some(before),
        "defect: it was delivered before the line"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The flags are set where the frame is laid out for the worker, and not where the
/// link's other frames get theirs. The key-epoch bit is the link's own, whichever
/// it is, and session data sets no other.
#[tokio::test]
async fn the_link_frame_of_session_data_a_worker_seals_has_the_links_key_epoch_and_no_other_flag() {
    let mut nodes = pair(true).await;
    let peer = *nodes[1].node.node_addr();
    for (k, flags) in [(false, 0), (true, FLAG_KEY_EPOCH)] {
        let link = nodes[0].node.get_peer_mut(&peer).expect("the peer");
        link.force_kbit(k);
        let before = nodes[0].node.frames_to_encrypt();
        let sent = nodes[0]
            .node
            .send_session_data(&peer, 7, 9, b"sealed later");
        sent.await.expect("send session data");
        assert_eq!(
            nodes[0].node.frames_to_encrypt() - before,
            1,
            "precondition: the worker took it"
        );
        let frame = tokio::time::timeout(Duration::from_secs(5), nodes[1].packet_rx.recv());
        let frame = frame.await.expect("it arrives in time").expect("a frame");
        let prefix = CommonPrefix::parse(&frame.data).expect("a link frame");
        assert_eq!(prefix.phase, PHASE_ESTABLISHED, "precondition");
        assert_eq!(prefix.flags, flags, "defect: the flags at key epoch {k}");
    }
    cleanup_nodes(&mut nodes).await;
}

/// What sending session data to the peer of a node with an encrypt worker came
/// to, once `spoil` has been done to that node.
struct Tried {
    /// What the caller was told.
    sent: Result<(), NodeError>,
    /// The session counter before it, and after.
    counters: [u64; 2],
    /// The session counters recorded as used for a message that never left.
    unsent: Vec<u64>,
}

async fn try_after(spoil: impl FnOnce(&mut Node, &NodeAddr)) -> Tried {
    let (mut node, peer, ..) = peer_behind_the_encrypt_workers().await;
    let session = make_noise_session(node.identity(), &Identity::generate());
    let entry = SessionEntry::keyed(peer, session, session_at(1_000), true);
    node.sessions.insert(peer, entry);
    spoil(&mut node, &peer);
    let counter = |node: &Node| node.get_session(&peer).expect("the session").send_counter();
    let before = counter(&node);
    let sent = node.send_session_data(&peer, 0, 0, b"does not leave").await;
    let unsent = node.runtime.unsent.take().into_iter();
    let unsent = unsent.filter_map(|unsent| match unsent {
        Unsent::Session { counter, .. } => Some(counter),
        Unsent::Link { .. } => None,
    });
    let tried = Tried {
        sent,
        counters: [before, counter(&node)],
        unsent: unsent.collect(),
    };
    for (_, transport) in node.runtime.transports.iter_mut() {
        transport.stop().await.ok();
    }
    tried
}

/// With no address for the next hop the worker is given nothing, and the send
/// on the loop that follows fails too: that one spends the counter.
#[tokio::test]
async fn a_worker_send_whose_next_hop_has_no_address_spends_no_session_counter() {
    let tried = try_after(|node, peer| {
        let id = TransportId::new(1);
        let Some(TransportHandle::Udp(udp)) = node.runtime.transports.get_mut(&id) else {
            panic!("precondition: the transport is UDP");
        };
        udp.hook_resolver(super::udp_dns::resolver(None, Err("no such name".into())));
        let addr = TransportAddr::from_string("peer.invalid:7000");
        node.get_peer_mut(peer).unwrap().set_current_addr(id, addr);
    })
    .await;
    assert!(tried.sent.is_err(), "precondition: it cannot be sent");
    let [before, after] = tried.counters;
    assert_eq!(after - before, 1, "defect: counters spent");
    assert_eq!(tried.unsent, [before], "defect: counters recorded unsent");
}

/// The session's counter is taken before the link's. When the link then has
/// none, the first is used for nothing, and the peer's report of it is no loss.
#[tokio::test]
async fn a_message_whose_link_cannot_seal_it_records_its_session_counter_unsent() {
    let tried = try_after(|node, peer| {
        node.get_peer_mut(peer).unwrap().spend_counters();
    })
    .await;
    let error = tried.sent.expect_err("precondition: it cannot be sent");
    let why = "counter reservation failed";
    assert!(
        error.to_string().contains(why) && !error.to_string().contains("session counter"),
        "precondition: the link refused it: {error}"
    );
    let [before, after] = tried.counters;
    assert_eq!(after - before, 1, "precondition: a counter was taken");
    assert_eq!(tried.unsent, [before], "defect: it reads as loss");
}

/// A worker's send words the session's refusal in its own way, by which a
/// reader tells which of the two counters is spent.
#[tokio::test]
async fn a_worker_send_on_a_session_with_no_counter_left_says_that_it_is_the_sessions() {
    let tried = try_after(|node, peer| {
        node.get_session_mut(peer).unwrap().spend_counters();
    })
    .await;
    let error = tried.sent.expect_err("precondition: it cannot be sent");
    let why = "session counter reservation failed: ";
    assert!(
        error.to_string().contains(why),
        "defect: the words of the refusal: {error}"
    );
    let [before, after] = tried.counters;
    assert_eq!(after, before, "defect: a counter is spent");
    assert!(
        tried.unsent.is_empty(),
        "defect: one is recorded that was not used"
    );
}
