//! A flush of the native datagrams held for a destination, when one of its
//! sends fails.
//!
//! The first send that fails ends the flush and what is behind it is dropped,
//! whatever the failure changed: what went before it is sent and counted, and
//! nothing stays held. A flush whose event is dropped while a send is out is no
//! failure: what is behind that send stays held. The last is asked of a flush of
//! the IPv6 adapter's packets here too, where all of them stay.

use super::connected_udp::promoted_peer_with_the_far_side_session;
use super::held_tun::{held_payloads, session_on_a_failing_path};
use super::paths::{active_of, t2};
use super::session::{make_warmup_pair, pump_until_quiet, session_with_its_route_lost};
use super::spanning_tree::{TestNode, cleanup_nodes, plug, unplug};
use super::udp_dns::{empty, peer, recv, resolver, stop_all};
use super::*;
use crate::config::UdpConfig;
use crate::ipv6tun::link::any_key;
use crate::native::registry::FlowKey;
use crate::node::session::{SessionEntry, session_at};
use crate::testutil::{allocations, capture_logs_acting, capture_logs_scoped};
use crate::transport::udp::UdpTransport;
use std::task::{Context, Waker};
use tokio::sync::Notify;

const OVERSIZE: &str = "Native API datagram exceeds the payload limit to its destination, dropping";
const UNSENT: &str = "Failed to send a queued native datagram";

/// Hold a native datagram of each of `sizes` for `dest`, in order.
fn hold(node: &mut Node, dest: NodeAddr, sizes: &[usize]) {
    for len in sizes {
        node.queue_pending_native_for_test(dest, vec![5; *len]);
    }
}

/// Native datagrams sent, their bytes, and datagrams dropped for their size.
fn counted(tn: &TestNode) -> [u64; 3] {
    let native = &tn.node.metrics().native;
    [
        native.sent_datagrams.get(),
        native.sent_bytes.get(),
        native.drop_oversize.get(),
    ]
}

/// The far end goes between the first datagram and the third: the one over the
/// limit between them logs a line, and is not sent. The fourth would fit.
#[tokio::test]
async fn a_native_flush_whose_send_fails_in_the_middle_sends_what_is_before_it_and_drops_the_rest()
{
    let mut nodes = make_warmup_pair(0).await;
    let [a, b] = [0, 1].map(|i| *nodes[i].node.node_addr());
    let far = nodes[1].addr.clone();
    nodes[0]
        .node
        .sessions
        .get_mut(&b)
        .and_then(|entry| entry.mmp_mut())
        .expect("the session keeps measurements")
        .path_mtu
        .seed_source_mtu(1200);
    let received = |nodes: &[TestNode]| {
        let entry = nodes[1].node.get_session(&a).expect("B's session");
        entry.traffic_counters().1
    };
    let (before, arrived) = (counted(&nodes[0]), received(&nodes));
    hold(&mut nodes[0].node, b, &[10, 1150, 20, 30]);

    let taken = std::sync::Arc::new(std::sync::Mutex::new(None));
    let (logs, guard) = {
        let (far, taken) = (far.clone(), taken.clone());
        capture_logs_acting(OVERSIZE, move || {
            *taken.lock().unwrap() = Some(unplug(&far));
        })
    };
    nodes[0].node.flush_pending_native(&b).await;
    drop(guard);

    let messages: Vec<_> = logs.records().into_iter().map(|(_, _, m)| m).collect();
    let after = counted(&nodes[0]);
    assert_eq!(
        messages,
        [OVERSIZE, UNSENT],
        "defect: one send fails, and none is tried after it"
    );
    assert_eq!(
        [0, 1, 2].map(|i| after[i] - before[i]),
        [1, 10, 1],
        "defect: one datagram of 10 bytes sent, and one over the limit"
    );
    assert_eq!(
        nodes[0].node.pending_native_datagrams(),
        0,
        "defect: nothing stays held"
    );

    let inbox = taken.lock().unwrap().take();
    plug(&far, inbox.expect("the far end went off the wire"));
    nodes[0].node.flush_pending_native(&b).await;
    pump_until_quiet(&mut nodes).await;
    assert_eq!(
        received(&nodes) - arrived,
        1,
        "defect: only what was before the failure arrives"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The failure moves the link to its other path, so each datagram behind the
/// one that failed could be sent, and none is.
#[tokio::test]
async fn a_native_flush_whose_failed_send_moves_the_link_still_drops_the_rest() {
    let (mut nodes, b) = session_on_a_failing_path().await;
    let before = counted(&nodes[0]);
    hold(&mut nodes[0].node, b, &[10, 20, 30]);

    let (logs, guard) = capture_logs_scoped();
    nodes[0].node.flush_pending_native(&b).await;
    drop(guard);

    assert_eq!(
        active_of(&nodes[0], &b).0,
        t2(),
        "precondition: the failure moved the link"
    );
    assert_eq!(logs.lines_with(UNSENT).len(), 1, "one send failed");
    assert_eq!(
        counted(&nodes[0]),
        before,
        "defect: nothing behind the failure is sent"
    );
    assert_eq!(
        nodes[0].node.pending_native_datagrams(),
        0,
        "defect: nothing stays held"
    );

    // The other path carries what is held from now on.
    hold(&mut nodes[0].node, b, &[40]);
    nodes[0].node.flush_pending_native(&b).await;
    assert_eq!(
        counted(&nodes[0])[1] - before[1],
        40,
        "control: the path the link moved to sends"
    );
    cleanup_nodes(&mut nodes).await;
}

/// With no next hop left the send fails for want of a route, and the flush
/// still looks for none. A datagram sent at once does.
#[tokio::test]
async fn a_native_flush_that_fails_for_want_of_a_route_starts_no_lookup() {
    let (mut nodes, c) = session_with_its_route_lost(false).await;
    let lookups = |tn: &TestNode| {
        serde_json::to_string(&tn.node.metrics().lookup.snapshot()).expect("counters")
    };
    let before = lookups(&nodes[0]);
    hold(&mut nodes[0].node, c, &[10, 20]);

    let (logs, guard) = capture_logs_scoped();
    nodes[0].node.flush_pending_native(&c).await;
    drop(guard);

    assert_eq!(logs.lines_with(UNSENT).len(), 1, "one send failed");
    assert_eq!(
        (lookups(&nodes[0]), nodes[0].node.lookups.is_pending(&c)),
        (before.clone(), false),
        "defect: the flush starts a lookup"
    );
    assert_eq!(nodes[0].node.pending_native_datagrams(), 0, "none is held");

    let flow = FlowKey {
        peer: c,
        remote: 7000,
        local: 7001,
    };
    let key = nodes[2].node.identity().pubkey();
    nodes[0]
        .node
        .handle_native_outbound(flow, key, vec![5; 30])
        .await;
    assert_ne!(
        lookups(&nodes[0]),
        before,
        "control: a datagram sent at once looks the route up"
    );
    cleanup_nodes(&mut nodes).await;
}

/// A node with an established session to a peer whose address is a name. The
/// first send waits for that address, until the gate is notified. With the
/// socket the peer reads.
async fn send_that_waits() -> (Node, NodeAddr, std::sync::Arc<Notify>, std::net::UdpSocket) {
    let transport = TransportId::new(1);
    let (mut node, dest, _, _) = promoted_peer_with_the_far_side_session(transport);
    let (sock, addr, far) = peer();
    let gate = std::sync::Arc::new(Notify::new());
    let config = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    };
    let (tx, _rx) = packet_channel(64);
    let mut udp = UdpTransport::new(transport, None, config, tx);
    udp.hook_resolver(resolver(Some(gate.clone()), Ok(addr)));
    udp.start_async().await.expect("the transport starts");
    let transports = &mut node.runtime.transports;
    transports.insert(transport, TransportHandle::Udp(udp));
    let name = TransportAddr::from_string(&format!("peer.invalid:{}", addr.port()));
    let link_peer = node.get_peer_mut(&dest).expect("the peer");
    link_peer.set_current_addr(transport, name);
    let session = super::session::make_noise_session(node.identity(), &far);
    let mut entry = SessionEntry::keyed(dest, session, session_at(1_000), true);
    entry.init_mmp(&node.config().node.session_mmp);
    node.sessions.insert(dest, entry);
    (node, dest, gate, sock)
}

/// The event ends while the first send waits. Only the datagram that was out goes
/// with it.
#[tokio::test]
async fn what_is_behind_a_native_send_whose_event_is_dropped_stays_held_for_the_next_flush() {
    let (mut node, dest, gate, sock) = send_that_waits().await;
    hold(&mut node, dest, &[10, 20, 30]);

    let mut flush = Box::pin(node.flush_pending_native(&dest));
    let polled = flush.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    assert!(polled.is_pending(), "precondition: the first send waits");
    drop(flush);
    assert_eq!(
        node.pending_native_datagrams(),
        2,
        "defect: what is behind the send is lost"
    );

    node.flush_pending_native(&dest).await;
    let native = &node.metrics().native;
    assert_eq!(
        (native.sent_datagrams.get(), native.sent_bytes.get()),
        (2, 50),
        "defect: the next flush sends the two that were left, and only them"
    );
    assert_eq!(node.pending_native_datagrams(), 0, "defect: some stay held");
    gate.notify_one();
    let sizes = [recv(&sock).await.0.len(), recv(&sock).await.0.len()];
    assert_eq!(sizes[1] - sizes[0], 10, "defect: not in the order held");
    assert!(empty(&sock), "defect: the dropped send went out too");
    stop_all(&mut node).await;
}

/// The event ends while a send waits for the address of the peer's name. The
/// packet that was out is sent again too, as nobody can say how far it went.
#[tokio::test]
async fn packets_whose_flush_is_dropped_at_a_send_all_stay_held_and_go_with_the_next_one() {
    let (mut node, dest, gate, sock) = send_that_waits().await;
    for len in [10, 20, 30] {
        node.test_hold(dest, any_key(), vec![5; len]);
    }
    let before = held_payloads(&node, &dest);

    let mut flush = Box::pin(node.flush_pending_packets(&dest));
    let polled = flush.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    assert!(polled.is_pending(), "precondition: the first send waits");
    drop(flush);
    assert_eq!(
        held_payloads(&node, &dest),
        before,
        "defect: the packet that was out is lost, or what is behind it"
    );

    node.flush_pending_packets(&dest).await;
    assert!(!node.tun_hold.holds(&dest), "defect: some stay held");
    gate.notify_one();
    let mut sizes = Vec::new();
    for _ in 0..3 {
        sizes.push(recv(&sock).await.0.len());
    }
    let more = sizes.windows(2).map(|two| two[1] - two[0]);
    assert_eq!(more.collect::<Vec<_>>(), [10, 10], "defect: not in order");
    assert!(empty(&sock), "defect: the dropped send went out too");
    stop_all(&mut node).await;
}

/// Both flushes run on every frame a session receives, nearly always with
/// nothing held.
#[tokio::test]
async fn a_flush_with_nothing_held_allocates_nothing() {
    let (mut node, dest) = (make_node(), make_node_addr(1));
    let before = allocations();
    node.flush_pending_packets(&dest).await;
    node.flush_pending_native(&dest).await;
    assert_eq!(allocations() - before, 0, "defect: an idle flush allocates");

    hold(&mut node, dest, &[10]);
    let before = allocations();
    node.flush_pending_native(&dest).await;
    assert!(allocations() > before, "control: a flush allocates");
}
