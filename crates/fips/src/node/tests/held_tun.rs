//! Host packets the node holds rather than sends: a packet whose send fails
//! on an established session, and the packets held behind a session that are
//! released when it establishes.
//!
//! A packet whose send fails because its session lost its route is held
//! behind the lookup that failure starts, as a packet to a destination with
//! no session is held behind discovery. It is sent once the lookup restores
//! the route, and answered with Destination Unreachable only when the lookup
//! fails or no lookup can run. A held packet the path cannot carry at its
//! release, and which cannot be split for it, is answered with Packet Too Big
//! rather than sent whole for a transit to drop. One whose session goes idle
//! is dropped with it and not answered.

use super::discovery::{
    assert_no_route, drain_tun, insert_filter_peer, install_tun_channel, leave_hold, tun_packet,
};
use super::host_link::{install_established, install_initiating};
use super::paths::{active_of, exchange, loopback, two_transports};
use super::session::{
    build_ipv6_packet, build_tcp_syn, establish_pair_session, pump_until_quiet,
    session_with_its_route_lost, tcp_mss_of,
};
use super::spanning_tree::{
    TestNode, cleanup_nodes, plug, populate_all_coord_caches, process_available_packets,
    run_tree_test, run_tree_test_with_mtus, unplug,
};
use super::*;
use crate::ipv6tun::icmp::build_packet_too_big;
use crate::ipv6tun::link::PeerKey;
use crate::proto::lookup::PendingLookup;
use crate::testutil::{capture_logs_acting, capture_logs_scoped};
use crate::time::HostClock;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Whether `packet` is an ICMPv6 Destination Unreachable.
fn is_unreachable(packet: &[u8]) -> bool {
    packet.len() >= 48 && packet[6] == 58 && packet[40] == 1
}

/// The packets held for `dest`.
fn held(node: &Node, dest: &NodeAddr) -> usize {
    node.pending_tun_packets.get(dest).map_or(0, |q| q.len())
}

/// Run the pending lookup for `dest` to its final timeout, as though it had
/// been sent at time 0.
async fn time_out_lookup(node: &mut Node, dest: &NodeAddr) {
    assert!(
        node.lookups.in_flight().contains_key(dest),
        "precondition: a lookup is pending for the destination"
    );
    node.lookups
        .in_flight_mut()
        .insert(*dest, PendingLookup::new(crate::time::at::<HostClock>(0)));
    let mut at = 100;
    for rung in node.config().node.lookup.attempt_timeouts_secs.clone() {
        at += rung * 1000;
        node.check_pending_lookups(crate::time::at::<HostClock>(at))
            .await;
    }
    assert!(
        !node.lookups.in_flight().contains_key(dest),
        "precondition: the lookup timed out"
    );
}

/// A single node with an established session to a fresh destination it has
/// no route to, outside the routing hold, and one tree peer whose filter
/// holds the destination when `reachable`, so a lookup for it is sent; with
/// no such filter the lookup is refused at once as a bloom miss.
fn routeless_session(reachable: bool) -> (Node, std::sync::mpsc::Receiver<Vec<u8>>, NodeAddr) {
    let mut node = make_node();
    let rx = install_tun_channel(&mut node);
    let remote = Identity::generate();
    let dest = *remote.node_addr();
    node.register_identity(dest, remote.pubkey_full());
    let reaches: &[NodeAddr] = if reachable { &[dest] } else { &[] };
    insert_filter_peer(&mut node, reaches, reachable);
    install_established(&mut node, &remote);
    leave_hold(&mut node);
    assert!(
        node.find_next_hop(&dest).is_none(),
        "precondition: no next hop, so a send on the session fails"
    );
    (node, rx, dest)
}

#[tokio::test]
async fn a_packet_sent_on_a_session_that_lost_its_route_is_delivered_once_the_lookup_restores_it() {
    let (mut nodes, node2_addr) = session_with_its_route_lost(false).await;
    let node0_addr = *nodes[0].node.node_addr();
    let a_tun = install_tun_channel(&mut nodes[0].node);
    let (_c_outbound, c_tun) = nodes[2].node.enable_app_owned_tun();
    let src = fips_core::identity::Ipv6Address::from_node_addr(&node0_addr);
    let dst = fips_core::identity::Ipv6Address::from_node_addr(&node2_addr);
    let first = build_ipv6_packet(&src, &dst, b"first, while the route is lost");
    let second = build_ipv6_packet(&src, &dst, b"second, while the route is lost");

    nodes[0].node.handle_tun_outbound(first.clone()).await;
    nodes[0].node.handle_tun_outbound(second.clone()).await;
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }

    assert!(
        nodes[0].node.find_next_hop(&node2_addr).is_some(),
        "control: the relookup restored a route to C"
    );
    let delivered: Vec<Vec<u8>> = std::iter::from_fn(|| c_tun.try_recv().ok()).collect();
    let answered = drain_tun(&a_tun);
    eprintln!(
        "held-tun end-to-end: delivered {} of 2 in order {}, answered at A {}",
        delivered
            .iter()
            .filter(|p| **p == first || **p == second)
            .count(),
        delivered == vec![first.clone(), second.clone()],
        answered.len()
    );
    assert_eq!(
        delivered,
        vec![first, second],
        "both packets reach C, in the order the host sent them"
    );
    assert!(answered.is_empty(), "nothing is answered at A");
    assert_eq!(held(&nodes[0].node, &node2_addr), 0, "nothing is left held");

    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_packet_whose_send_fails_on_an_established_session_is_held_behind_the_lookup_and_answered_once_when_it_times_out()
 {
    let (mut node, rx, dest) = routeless_session(true);
    let initiated = node.metrics().lookup.req_initiated.get();

    node.handle_tun_outbound(tun_packet(&node, &dest)).await;

    assert_eq!(
        node.metrics().lookup.req_initiated.get(),
        initiated + 1,
        "control: the established arm's send failed and its relookup sent a lookup"
    );
    let early = drain_tun(&rx);
    eprintln!(
        "held-tun established arm: held {}, answered {}",
        held(&node, &dest),
        early.len()
    );
    assert_eq!(
        held(&node, &dest),
        1,
        "the packet is held behind the lookup"
    );
    assert!(
        early.is_empty(),
        "nothing is answered while the lookup runs"
    );

    time_out_lookup(&mut node, &dest).await;

    let answers = drain_tun(&rx);
    assert_eq!(answers.len(), 1, "one answer once the lookup fails");
    assert_no_route(&answers[0]);
    assert_eq!(held(&node, &dest), 0);
}

#[tokio::test]
async fn a_packet_whose_send_fails_on_an_established_session_with_no_lookup_possible_is_answered_at_once()
 {
    let (mut node, rx, dest) = routeless_session(false);
    let misses = node.metrics().lookup.req_bloom_miss.get();

    node.handle_tun_outbound(tun_packet(&node, &dest)).await;

    assert_eq!(
        node.metrics().lookup.req_bloom_miss.get(),
        misses + 1,
        "control: the relookup was refused as a bloom miss"
    );
    let answers = drain_tun(&rx);
    eprintln!(
        "held-tun no lookup: answered {}, unreachable {}, held {}",
        answers.len(),
        answers.iter().filter(|a| is_unreachable(a)).count(),
        held(&node, &dest)
    );
    assert_eq!(answers.len(), 1, "the packet is answered at once");
    assert_no_route(&answers[0]);
    assert_eq!(held(&node, &dest), 0, "and not held");
}

#[tokio::test]
async fn packets_held_behind_a_session_whose_flush_fails_stay_held_in_order_and_are_answered_when_the_lookup_times_out()
 {
    let mut node = make_node();
    let rx = install_tun_channel(&mut node);
    let remote = Identity::generate();
    let dest = *remote.node_addr();
    node.register_identity(dest, remote.pubkey_full());
    insert_filter_peer(&mut node, &[dest], true);
    install_initiating(&mut node, &remote);
    leave_hold(&mut node);
    let packets: Vec<Vec<u8>> = (0..3u8)
        .map(|i| {
            let mut p = tun_packet(&node, &dest);
            p.push(i);
            p[5] = 1;
            p
        })
        .collect();
    for p in &packets {
        node.handle_tun_outbound(p.clone()).await;
    }
    assert_eq!(held(&node, &dest), 3, "precondition: three packets held");
    assert!(drain_tun(&rx).is_empty(), "precondition: none answered yet");

    // The session reaches Established, as the ack or msg3 handler leaves it,
    // and the handler flushes; there is no next hop, so the first send fails.
    install_established(&mut node, &remote);
    assert!(
        node.find_next_hop(&dest).is_none(),
        "precondition: no route"
    );
    node.lookups.in_flight_mut().remove(&dest);
    let initiated = node.metrics().lookup.req_initiated.get();
    node.flush_pending_packets(&dest).await;

    let early = drain_tun(&rx);
    eprintln!(
        "held-tun flush: held {}, answered {}",
        held(&node, &dest),
        early.len()
    );
    assert_eq!(
        node.metrics().lookup.req_initiated.get(),
        initiated + 1,
        "the failed flush looks the route up again"
    );
    assert_eq!(held(&node, &dest), 3, "every packet stays held");
    assert!(
        early.is_empty(),
        "nothing is answered while the lookup runs"
    );

    time_out_lookup(&mut node, &dest).await;

    let answers = drain_tun(&rx);
    assert_eq!(answers.len(), 3, "one answer per held packet");
    for answer in &answers {
        assert_no_route(answer);
    }
    let quoted: Vec<u8> = answers.iter().map(|a| *a.last().unwrap()).collect();
    assert_eq!(
        quoted,
        vec![0, 1, 2],
        "answered in the order the host sent them"
    );
    assert_eq!(held(&node, &dest), 0);
}

/// A-B over 1500-byte links with an established A-to-B session whose path
/// MTU A has learned as `path_mtu`, a packet of each of `lens` bytes from A's
/// host held for B, and the flush that releases them. Returns the packets,
/// what A's host was answered and what B's host received.
async fn release_over_path<const N: usize>(
    path_mtu: u16,
    lens: [usize; N],
) -> ([Vec<u8>; N], Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut nodes = run_tree_test_with_mtus(&[1500, 1500], &[(0, 1)]).await;
    let b_addr = *nodes[1].node.node_addr();
    let b_pubkey = nodes[1].node.identity().pubkey_full();
    nodes[0]
        .node
        .initiate_session(b_addr, b_pubkey)
        .await
        .unwrap();
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }
    assert!(
        nodes[0]
            .node
            .get_session(&b_addr)
            .is_some_and(|s| s.is_established()),
        "precondition: session established"
    );
    nodes[0]
        .node
        .sessions
        .get_mut(&b_addr)
        .unwrap()
        .mmp_mut()
        .unwrap()
        .path_mtu
        .seed_source_mtu(path_mtu);

    let a_tun = install_tun_channel(&mut nodes[0].node);
    let (_b_outbound, b_tun) = nodes[1].node.enable_app_owned_tun();
    let src = fips_core::identity::Ipv6Address::from_node_addr(nodes[0].node.node_addr());
    let dst = fips_core::identity::Ipv6Address::from_node_addr(&b_addr);
    let packets = lens.map(|len| {
        let mut packet = build_ipv6_packet(&src, &dst, &vec![0x5a; len - 48]);
        // A UDP header, so the packet is one the node may split.
        packet[6] = 17;
        packet
    });
    let key = PeerKey::from_xonly(&nodes[1].node.identity().pubkey());
    for packet in &packets {
        nodes[0].node.test_hold(b_addr, key, packet.clone());
    }
    nodes[0].node.flush_pending_packets(&b_addr).await;
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }
    let answered = drain_tun(&a_tun);
    let delivered: Vec<Vec<u8>> = std::iter::from_fn(|| b_tun.try_recv().ok()).collect();
    cleanup_nodes(&mut nodes).await;
    (packets, answered, delivered)
}

#[tokio::test]
async fn a_held_packet_that_cannot_be_split_for_the_path_at_its_release_is_answered_once_with_packet_too_big()
 {
    // Held at the IPv6 minimum, which the node splits for a path down to
    // its fragmentation floor; released over a path below that floor.
    let path_mtu = 240;
    let ([packet], answered, delivered) = release_over_path(path_mtu, [1280]).await;
    let limit = crate::node::path_mtu::payload_limit(path_mtu);
    let report = u32::from(crate::ipv6tun::mtu::ipv6_mtu(limit));
    let dest_ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap());
    eprintln!(
        "held-tun unsplittable: answered {}, delivered whole {}",
        answered.len(),
        delivered.iter().filter(|p| **p == packet).count()
    );
    assert!(
        delivered.is_empty(),
        "nothing is sent for the path to drop, but {} packets reached B",
        delivered.len()
    );
    assert_eq!(
        answered,
        vec![build_packet_too_big(&packet, report, dest_ip).unwrap()],
        "one Packet Too Big at the path's limit"
    );
}

#[tokio::test]
async fn a_held_packet_over_the_ipv6_minimum_and_over_the_path_at_its_release_is_answered_once_with_packet_too_big()
 {
    // Fits the node-wide limit when held, so it is held whole; the path the
    // session learned is narrower, and a packet over 1280 bytes is never
    // split.
    let path_mtu = 1200;
    let ([packet], answered, delivered) = release_over_path(path_mtu, [1300]).await;
    let dest_ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap());
    eprintln!(
        "held-tun over minimum: answered {}, delivered whole {}",
        answered.len(),
        delivered.iter().filter(|p| **p == packet).count()
    );
    assert!(
        delivered.is_empty(),
        "nothing is sent for the path to drop, but {} packets reached B",
        delivered.len()
    );
    assert_eq!(
        answered,
        vec![build_packet_too_big(&packet, 1280, dest_ip).unwrap()],
        "one Packet Too Big, reporting the IPv6 minimum the host accepts"
    );
}

/// The host is answered for a packet the path cannot carry, and that is all
/// that becomes of it: it neither ends the flush nor stays held.
#[tokio::test]
async fn a_held_packet_the_path_cannot_carry_is_answered_and_the_one_behind_it_is_sent() {
    let ([_, small], answered, delivered) = release_over_path(1200, [1300, 100]).await;
    assert_eq!(answered.len(), 1, "defect: the first is answered once");
    assert_eq!(answered[0][40], 2, "it is a Packet Too Big");
    assert_eq!(delivered, [small], "defect: the one behind it is sent");
}

/// The packets held for `dest`, as they are held, in order.
fn held_payloads(node: &Node, dest: &NodeAddr) -> Vec<Vec<u8>> {
    let held = node.pending_tun_packets.get(dest);
    let held = held.expect("something is held");
    held.payloads.iter().cloned().collect()
}

/// The far end goes between the first piece of a packet and the second: each
/// piece has no room for the coordinates, so a warmup goes ahead of it and
/// logs a line. The third piece could be sent again and is not, and the next
/// flush starts with the whole packet.
#[tokio::test]
async fn a_held_packet_whose_second_piece_cannot_be_sent_is_held_whole_and_first_and_nothing_follows()
 {
    let mut nodes = run_tree_test_with_mtus(&[700, 700], &[(0, 1)]).await;
    populate_all_coord_caches(&mut nodes);
    establish_pair_session(&mut nodes).await;
    pump_until_quiet(&mut nodes).await;
    let [a, b] = [0, 1].map(|i| *nodes[i].node.node_addr());
    let entry = nodes[0].node.sessions.get_mut(&b).expect("the session");
    entry.set_coords_warmup_remaining(9);
    let _tun = install_tun_channel(&mut nodes[0].node);
    let [src, dst] = [a, b].map(|n| fips_core::identity::Ipv6Address::from_node_addr(&n));
    let mut large = build_ipv6_packet(&src, &dst, &[0x5a; 1232]);
    large[6] = 17;
    let small = build_ipv6_packet(&src, &dst, b"behind it");
    let key = PeerKey::from_xonly(&nodes[1].node.identity().pubkey());
    nodes[0].node.test_hold(b, key, large);
    nodes[0].node.test_hold(b, key, small);
    let before = held_payloads(&nodes[0].node, &b);
    assert_eq!(
        nodes[1].packet_rx.len(),
        0,
        "precondition: B's end is quiet"
    );

    let far = nodes[1].addr.clone();
    let inbox = std::sync::Arc::new(std::sync::Mutex::new(None));
    let warmups = AtomicUsize::new(0);
    let (logs, guard) = {
        let (far, inbox) = (far.clone(), inbox.clone());
        capture_logs_acting("Sent standalone CoordsWarmup", move || {
            if warmups.fetch_add(1, Ordering::Relaxed) == 1 {
                *inbox.lock().unwrap() = Some(unplug(&far));
            }
        })
    };
    nodes[0].node.flush_pending_packets(&b).await;
    drop(guard);

    let failed = logs.lines_with("Failed to send queued TUN packet");
    assert_eq!(failed.len(), 1, "defect: one send fails and ends the flush");
    assert!(
        failed[0].contains("unsent=2"),
        "defect: the packet and the one behind it are left: {}",
        failed[0]
    );
    assert_eq!(
        nodes[1].packet_rx.len(),
        3,
        "precondition: a warmup, the first piece and a warmup went"
    );
    assert_eq!(
        held_payloads(&nodes[0].node, &b),
        before,
        "defect: the packet is held whole again, before the one behind it"
    );

    plug(&far, inbox.lock().unwrap().take().expect("B's end is off"));
    let entry = nodes[0].node.sessions.get_mut(&b).expect("the session");
    entry.set_coords_warmup_remaining(0);
    nodes[0].node.flush_pending_packets(&b).await;
    assert_eq!(
        (nodes[1].packet_rx.len(), held(&nodes[0].node, &b)),
        (3 + 4, 0),
        "defect: every piece goes, the first again, and then the one behind"
    );
    cleanup_nodes(&mut nodes).await;
}

/// What is held again is the packet as it was made ready to be sent.
#[tokio::test]
async fn a_held_syn_that_is_clamped_at_its_release_and_not_sent_is_held_as_clamped() {
    let (mut node, _rx, dest) = routeless_session(true);
    let [src, dst] =
        [*node.node_addr(), dest].map(|n| fips_core::identity::Ipv6Address::from_node_addr(&n));
    node.queue_pending_tun_packet_for_test(dest, build_tcp_syn(&src, &dst, 1440));

    let (logs, guard) = capture_logs_scoped();
    node.flush_pending_packets(&dest).await;
    node.flush_pending_packets(&dest).await;
    drop(guard);

    let failed = logs.lines_with("Failed to send queued TUN packet");
    assert_eq!(failed.len(), 2, "precondition: neither flush could send it");
    let clamped = logs.lines_with("Clamped held TCP SYN again at release");
    assert_eq!(clamped.len(), 1, "defect: the second flush clamps it again");
    let payloads = held_payloads(&node, &dest);
    let rebuilt =
        crate::ipv6tun::ipv6_shim::decompress_ipv6(&payloads[0], *src.as_bytes(), *dst.as_bytes());
    let rebuilt = rebuilt.expect("the packet as it is held");
    assert_eq!(
        (payloads.len(), tcp_mss_of(&rebuilt)),
        (1, 1143),
        "defect: it is held as it was before the clamp"
    );
}

/// A session is there only once its first setup has left. While it cannot
/// leave, each packet asks for a session and a route anew.
#[tokio::test]
async fn each_packet_to_a_destination_whose_first_setup_cannot_be_sent_tries_one_again() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    let [a, b] = [0, 1].map(|i| *nodes[i].node.node_addr());
    let key = nodes[1].node.identity().pubkey_full();
    nodes[0].node.register_identity(b, key);
    let _tun = install_tun_channel(&mut nodes[0].node);
    let [src, dst] = [a, b].map(|n| fips_core::identity::Ipv6Address::from_node_addr(&n));
    let far = nodes[1].addr.clone();
    let inbox = unplug(&far);
    let asked = |tn: &TestNode| {
        let lookup = &tn.node.metrics().lookup;
        lookup.req_initiated.get() + lookup.req_deduplicated.get()
    };
    for n in 1..=2 {
        let before = asked(&nodes[0]);
        let (logs, guard) = capture_logs_scoped();
        let packet = build_ipv6_packet(&src, &dst, &[n]);
        nodes[0].node.handle_tun_outbound(packet).await;
        drop(guard);
        let failed = logs.lines_with("Failed to initiate session, trying discovery");
        assert_eq!(failed.len(), 1, "defect: packet {n} tries no session");
        assert_eq!(
            (nodes[0].node.session_count(), asked(&nodes[0]) - before),
            (0, 1),
            "defect: after packet {n}, a session is left or no route is asked for"
        );
    }
    plug(&far, inbox);
    nodes[0]
        .node
        .handle_tun_outbound(build_ipv6_packet(&src, &dst, &[3]))
        .await;
    assert_eq!(nodes[0].node.session_count(), 1, "control: a setup leaves");
    cleanup_nodes(&mut nodes).await;
}

/// A pair with multipath and an established session, whose link is on the path
/// that no longer reaches B (node 1), beside a working one of MTU 1100. A's
/// (node 0) next send to B fails and moves the link to the other path. With the
/// nodes, B's address.
pub(super) async fn session_on_a_failing_path() -> (Vec<TestNode>, NodeAddr) {
    let (mut nodes, b, _, _) = two_transports(1100).await;
    let key = nodes[1].node.identity().pubkey_full();
    nodes[0].node.register_identity(b, key);
    nodes[0]
        .node
        .initiate_session(b, key)
        .await
        .expect("the setup is sent");
    for _ in 0..4 {
        exchange(&mut nodes).await;
    }
    assert!(
        nodes[0]
            .node
            .get_session(&b)
            .is_some_and(|entry| entry.is_established()),
        "precondition: the session is established"
    );
    let first = nodes[0].transport_id;
    assert_eq!(
        active_of(&nodes[0], &b).0,
        first,
        "precondition: the link is on its first path"
    );
    loopback(&nodes[0], first).set_unreachable(true);
    (nodes, b)
}

/// A session's own failed send reaches the link's path machine before the
/// failure is read: by then the link is on its other path and the session's
/// limit is that path's. The next hop is still there, so nothing is looked up.
#[tokio::test]
async fn a_packet_whose_send_moves_the_link_is_held_after_the_move_and_sent_with_the_next_one() {
    let (mut nodes, b) = session_on_a_failing_path().await;
    let _tun = install_tun_channel(&mut nodes[0].node);
    leave_hold(&mut nodes[0].node);
    let limit = |tn: &TestNode| {
        let entry = tn.node.get_session(&b).expect("the session");
        entry.mmp().expect("measured").path_mtu.current_mtu()
    };
    let lookups = |tn: &TestNode| {
        serde_json::to_string(&tn.node.metrics().lookup.snapshot()).expect("counters")
    };
    let (limited, looked) = (limit(&nodes[0]), lookups(&nodes[0]));
    let packet = tun_packet(&nodes[0].node, &b);

    let (logs, guard) = capture_logs_scoped();
    nodes[0].node.handle_tun_outbound(packet.clone()).await;
    drop(guard);

    let order: Vec<_> = logs
        .records()
        .into_iter()
        .map(|(_, _, message)| message)
        .filter(|m| m == "Path switched" || m == "Failed to send TUN packet via session")
        .collect();
    assert_eq!(
        order,
        ["Path switched", "Failed to send TUN packet via session"],
        "defect: the link moves before the failed send is handled"
    );
    assert_eq!(
        (limited, limit(&nodes[0])),
        (1280, 1100),
        "defect: the session's limit is the other path's"
    );
    assert_eq!(
        lookups(&nodes[0]),
        looked,
        "defect: no lookup starts while the peer is the next hop"
    );
    assert_eq!(held(&nodes[0].node, &b), 1, "defect: the packet is held");

    let sent = |tn: &TestNode| {
        let entry = tn.node.get_session(&b).expect("the session");
        entry.traffic_counters().0
    };
    let before = sent(&nodes[0]);
    nodes[0].node.handle_tun_outbound(packet).await;
    assert_eq!(
        (held(&nodes[0].node, &b), sent(&nodes[0]) - before),
        (0, 2),
        "defect: the next packet sends the held one and itself"
    );
    cleanup_nodes(&mut nodes).await;
}

/// An idle purge drops what is held for the destination and answers none of
/// it. The age of what was held stays until the next tick, which finds it with
/// no queue.
#[tokio::test]
async fn an_idle_purge_drops_held_packets_unanswered_and_their_age_goes_at_the_next_tick() {
    let mut node = make_node();
    let rx = install_tun_channel(&mut node);
    let remote = Identity::generate();
    let dest = *remote.node_addr();
    node.register_identity(dest, remote.pubkey_full());
    install_established(&mut node, &remote);
    for _ in 0..2 {
        let packet = tun_packet(&node, &dest);
        node.test_hold(dest, PeerKey::from_xonly(&remote.pubkey()), packet);
    }
    let now = crate::time::mono_now();
    node.release_stranded_tun_packets(now);
    let since = node.pending_tun_since.get(&dest).map(|stamp| stamp.since);
    assert_eq!(
        (held(&node, &dest), since.is_some()),
        (2, true),
        "precondition: two packets are held, and their age has started"
    );

    let late = crate::node::session::session_after(Node::session_now(), 1_000_000);
    node.purge_idle_sessions(late);

    assert_eq!(
        node.session_count(),
        0,
        "precondition: the session was idle"
    );
    assert_eq!(held(&node, &dest), 0, "nothing is left held");
    assert_eq!(
        drain_tun(&rx).len(),
        0,
        "defect: an idle purge answers nothing"
    );
    assert_eq!(
        node.pending_tun_since.get(&dest).map(|stamp| stamp.since),
        since,
        "defect: the age is left for the next tick"
    );
    node.release_stranded_tun_packets(now);
    assert!(
        node.pending_tun_since.is_empty() && drain_tun(&rx).is_empty(),
        "defect: the tick ends the age, and answers nothing"
    );
}

/// A lookup's answer sends what is held behind it. When that send fails too,
/// the host is answered, and the age ends with what was held: nothing is left
/// for the next tick, and no other lookup starts.
#[tokio::test]
async fn a_packet_whose_send_fails_after_its_lookup_was_answered_is_answered_and_its_age_ends() {
    let (mut node, rx, dest) = routeless_session(true);
    node.handle_tun_outbound(tun_packet(&node, &dest)).await;
    assert_eq!(
        (held(&node, &dest), node.pending_tun_since.len()),
        (1, 1),
        "precondition: the packet is held behind a lookup, with an age"
    );
    assert!(drain_tun(&rx).is_empty(), "precondition: not answered yet");
    node.lookups.in_flight_mut().remove(&dest);
    let initiated = node.metrics().lookup.req_initiated.get();

    node.retry_session_after_discovery(dest).await;

    let answers = drain_tun(&rx);
    assert_eq!(answers.len(), 1, "defect: the packet is answered once");
    assert_no_route(&answers[0]);
    assert_eq!(
        (held(&node, &dest), node.pending_tun_since.len()),
        (0, 0),
        "defect: neither the packet nor its age is left"
    );
    assert_eq!(
        node.metrics().lookup.req_initiated.get(),
        initiated,
        "defect: no other lookup starts"
    );
}
