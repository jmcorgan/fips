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
//! rather than sent whole for a transit to drop.

use super::discovery::{
    assert_no_route, drain_tun, insert_filter_peer, install_tun_channel, leave_hold, tun_packet,
};
use super::host_link::{install_established, install_initiating};
use super::session::{build_ipv6_packet, session_with_its_route_lost};
use super::spanning_tree::{cleanup_nodes, process_available_packets, run_tree_test_with_mtus};
use super::*;
use crate::ipv6tun::icmp::build_packet_too_big;
use crate::ipv6tun::link::PeerKey;
use crate::proto::lookup::PendingLookup;
use crate::time::HostClock;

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
        node.lookup.pending_lookups.contains_key(dest),
        "precondition: a lookup is pending for the destination"
    );
    node.lookup
        .pending_lookups
        .insert(*dest, PendingLookup::new(crate::time::at::<HostClock>(0)));
    let mut at = 100;
    for rung in node.config().node.lookup.attempt_timeouts_secs.clone() {
        at += rung * 1000;
        node.check_pending_lookups(crate::time::at::<HostClock>(at))
            .await;
    }
    assert!(
        !node.lookup.pending_lookups.contains_key(dest),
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
    node.lookup.pending_lookups.remove(&dest);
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
/// MTU A has learned as `path_mtu`, a packet of `len` bytes from A's host
/// held for B, and the flush that releases it. Returns the packet, what A's
/// host was answered and what B's host received.
async fn release_over_path(path_mtu: u16, len: usize) -> (Vec<u8>, Vec<Vec<u8>>, Vec<Vec<u8>>) {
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
    let mut packet = build_ipv6_packet(&src, &dst, &vec![0x5a; len - 48]);
    // A UDP header, so the packet is one the node may split.
    packet[6] = 17;
    let key = PeerKey::from_xonly(&nodes[1].node.identity().pubkey());
    nodes[0].node.test_hold(b_addr, key, packet.clone());
    nodes[0].node.flush_pending_packets(&b_addr).await;
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(&mut nodes).await;
    }
    let answered = drain_tun(&a_tun);
    let delivered: Vec<Vec<u8>> = std::iter::from_fn(|| b_tun.try_recv().ok()).collect();
    cleanup_nodes(&mut nodes).await;
    (packet, answered, delivered)
}

#[tokio::test]
async fn a_held_packet_that_cannot_be_split_for_the_path_at_its_release_is_answered_once_with_packet_too_big()
 {
    // Held at the IPv6 minimum, which the node splits for a path down to
    // its fragmentation floor; released over a path below that floor.
    let path_mtu = 240;
    let (packet, answered, delivered) = release_over_path(path_mtu, 1280).await;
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
    let (packet, answered, delivered) = release_over_path(path_mtu, 1300).await;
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
