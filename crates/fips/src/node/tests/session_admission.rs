//! The sessions this node opens itself go through the session table cap, and
//! only that.
//!
//! The TUN path, the native API, a probe's open-session step and the retry
//! after discovery all call `admit_new_session` before a new entry is made, or
//! a local client can grow the table past `max_sessions`, after which every
//! new inbound peer and TUN destination is refused until the extra entries age
//! out.
//!
//! A received setup must also fit the half-open share. Nobody has proven who
//! sent it, so strangers can use that share up at will, and while they do the
//! node's own sessions still open until the table is full.

use super::*;
use crate::native::registry::FlowKey;
use crate::node::tests::session::{build_ipv6_packet, deliver_forged_setup_over_link};
use crate::node::tests::spanning_tree::{
    TestNode, cleanup_nodes, drain_all_packets, populate_all_coord_caches,
    run_tree_test_with_configs,
};
use fips_core::identity::Ipv6Address;

/// Node 0 peered directly with nodes 1 and 2, so both are routable from it,
/// with node 0's session table capped at one entry.
async fn capped_hub() -> Vec<TestNode> {
    let configs = (0..3)
        .map(|i| {
            let mut config = Config::new();
            if i == 0 {
                config.node.limits.max_sessions = 1;
            }
            config
        })
        .collect();
    let mut nodes = run_tree_test_with_configs(configs, &[(0, 1), (0, 2)]).await;
    populate_all_coord_caches(&mut nodes);
    nodes
}

fn flow_to(nodes: &[TestNode], idx: usize) -> FlowKey {
    FlowKey {
        peer: *nodes[idx].node.node_addr(),
        remote: 7000,
        local: 7001,
    }
}

#[tokio::test]
async fn a_native_flow_to_a_new_destination_is_refused_when_the_session_table_is_full() {
    let mut nodes = capped_hub().await;
    let node1 = *nodes[1].node.node_addr();
    let node2 = *nodes[2].node.node_addr();
    let (key1, key2) = (flow_to(&nodes, 1), flow_to(&nodes, 2));
    let (xonly1, xonly2) = (
        nodes[1].node.identity().pubkey(),
        nodes[2].node.identity().pubkey(),
    );

    nodes[0]
        .node
        .handle_native_outbound(key1, xonly1, b"first".to_vec())
        .await;
    assert!(
        nodes[0].node.sessions.contains_key(&node1),
        "healthy path: the first native flow starts a session under the cap"
    );
    let table_full = nodes[0].node.stats().session.table_full;
    let lookups = nodes[0].node.metrics().lookup.req_initiated.get();

    nodes[0]
        .node
        .handle_native_outbound(key2, xonly2, b"second".to_vec())
        .await;

    assert_eq!(
        nodes[0].node.sessions.len(),
        1,
        "a native flow must not grow the session table past max_sessions"
    );
    assert!(!nodes[0].node.sessions.contains_key(&node2));
    assert_eq!(
        nodes[0].node.stats().session.table_full,
        table_full + 1,
        "the refusal is counted as a full table"
    );
    assert_eq!(
        nodes[0].node.metrics().native.drop_not_admitted.get(),
        1,
        "the dropped datagram is counted in the native family"
    );
    assert!(
        !nodes[0].node.pending_native.contains_key(&node2),
        "the refused datagram is not held"
    );
    assert_eq!(
        nodes[0].node.metrics().lookup.req_initiated.get(),
        lookups,
        "a refused datagram starts no lookup"
    );
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_probe_does_not_open_a_session_past_max_sessions() {
    let mut nodes = capped_hub().await;
    let node1 = *nodes[1].node.node_addr();
    let node1_pubkey = nodes[1].node.identity().pubkey_full();
    let node2 = *nodes[2].node.node_addr();
    nodes[0]
        .node
        .initiate_session(node1, node1_pubkey)
        .await
        .expect("the first session starts under the cap");

    let npub = nodes[2].node.identity().npub();
    let data = nodes[0]
        .node
        .api_probe_start(&npub)
        .await
        .expect("probe admitted");
    let id = data["probe_id"].as_u64().expect("probe_id is a number");
    // The session stage runs inside the admission step for a direct peer; one
    // more poll hands its outcome to the probe.
    nodes[0].node.poll_probes().await;

    assert_eq!(
        nodes[0].node.sessions.len(),
        1,
        "a probe must not grow the session table past max_sessions"
    );
    assert!(!nodes[0].node.sessions.contains_key(&node2));
    let session = nodes[0]
        .node
        .probe_job(id)
        .expect("probe job")
        .probe()
        .snapshot()
        .session;
    assert!(
        session
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("not admitted")),
        "the probe reports the refusal: {session:?}"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The session table cap of the node whose half-open share is used up.
const CAP: usize = 16;

/// Nodes 0 and 1 joined by `edges` with the rest, node 1 capped at `cap`
/// sessions and its half-open share, half of that, used up by setups forged
/// over its one link to node 0. No session of node 1's own is open.
async fn half_open_share_used_up(cap: usize, edges: &[(usize, usize)]) -> Vec<TestNode> {
    let mut nodes = capped_victim(cap, edges).await;
    use_up_half_open_share(&mut nodes, cap).await;
    nodes
}

/// The nodes of [`half_open_share_used_up`] before any setup is forged. The
/// setup limiter is opened wide, so the share is what binds.
async fn capped_victim(cap: usize, edges: &[(usize, usize)]) -> Vec<TestNode> {
    let count = edges.iter().map(|&(a, b)| a.max(b)).max().unwrap() + 1;
    let configs = (0..count)
        .map(|i| {
            let mut config = Config::new();
            if i == 1 {
                config.node.limits.max_sessions = cap;
                config.node.rate_limit.session_setup_burst = 10_000;
                config.node.rate_limit.session_setup_rate = 10_000.0;
            }
            config
        })
        .collect();
    run_tree_test_with_configs(configs, edges).await
}

/// Forge setups to node 1 over its link to node 0 until one is refused for
/// the half-open share, and check that the table still has room.
async fn use_up_half_open_share(nodes: &mut [TestNode], cap: usize) {
    let refused = nodes[1].node.stats().session.half_open_full;
    let open = nodes[1].node.sessions.len();
    for _ in 0..=cap / 2 {
        deliver_forged_setup_over_link(nodes).await;
    }
    assert_eq!(
        nodes[1].node.stats().session.half_open_full,
        refused + 1,
        "precondition: the half-open share is used up"
    );
    assert_eq!(
        nodes[1].node.sessions.len(),
        open + cap / 2,
        "precondition: the table still has room"
    );
}

/// Send one IPv6 packet from node `from`'s host to node `to`'s address.
async fn send_ipv6(nodes: &mut [TestNode], from: usize, to: usize) {
    let dest = *nodes[to].node.node_addr();
    let pubkey = nodes[to].node.identity().pubkey_full();
    nodes[from].node.register_identity(dest, pubkey);
    let packet = build_ipv6_packet(
        &Ipv6Address::from_node_addr(nodes[from].node.node_addr()),
        &Ipv6Address::from_node_addr(&dest),
        b"a new destination",
    );
    nodes[from].node.handle_tun_outbound(packet).await;
}

/// Require nodes 1 and `idx` to complete a session node 1 started: its
/// SessionSetup left, and nothing at node 1 kept the answer out.
async fn assert_own_session_completes(nodes: &mut [TestNode], idx: usize) {
    let node1 = *nodes[1].node.node_addr();
    let dest = *nodes[idx].node.node_addr();
    drain_all_packets(nodes, false).await;
    let up = |node: &Node, peer: &NodeAddr| {
        node.get_session(peer)
            .is_some_and(|entry| entry.is_established())
    };
    assert!(
        up(&nodes[1].node, &dest) && up(&nodes[idx].node, &node1),
        "the node's own session must complete while strangers hold the half-open share"
    );
}

#[tokio::test]
async fn an_ipv6_packet_to_a_new_destination_opens_a_session_while_the_half_open_share_is_used_up()
{
    let mut nodes = half_open_share_used_up(CAP, &[(0, 1), (1, 2)]).await;
    send_ipv6(&mut nodes, 1, 2).await;
    assert_own_session_completes(&mut nodes, 2).await;
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_native_datagram_to_a_new_destination_opens_a_session_while_the_half_open_share_is_used_up()
 {
    let mut nodes = half_open_share_used_up(CAP, &[(0, 1), (1, 2)]).await;
    let key = flow_to(&nodes, 2);
    let xonly = nodes[2].node.identity().pubkey();

    nodes[1]
        .node
        .handle_native_outbound(key, xonly, b"admitted".to_vec())
        .await;

    assert_eq!(
        nodes[1].node.metrics().native.drop_not_admitted.get(),
        0,
        "the table has room, so the datagram is not dropped"
    );
    assert_own_session_completes(&mut nodes, 2).await;
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_probe_opens_its_session_while_the_half_open_share_is_used_up() {
    let mut nodes = half_open_share_used_up(CAP, &[(0, 1), (1, 2)]).await;
    let npub = nodes[2].node.identity().npub();

    let data = nodes[1]
        .node
        .api_probe_start(&npub)
        .await
        .expect("probe admitted");
    let id = data["probe_id"].as_u64().expect("probe_id is a number");
    nodes[1].node.poll_probes().await;

    let session = nodes[1]
        .node
        .probe_job(id)
        .expect("probe job")
        .probe()
        .snapshot()
        .session;
    assert!(
        session.detail.is_none(),
        "the probe's session stage reports no refusal: {session:?}"
    );
    assert_own_session_completes(&mut nodes, 2).await;
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_lookup_answer_opens_the_session_a_held_packet_waits_for_while_the_half_open_share_is_used_up()
 {
    let mut nodes = capped_victim(CAP, &[(0, 1), (1, 2), (2, 3)]).await;
    let dest = *nodes[3].node.node_addr();
    send_ipv6(&mut nodes, 1, 3).await;
    assert!(
        nodes[1].node.pending_tun_packets.contains_key(&dest)
            && !nodes[1].node.sessions.contains_key(&dest),
        "precondition: the packet waits for a lookup, with no session open"
    );

    use_up_half_open_share(&mut nodes, CAP).await;

    assert_own_session_completes(&mut nodes, 3).await;
    cleanup_nodes(&mut nodes).await;
}

/// The room strangers may not take is the node's own up to the cap and no
/// further, and a session of its own neither lets a further setup in nor
/// makes the node dial the addresses the setups name.
#[tokio::test]
async fn own_sessions_stop_at_a_full_table_and_strangers_stay_inside_the_half_open_share() {
    const SMALL: usize = 4;
    let mut nodes = half_open_share_used_up(SMALL, &[(0, 1), (1, 2), (1, 3), (1, 4)]).await;
    let own = |nodes: &[TestNode]| {
        nodes[1]
            .node
            .sessions
            .values()
            .filter(|entry| entry.is_initiating())
            .count()
    };
    assert_eq!(own(&nodes), 0, "forged setups start no session of our own");

    send_ipv6(&mut nodes, 1, 2).await;
    let refused = nodes[1].node.stats().session.half_open_full;
    deliver_forged_setup_over_link(&mut nodes).await;
    assert_eq!(
        nodes[1].node.stats().session.half_open_full,
        refused + 1,
        "a stranger's setup is still held to the half-open share"
    );
    assert_eq!((nodes[1].node.sessions.len(), own(&nodes)), (SMALL - 1, 1));

    send_ipv6(&mut nodes, 1, 3).await;
    assert_eq!((nodes[1].node.sessions.len(), own(&nodes)), (SMALL, 2));
    assert_eq!(nodes[1].node.stats().session.table_full, 0);

    send_ipv6(&mut nodes, 1, 4).await;
    assert_eq!(
        (nodes[1].node.sessions.len(), own(&nodes)),
        (SMALL, 2),
        "the node's own sessions stop at max_sessions"
    );
    assert_eq!(nodes[1].node.stats().session.table_full, 1);
    cleanup_nodes(&mut nodes).await;
}
