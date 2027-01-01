//! Whom the node's lookups hold to be able to take a request: a Leaf passes
//! none on, and only a Full peer whose link is as large as the request asks for
//! is asked. The rules are the core's and tested there with a made-up node;
//! these tests are of the answers the real node gives them. A path that carries
//! less than its link is in `path_narrow_hop.rs`, and a transit node's own link
//! in `discovery.rs`.

use super::discovery::{claim_in_filter, lookup_request_payload};
use super::spanning_tree::{
    TestNode, cleanup_nodes, process_available_packets, run_tree_test_with_configs,
    run_tree_test_with_mtus,
};
use super::*;
use crate::proto::fmp::NodeProfile;

/// Let `nodes` come to rest and have node 1's filter, as node 0 holds it, claim
/// a target, which is returned.
async fn claimed(nodes: &mut [TestNode]) -> NodeAddr {
    while process_available_packets(nodes).await > 0 {}
    let peer = *nodes[1].node.node_addr();
    let target = *Identity::generate().node_addr();
    claim_in_filter(&mut nodes[0].node, &peer, &target);
    target
}

/// What node 0, a Leaf or not, does with a request its one neighbour could
/// take: how many packets the neighbour gets, and how many requests are counted
/// as passed on.
async fn passed_on(leaf: bool) -> (usize, u64) {
    let mut config = Config::new();
    config.node.leaf_only = leaf;
    let mut nodes = run_tree_test_with_configs(vec![config, Config::new()], &[(0, 1)]).await;
    let target = claimed(&mut nodes).await;
    let from = *Identity::generate().node_addr();
    let request = lookup_request_payload(77, &target);

    let counted = |node: &Node| node.metrics().lookup.req_forwarded.get();
    let before = counted(&nodes[0].node);
    nodes[0].node.handle_lookup_request(&from, &request).await;
    let counted = counted(&nodes[0].node) - before;
    let sent = std::iter::from_fn(|| nodes[1].packet_rx.try_recv().ok()).count();
    cleanup_nodes(&mut nodes).await;
    (sent, counted)
}

#[tokio::test]
async fn a_leaf_counts_a_request_and_passes_it_to_nobody() {
    assert_eq!(passed_on(false).await, (1, 1), "precondition: a Full node");
    assert_eq!(passed_on(true).await, (0, 1), "defect: a Leaf");
}

/// How many peers node 0 asks when its one neighbour has `profile`.
async fn asked_of(profile: NodeProfile) -> usize {
    let configs = vec![Config::new(), Config::new()];
    let mut nodes = run_tree_test_with_configs(configs, &[(0, 1)]).await;
    let target = claimed(&mut nodes).await;
    let peer = *nodes[1].node.node_addr();
    let held = nodes[0].node.peers.get_mut(&peer).unwrap();
    held.test_take_profile(profile);
    let asked = nodes[0].node.initiate_lookup(&target, 8).await;
    cleanup_nodes(&mut nodes).await;
    asked
}

#[tokio::test]
async fn a_lookup_asks_no_peer_that_is_not_full() {
    assert_eq!(asked_of(NodeProfile::Full).await, 1, "precondition");
    assert_eq!(asked_of(NodeProfile::NonRouting).await, 0, "defect");
}

/// How many peers node 0 asks when its links carry `mtu` bytes and the IPv6
/// adapter's packets, 1280 bytes, are what its requests are for.
async fn asked_over(mtu: u16) -> usize {
    assert_eq!(Config::new().tun.mtu(), 1280, "precondition");
    let mut nodes = run_tree_test_with_mtus(&[mtu, 1280], &[(0, 1)]).await;
    let target = claimed(&mut nodes).await;
    let asked = nodes[0].node.initiate_lookup(&target, 8).await;
    cleanup_nodes(&mut nodes).await;
    asked
}

#[tokio::test]
async fn a_lookup_asks_no_peer_over_a_link_smaller_than_the_adapters_mtu() {
    assert_eq!(asked_over(1280).await, 1, "precondition");
    assert_eq!(asked_over(1279).await, 0, "defect");
}
