//! The two lookup limits a transit node keeps for others, against
//! `node.lookup.recent_expiry_secs` and `node.lookup.forward_min_interval_secs`.
//!
//! A node must not forget a request it sent on sooner than 10 s after the
//! request arrived (FRC-1403, Section 4.1), or the answer to it is dropped;
//! and must not refuse a request for a target as a repeat unless it sent one
//! on for that target from that peer less than 2 s earlier (Section 4.9).
//! A node configured outside either limit runs at it.

use super::*;
use crate::peer::ActivePeer;
use crate::proto::bloom::BloomFilter;
use crate::proto::lookup::{LookupRequest, LookupResponse};
use crate::proto::stp::{ParentDeclaration, TreeCoordinate};
use fips_core::transport::LinkId;

/// Time passing on both clocks.
fn pass(secs: u64) {
    crate::time::advance(Duration::from_secs(secs));
    crate::time::step_wall(i64::try_from(secs * 1000).unwrap());
}

/// A transit node with one tree peer whose filter holds `target`: the node,
/// the target and the tree peer.
fn transit(config: Config) -> (Node, Identity, NodeAddr) {
    let mut node = make_node_with(config);
    let target = Identity::generate();
    let identity = Identity::generate();
    let via = *identity.node_addr();
    let mut peer = ActivePeer::new(
        PeerIdentity::from_pubkey(identity.pubkey()),
        LinkId::new(1),
        0,
    );
    let mut filter = BloomFilter::new();
    filter.insert(target.node_addr());
    peer.update_filter(filter, 1, 0);
    node.peers.raw().insert(via, peer);
    let ours = *node.node_addr();
    let coords = TreeCoordinate::from_addrs(vec![via, ours]).unwrap();
    node.tree_state_mut()
        .update_peer(ParentDeclaration::new(via, ours, 1, 0), coords);
    assert!(node.is_tree_peer(&via), "setup: a tree peer");
    (node, target, via)
}

/// A LookupRequest for `target` as a link peer delivers it.
fn request(id: u64, target: NodeAddr) -> Vec<u8> {
    let origin = make_node_addr(0xCC);
    let coords = TreeCoordinate::from_addrs(vec![origin, make_node_addr(0)]).unwrap();
    LookupRequest::new(id, target, origin, coords, 5, 0).encode()[1..].to_vec()
}

/// The answer to request `id`, signed by `target`.
fn response(id: u64, target: &Identity) -> Vec<u8> {
    let addr = *target.node_addr();
    let coords = TreeCoordinate::from_addrs(vec![addr, make_node_addr(0)]).unwrap();
    let proof = target.sign(&LookupResponse::proof_bytes(id, &addr, &coords));
    LookupResponse::new(id, addr, coords, proof).encode()[1..].to_vec()
}

/// Whether the answer to a request sent on `secs` earlier is relayed, at a
/// node configured with a `recent_expiry_secs` of `expiry`.
///
/// Another peer's request for something else arrives just before the answer:
/// an old entry is only removed when a request arrives.
async fn relayed_after(expiry: u64, secs: u64) -> bool {
    let mut config = Config::new();
    config.node.lookup.recent_expiry_secs = expiry;
    let (mut node, target, via) = transit(config);
    crate::time::freeze();
    node.handle_lookup_request(&make_node_addr(0xAA), &request(1, *target.node_addr()))
        .await;
    assert_eq!(
        node.lookup.recent_requests[&1].forwarded_to,
        vec![via],
        "setup: the request is sent on"
    );
    pass(secs);
    node.handle_lookup_request(&make_node_addr(0xAB), &request(2, make_node_addr(0xBB)))
        .await;
    node.handle_lookup_response(&via, &response(1, &target))
        .await;
    let lookup = &node.metrics().lookup;
    let (relayed, dropped) = (lookup.resp_forwarded.get(), lookup.resp_unsolicited.get());
    assert_eq!(relayed + dropped, 1, "the answer is relayed or dropped");
    relayed == 1
}

#[tokio::test]
async fn an_answer_9_s_after_its_request_is_relayed_whatever_shorter_expiry_is_configured() {
    for expiry in [0, 1, 9] {
        assert!(
            relayed_after(expiry, 9).await,
            "recent_expiry_secs = {expiry}: the answer was dropped 9 s after the request, \
             inside the 10 s it must be remembered"
        );
    }
}

/// The healthy path, and the control that an expired entry does drop its
/// answer in this setup.
#[tokio::test]
async fn at_the_default_expiry_an_answer_is_relayed_after_9_s_and_dropped_after_11_s() {
    let stock = Config::new().node.lookup.recent_expiry_secs;
    assert!(relayed_after(stock, 9).await);
    assert!(!relayed_after(stock, 11).await);
}

/// How many of two requests for one target from one peer, `gap` seconds
/// apart, the forward limit refuses at a node configured with a
/// `forward_min_interval_secs` of `interval`.
async fn refused(interval: u64, gap: u64) -> u64 {
    let mut config = Config::new();
    config.node.lookup.forward_min_interval_secs = interval;
    let (mut node, target, _) = transit(config);
    crate::time::freeze();
    for id in 1..=2 {
        node.handle_lookup_request(&make_node_addr(0xAA), &request(id, *target.node_addr()))
            .await;
        pass(gap);
    }
    node.metrics().lookup.req_forward_rate_limited.get()
}

#[tokio::test]
async fn a_retry_3_s_after_the_first_request_is_sent_on_whatever_longer_interval_is_configured() {
    for interval in [4, 5, 60] {
        assert_eq!(
            refused(interval, 3).await,
            0,
            "forward_min_interval_secs = {interval}: the retry was refused outside the 2 s limit"
        );
    }
}

/// The healthy path, and the control that the limit refuses in this setup. A
/// configured 0 is kept, so it refuses nothing.
#[tokio::test]
async fn at_the_default_interval_a_retry_after_1_s_is_refused_and_one_after_3_s_is_sent_on() {
    let stock = Config::new().node.lookup.forward_min_interval_secs;
    assert_eq!(refused(stock, 1).await, 1);
    assert_eq!(refused(stock, 3).await, 0);
    assert_eq!(refused(0, 1).await, 0);
}
