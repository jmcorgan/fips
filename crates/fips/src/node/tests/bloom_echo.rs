//! The child echo guard in `handle_filter_announce`: a tree child that
//! returns the filter we sent it is rejected and keeps its previous filter,
//! while honest child filters, parents' filters and children with nothing
//! stored are merged as before. An honest child whose moved region looks like
//! an echo is refused at first, held, and merged once the filter it matches
//! was replaced long enough ago; `bloom_moved.rs` drives that over whole
//! meshes.
//!
//! Each test runs a four-node chain and works at the node U that has both a
//! parent P and a child C, gives P's side real size with a synthetic announce,
//! sends U's filter to C, then delivers C's (or P's) announce through the real
//! handler and reads U's next filter to P.

use super::paths::second_transport;
use super::spanning_tree::{
    TestNode, cleanup_nodes, converge_nodes, initiate_handshake, node_as,
    process_available_packets, run_tree_test,
};
use super::*;
use crate::node::diag::TreeRole;
use crate::proto::bloom::{BloomFilter, ECHO_MIN_BITS, ECHO_WARN_MS, FilterAnnounce};
use crate::testutil::capture_logs_scoped;

/// A converged four-node chain and, at node `u`, its parent `p` and child `c`.
struct Chain {
    nodes: Vec<TestNode>,
    u: usize,
    p: NodeAddr,
    c: NodeAddr,
    /// The highest sequence delivered so far.
    seq: u64,
}

impl Chain {
    /// Build the chain from random identities, each link dialed by the lower
    /// index, so either end of a link may be the parent.
    async fn new() -> Self {
        Self::on(run_tree_test(4, &[(0, 1), (1, 2), (2, 3)], false).await).await
    }

    /// As [`Chain::new`], with node 0 the root and every link dialed by the
    /// child. A node takes a redial from its child on a link the child dialed,
    /// whichever of the two has the smaller address. On a link it dialed
    /// itself, it refuses the redial of a child with the larger address until
    /// that link is dead (FRC-2201 Section 5.7).
    async fn dialed_by_children() -> Self {
        let mut ids: Vec<Identity> = (0..4).map(|_| Identity::generate()).collect();
        ids.sort_by_key(|i| *i.node_addr());
        let mut nodes = Vec::new();
        for id in ids {
            nodes.push(node_as(id, crate::config::Config::default(), 1280).await);
        }
        Self::on(converge_nodes(nodes, &[(1, 0), (2, 1), (3, 2)]).await).await
    }

    /// Take the converged chain `nodes`, find the node with both a parent and
    /// a child, and give C a small honest stored filter, its own address.
    async fn on(nodes: Vec<TestNode>) -> Self {
        let (u, p, c) = nodes
            .iter()
            .enumerate()
            .find_map(|(i, tn)| {
                let node = &tn.node;
                let with = |role| {
                    node.peers
                        .keys()
                        .copied()
                        .find(|a| node.tree_role(a) == role)
                };
                Some((i, with(TreeRole::Parent)?, with(TreeRole::Child)?))
            })
            .expect("precondition: a four-node chain has a node with a parent and a child");
        let mut chain = Chain {
            nodes,
            u,
            p,
            c,
            seq: 0,
        };
        let mut own = BloomFilter::new();
        own.insert(&c);
        chain.announce(c, &own).await;
        assert_eq!(
            chain.stored(&c),
            Some(own),
            "setup: C's own filter is stored"
        );
        chain
    }

    /// The node under test.
    fn node(&mut self) -> &mut Node {
        &mut self.nodes[self.u].node
    }

    /// Deliver an announce of `filter` from `from` with a sequence above every
    /// one it was delivered or stored with before, as a sender numbers them.
    async fn announce(&mut self, from: NodeAddr, filter: &BloomFilter) {
        self.seq = self.seq.max(self.sequence(&from)) + 1;
        self.announce_with(from, filter, self.seq).await;
    }

    /// Deliver an announce of `filter` from `from` with sequence `seq`.
    async fn announce_with(&mut self, from: NodeAddr, filter: &BloomFilter, seq: u64) {
        let node = self.node();
        let payload = FilterAnnounce::new(filter.clone(), seq).encode().unwrap();
        node.handle_filter_announce(&from, &payload[1..]).await;
    }

    /// The place of `peer` in `nodes`.
    fn index(&self, peer: &NodeAddr) -> usize {
        self.nodes
            .iter()
            .position(|tn| tn.node.node_addr() == peer)
            .expect("a node of the chain")
    }

    /// The filter U holds for `peer`.
    fn stored(&mut self, peer: &NodeAddr) -> Option<BloomFilter> {
        self.node().get_peer(peer)?.inbound_filter().cloned()
    }

    /// The sequence of `peer`'s stored filter at U.
    fn sequence(&mut self, peer: &NodeAddr) -> u64 {
        self.node().get_peer(peer).unwrap().filter_sequence()
    }

    /// The filter U would send `to` now.
    fn outgoing(&mut self, to: NodeAddr) -> BloomFilter {
        let node = self.node();
        let filters = node.peer_inbound_filters();
        node.bloom_state
            .compute_outgoing_filters(&[to], &filters)
            .remove(&to)
            .expect("a filter for the target")
    }

    /// Send U's current filter to `to`, so it is U's last-sent filter there.
    async fn send(&mut self, to: NodeAddr) -> BloomFilter {
        let filter = self.outgoing(to);
        let node = self.node();
        // The debounce is a brake, not what is under test.
        node.bloom_state.set_update_debounce_ms(0);
        node.bloom_state.mark_update_needed(to);
        node.send_filter_announce_to_peer(&to, filter.clone())
            .await
            .expect("the announce is sent");
        assert_eq!(node.bloom_state.last_sent_filter(&to), Some(&filter));
        filter
    }

    /// Give P's side `count` synthetic entries tagged `tag`, then send U's
    /// filter to C. Returns the entries and the filter sent.
    async fn parent_side(&mut self, tag: u8, count: u16) -> (Vec<NodeAddr>, BloomFilter) {
        let addrs = addrs(tag, count);
        let p = self.p;
        let mut filter = filter_of(&addrs);
        filter.insert(&p);
        self.announce(p, &filter).await;
        assert_eq!(self.stored(&p), Some(filter), "setup: P's filter is stored");
        let c = self.c;
        let sent = self.send(c).await;
        assert!(sent.count_ones() >= ECHO_MIN_BITS, "setup: above the floor");
        (addrs, sent)
    }

    /// Set U's `node.bloom.child_echo_threshold`.
    fn set_threshold(&mut self, threshold: f64) {
        self.node().replace_context(|ctx| {
            let mut cfg = (*ctx.config).clone();
            cfg.node.bloom.child_echo_threshold = threshold;
            ctx.config = std::sync::Arc::new(cfg);
        });
    }

    /// U's accepted and child-role rejection counters.
    fn counters(&mut self) -> (u64, u64) {
        let bloom = &self.node().metrics().bloom;
        (bloom.accepted.get(), bloom.child_role_rejected.get())
    }

    /// Let `ms` of monotonic time pass, then run U's bloom tick once.
    async fn after(&mut self, ms: u64) {
        crate::time::advance(Duration::from_millis(ms));
        self.node().check_bloom_state().await;
    }

    /// P's side shrinks to 50 other entries and U tells C so. Returns the
    /// filter U sent.
    async fn parent_shrinks(&mut self) -> BloomFilter {
        self.parent_side(0xB2, 50).await.1
    }

    /// C returns the filter U sent it before the latest. Returns P's entries
    /// in the latest, and C's announce, not yet delivered.
    async fn lagged(&mut self) -> (Vec<NodeAddr>, BloomFilter) {
        let (_, earlier) = self.parent_side(0xA1, 1000).await;
        let (p_side, current) = self.parent_side(0xA1, 1400).await;
        let mut lagged = earlier.clone();
        lagged.insert(&self.c);
        assert!(lagged.echoes(&earlier, 0.8), "control: the earlier filter");
        assert!(!lagged.echoes(&current, 0.8), "control: not the latest");
        (p_side, lagged)
    }

    async fn cleanup(mut self) {
        cleanup_nodes(&mut self.nodes).await;
    }
}

/// `count` distinct addresses whose bytes are all `tag` but the index.
fn addrs(tag: u8, count: u16) -> Vec<NodeAddr> {
    (0..count)
        .map(|i| {
            let mut bytes = [tag; 16];
            bytes[1..3].copy_from_slice(&i.to_le_bytes());
            NodeAddr::from_bytes(bytes)
        })
        .collect()
}

/// A filter holding `addrs`.
fn filter_of(addrs: &[NodeAddr]) -> BloomFilter {
    let mut f = BloomFilter::new();
    for a in addrs {
        f.insert(a);
    }
    f
}

/// How many of `addrs` `filter` contains.
fn held(filter: &BloomFilter, addrs: &[NodeAddr]) -> usize {
    addrs.iter().filter(|a| filter.contains(a)).count()
}

#[tokio::test]
async fn a_child_returning_the_filter_we_sent_it_does_not_reach_the_filter_we_send_our_parent() {
    let mut chain = Chain::new().await;
    let (p_only, sent) = chain.parent_side(0xA1, 1000).await;
    let (p, c) = (chain.p, chain.c);
    let previous = chain.stored(&c);
    let previous_seq = chain.sequence(&c);
    let (accepted, rejected) = chain.counters();

    let mut echo = sent.clone();
    echo.insert(&c);
    chain.announce(c, &echo).await;

    let sample = &p_only[..20];
    let to_parent = chain.outgoing(p);
    assert_eq!(
        held(&to_parent, sample),
        0,
        "P's own entries must not come back to P through C"
    );
    assert_eq!(chain.stored(&c), previous, "C keeps its previous filter");
    assert_eq!(chain.sequence(&c), previous_seq, "and its sequence");
    assert_eq!(chain.counters(), (accepted, rejected + 1));

    chain.cleanup().await;
}

#[tokio::test]
async fn a_child_announcing_a_disjoint_subtree_of_200_entries_is_merged() {
    let mut chain = Chain::new().await;
    chain.parent_side(0xA1, 1000).await;
    let (p, c) = (chain.p, chain.c);
    let (accepted, rejected) = chain.counters();

    let subtree = addrs(0xE1, 200);
    let mut filter = filter_of(&subtree);
    filter.insert(&c);
    chain.announce(c, &filter).await;

    assert_eq!(chain.stored(&c), Some(filter));
    assert_eq!(held(&chain.outgoing(p), &subtree[..20]), 20);
    assert_eq!(chain.counters(), (accepted + 1, rejected));

    chain.cleanup().await;
}

/// C announces as its subtree `share` of the `total` entries U last sent it,
/// as a peer does whose subtree reached us through other tree peers before it
/// became our child. It must be merged.
async fn a_moved_subtree_is_merged(total: u16, share: u16) {
    let mut chain = Chain::new().await;
    let (p_side, sent) = chain.parent_side(0xA1, total).await;
    let c = chain.c;
    let (accepted, rejected) = chain.counters();

    let mut filter = filter_of(&p_side[..usize::from(share)]);
    filter.insert(&c);
    let overlap = filter.overlap(&sent).unwrap();
    chain.announce(c, &filter).await;

    assert_eq!(
        chain.stored(&c),
        Some(filter.clone()),
        "overlap {overlap:.3}, bound {:.3}",
        filter.echo_bound(0.8)
    );
    assert_eq!(chain.counters(), (accepted + 1, rejected));

    chain.cleanup().await;
}

#[tokio::test]
async fn a_peer_that_just_became_our_child_is_merged_although_we_sent_it_its_own_subtree_small_mesh()
 {
    a_moved_subtree_is_merged(50, 25).await;
}

#[tokio::test]
async fn a_peer_that_just_became_our_child_is_merged_although_we_sent_it_its_own_subtree_large_mesh()
 {
    a_moved_subtree_is_merged(1300, 650).await;
}

#[tokio::test]
async fn a_child_with_no_stored_filter_returning_our_filter_is_merged() {
    let mut chain = Chain::new().await;
    let (_, sent) = chain.parent_side(0xA1, 1000).await;
    let c = chain.c;
    chain.node().peers.get_mut(&c).unwrap().clear_filter();
    let (accepted, rejected) = chain.counters();

    let mut echo = sent.clone();
    echo.insert(&c);
    chain.announce(c, &echo).await;

    // With nothing to keep, a rejection would drop C's subtree outright.
    assert_eq!(chain.stored(&c), Some(echo));
    assert_eq!(chain.counters(), (accepted + 1, rejected));

    chain.cleanup().await;
}

#[tokio::test]
async fn a_parent_returning_the_filter_we_sent_it_is_merged() {
    let mut chain = Chain::new().await;
    let (p, c) = (chain.p, chain.c);
    let mut subtree = filter_of(&addrs(0xE1, 200));
    subtree.insert(&c);
    chain.announce(c, &subtree).await;
    let sent = chain.send(p).await;
    assert!(sent.count_ones() >= ECHO_MIN_BITS, "setup: above the floor");
    let (accepted, rejected) = chain.counters();

    let mut echo = sent.clone();
    echo.insert(&p);
    chain.announce(p, &echo).await;

    assert_eq!(chain.stored(&p), Some(echo));
    assert_eq!(chain.counters(), (accepted + 1, rejected));

    chain.cleanup().await;
}

#[tokio::test]
async fn a_child_echo_threshold_of_one_turns_the_guard_off() {
    let mut chain = Chain::new().await;
    let (_, sent) = chain.parent_side(0xA1, 1000).await;
    let c = chain.c;
    chain.set_threshold(1.0);
    let (accepted, rejected) = chain.counters();

    let mut echo = sent.clone();
    echo.insert(&c);
    chain.announce(c, &echo).await;

    assert_eq!(chain.stored(&c), Some(echo));
    assert_eq!(chain.counters(), (accepted + 1, rejected));

    chain.cleanup().await;
}

/// An honest child announces 40 subtrees in turn, none of them in the filter
/// U sent it, at the threshold a node configured with `configured` runs at.
/// Returns how many U refuses.
async fn honest_refused(configured: f64) -> u64 {
    let mut config = Config::new();
    config.node.bloom.child_echo_threshold = configured;
    let running = make_node_with(config)
        .config()
        .node
        .bloom
        .child_echo_threshold;

    let mut chain = Chain::new().await;
    chain.parent_side(0xA1, 1000).await;
    chain.set_threshold(running);
    let c = chain.c;
    let (_, before) = chain.counters();
    for tag in 0..40 {
        let mut filter = filter_of(&addrs(tag, 50));
        filter.insert(&c);
        chain.announce(c, &filter).await;
    }
    let refused = chain.counters().1 - before;
    chain.cleanup().await;
    refused
}

#[tokio::test]
async fn a_node_configured_with_a_low_child_echo_threshold_refuses_no_honest_childs_filter() {
    for configured in [0.0, -1.0] {
        assert_eq!(
            honest_refused(configured).await,
            0,
            "of 40 honest filters, at a configured child_echo_threshold of {configured}"
        );
    }
}

#[tokio::test]
async fn a_lagged_echo_of_an_earlier_filter_we_sent_does_not_reach_the_filter_we_send_our_parent() {
    let mut chain = Chain::new().await;
    let (_, earlier) = chain.parent_side(0xA1, 1000).await;
    let (p_side, current) = chain.parent_side(0xA1, 1400).await;
    let (p, c) = (chain.p, chain.c);
    let previous = chain.stored(&c);
    let threshold = 0.8;

    // A child whose view lags returns the earlier filter, not the current one.
    let mut lagged = earlier.clone();
    lagged.insert(&c);
    assert!(
        lagged.echoes(&earlier, threshold),
        "control: the lagged filter returns the earlier filter we sent"
    );
    let overlap = lagged.overlap(&current).unwrap();
    let bound = lagged.echo_bound(threshold);
    assert!(
        overlap <= bound,
        "control: against the current filter alone it slips under the bound \
         (overlap {overlap:.3}, bound {bound:.3})"
    );
    chain.announce(c, &lagged).await;

    // The later echo of the current filter is rejected, as it is today.
    let mut echo = current.clone();
    echo.insert(&c);
    chain.announce(c, &echo).await;

    let sample = &p_side[..20];
    assert_eq!(
        held(&chain.outgoing(p), sample),
        0,
        "P's own entries must not come back to P through C"
    );
    assert_eq!(chain.stored(&c), previous, "C keeps its previous filter");

    chain.cleanup().await;
}

/// A peer whose subtree reached us through our parent was sent a large filter
/// holding that subtree. Once it is our child, our parent's side no longer
/// holds the subtree, so the filter we send it next is the rest. The child
/// then announces its subtree, half of the earlier filter. It must be merged
/// at once: an honest subtree holding no more than the bound's share of an
/// earlier filter we sent is not an echo. One holding more is refused at
/// first; the whole-region tests below cover it.
#[tokio::test]
async fn a_child_announcing_half_of_an_earlier_larger_filter_we_sent_it_is_merged() {
    let mut chain = Chain::new().await;
    let (all, earlier) = chain.parent_side(0xA1, 1300).await;
    let (p, c) = (chain.p, chain.c);
    let (subtree, rest) = all.split_at(650);

    let mut parent = filter_of(rest);
    parent.insert(&p);
    chain.announce(p, &parent).await;
    assert_eq!(chain.stored(&p), Some(parent), "setup: P's side shrank");
    let current = chain.send(c).await;
    assert_ne!(current, earlier, "setup: the current filter differs");
    let (accepted, rejected) = chain.counters();

    let mut filter = filter_of(subtree);
    filter.insert(&c);
    let overlap = filter.overlap(&earlier).unwrap();
    chain.announce(c, &filter).await;

    assert_eq!(
        chain.stored(&c),
        Some(filter.clone()),
        "overlap with the earlier filter {overlap:.3}, bound {:.3}",
        filter.echo_bound(0.8)
    );
    assert_eq!(held(&chain.outgoing(p), &subtree[..20]), 20);
    assert_eq!(chain.counters(), (accepted + 1, rejected));

    chain.cleanup().await;
}

/// How long a filter that was replaced is still tested against, and a refused
/// one held: the value of `ECHOAGE_MS`, written out so a change to it is seen.
const LIMIT_MS: u64 = 99_000;

/// The filter of C with all of `region` behind it.
fn region_of(c: &NodeAddr, region: &[NodeAddr]) -> BloomFilter {
    let mut filter = filter_of(region);
    filter.insert(c);
    filter
}

#[tokio::test]
async fn a_whole_region_announced_99_s_after_the_filter_that_held_it_was_replaced_is_merged_at_once()
 {
    let mut chain = Chain::new().await;
    let (region, earlier) = chain.parent_side(0xA1, 1000).await;
    let current = chain.parent_shrinks().await;
    let (p, c) = (chain.p, chain.c);
    let filter = region_of(&c, &region);
    assert!(filter.echoes(&earlier, 0.8), "control: the earlier filter");
    assert!(!filter.echoes(&current, 0.8), "control: not the latest");
    let (accepted, rejected) = chain.counters();

    chain.after(LIMIT_MS).await;
    chain.announce(c, &filter).await;

    assert_eq!(chain.stored(&c), Some(filter));
    assert_eq!(held(&chain.outgoing(p), &region[..20]), 20);
    assert_eq!(chain.counters(), (accepted + 1, rejected));

    chain.cleanup().await;
}

#[tokio::test]
async fn a_whole_region_refused_for_an_earlier_filter_is_merged_99_s_later_with_no_new_announce() {
    let mut chain = Chain::new().await;
    let (region, _) = chain.parent_side(0xA1, 1000).await;
    chain.parent_shrinks().await;
    let (p, c) = (chain.p, chain.c);
    let previous = chain.stored(&c);
    let filter = region_of(&c, &region);
    let (accepted, rejected) = chain.counters();

    chain.announce(c, &filter).await;
    let announced = chain.seq;
    assert_eq!(chain.counters(), (accepted, rejected + 1), "refused");
    chain.after(LIMIT_MS - 1_000).await;
    assert_eq!(chain.stored(&c), previous, "still refused after 98 s");

    chain.after(1_000).await;
    assert_eq!(chain.stored(&c), Some(filter));
    assert_eq!(chain.sequence(&c), announced);
    assert_eq!(held(&chain.outgoing(p), &region[..20]), 20);
    assert_eq!(chain.counters(), (accepted + 1, rejected + 1));

    chain.cleanup().await;
}

/// Nothing arrives from C when its held filter is accepted, so a C that has
/// gone silent must not look heard from.
#[tokio::test]
async fn accepting_a_held_filter_does_not_mark_the_child_seen() {
    let mut chain = Chain::new().await;
    let (_, lagged) = chain.lagged().await;
    let c = chain.c;
    chain.announce(c, &lagged).await;
    let seen = chain.node().get_peer(&c).unwrap().last_seen();

    crate::time::step_wall(LIMIT_MS as i64);
    chain.after(LIMIT_MS).await;
    assert_eq!(chain.stored(&c), Some(lagged), "setup: accepted");
    assert_eq!(chain.node().get_peer(&c).unwrap().last_seen(), seen);

    chain.cleanup().await;
}

/// The far end of a lost link can notice first: the region is announced from
/// its new place while the filter this node last sent there still holds it.
#[tokio::test]
async fn a_whole_region_refused_for_the_latest_filter_is_merged_99_s_after_that_filter_is_replaced()
{
    let mut chain = Chain::new().await;
    let (region, latest) = chain.parent_side(0xA1, 1000).await;
    let (p, c) = (chain.p, chain.c);
    let previous = chain.stored(&c);
    let filter = region_of(&c, &region);
    assert!(filter.echoes(&latest, 0.8), "control: the latest filter");

    chain.announce(c, &filter).await;
    chain.after(LIMIT_MS - 1_000).await;
    assert_eq!(chain.stored(&c), previous, "the filter it matches stands");
    chain.parent_shrinks().await;
    chain.after(LIMIT_MS - 1_000).await;
    assert_eq!(chain.stored(&c), previous, "replaced 98 s ago");

    chain.after(1_000).await;
    assert_eq!(chain.stored(&c), Some(filter));
    assert_eq!(held(&chain.outgoing(p), &region[..20]), 20);

    chain.cleanup().await;
}

/// The filter this node sends C may stand only because of the refusal: another
/// child, here or further off, can be refused for what C announced before, and
/// each then waits for the other. So the wait has an end, for an honest child
/// and for an echo of the latest filter alike, which look the same.
#[tokio::test]
async fn a_whole_region_refused_for_a_latest_filter_that_still_stands_is_merged_after_99_s() {
    let mut chain = Chain::new().await;
    let (region, latest) = chain.parent_side(0xA1, 1000).await;
    let (p, c) = (chain.p, chain.c);
    let previous = chain.stored(&c);
    let filter = region_of(&c, &region);

    chain.announce(c, &filter).await;
    for _ in 0..98 {
        chain.after(1_000).await;
        assert_eq!(chain.stored(&c), previous);
    }
    chain.after(1_000).await;
    let sent = chain.node().bloom_state.last_sent_filter(&c).cloned();
    assert_eq!(sent, Some(latest), "control: the filter it matches stands");
    assert_eq!(chain.stored(&c), Some(filter));
    assert_eq!(held(&chain.outgoing(p), &region[..20]), 20);

    chain.cleanup().await;
}

/// C goes on announcing while the filter it matches stands, each time with one
/// node more behind it. Its wait must not start over each time, or it would
/// never end.
#[tokio::test]
async fn a_region_announced_again_and_again_against_a_latest_filter_that_stands_is_merged_99_s_after_the_first_refusal()
 {
    let mut chain = Chain::new().await;
    let (region, latest) = chain.parent_side(0xA1, 1000).await;
    let c = chain.c;
    let previous = chain.stored(&c);
    let mut filter = region_of(&c, &region);
    let joined = addrs(0xE1, 3);

    for more in &joined {
        filter.insert(more);
        chain.announce(c, &filter).await;
        assert_eq!(chain.stored(&c), previous, "refused");
        chain.after(32_000).await;
    }
    chain.after(LIMIT_MS - 3 * 32_000 - 1_000).await;
    assert_eq!(chain.stored(&c), previous, "98 s after the first");
    chain.after(1_000).await;
    let sent = chain.node().bloom_state.last_sent_filter(&c).cloned();
    assert_eq!(sent, Some(latest), "control: the filter it matches stands");
    assert_eq!(chain.stored(&c), Some(filter));

    chain.cleanup().await;
}

/// A real echo that lasts follows what C is sent. The filter it matches never
/// stands for the limit, and none of its announces is C's last for that long.
#[tokio::test]
async fn an_echo_that_follows_each_filter_we_send_is_never_stored() {
    let mut chain = Chain::new().await;
    let c = chain.c;
    let previous = chain.stored(&c);
    let mut last = None;
    for count in [1000, 1010, 1020, 1030, 1040, 1050] {
        let (p_side, sent) = chain.parent_side(0xA1, count).await;
        if let Some(last) = last.replace(region_of(&c, &p_side)) {
            assert!(last.echoes(&sent, 0.8), "control: the held one matches too");
        }
        chain.after(30_000).await;
        chain.announce(c, &region_of(&c, &p_side)).await;
        chain.after(60_000).await;
        assert_eq!(chain.stored(&c), previous, "{count} entries");
    }

    chain.cleanup().await;
}

/// C first returns an earlier filter and then the latest, which has stood for
/// longer than the limit. The echo of the latest is new, so it waits in full.
#[tokio::test]
async fn an_echo_of_a_long_standing_latest_filter_after_one_of_an_earlier_waits_99_s() {
    let mut chain = Chain::new().await;
    let (p_side, lagged) = chain.lagged().await;
    let c = chain.c;
    let previous = chain.stored(&c);

    chain.after(LIMIT_MS - 1_000).await;
    chain.announce(c, &lagged).await;
    chain.after(LIMIT_MS - 1_000).await;
    assert_eq!(chain.stored(&c), previous, "the earlier one waits");
    chain.announce(c, &region_of(&c, &p_side)).await;
    chain.after(LIMIT_MS - 1_000).await;
    assert_eq!(chain.stored(&c), previous);

    chain.cleanup().await;
}

/// The age runs from when a filter was replaced: a child builds on it for as
/// long as it is the latest, however long ago it was sent.
#[tokio::test]
async fn a_lagged_echo_of_a_filter_that_stood_longer_than_99_s_is_refused() {
    let mut chain = Chain::new().await;
    let (_, earlier) = chain.parent_side(0xA1, 1000).await;
    // The first of these sends it again, since C never confirms it.
    for _ in 0..2 {
        chain.after(LIMIT_MS).await;
    }
    let (_, current) = chain.parent_side(0xA1, 1400).await;
    let c = chain.c;
    let previous = chain.stored(&c);
    let lagged = region_of(&c, &addrs(0xA1, 1000));
    assert!(lagged.echoes(&earlier, 0.8), "control: the earlier filter");
    assert!(!lagged.echoes(&current, 0.8), "control: not the latest");

    chain.after(65_000).await;
    chain.announce(c, &lagged).await;
    assert_eq!(chain.stored(&c), previous);

    chain.cleanup().await;
}

/// Every node runs its real tick here, once a simulated second. The clock is
/// stopped, since the ticks may take over the second that is left of the
/// limit on a busy host; only once the chain is built, as building it waits
/// for time to pass.
#[tokio::test]
async fn a_lagged_echo_stays_refused_through_98_s_of_ticks() {
    let mut chain = Chain::new().await;
    crate::time::freeze();
    let (p_side, lagged) = chain.lagged().await;
    let (p, c) = (chain.p, chain.c);
    let previous = chain.stored(&c);

    chain.announce(c, &lagged).await;
    for s in 1..=98 {
        super::bloom_moved::second(&mut chain.nodes).await;
        assert_eq!(chain.stored(&c), previous, "after {s} s");
        assert_eq!(held(&chain.outgoing(p), &p_side[..20]), 0, "after {s} s");
    }

    chain.cleanup().await;
}

#[tokio::test]
async fn a_child_returning_the_latest_filter_long_after_we_sent_it_is_refused_on_arrival() {
    let mut chain = Chain::new().await;
    let (_, sent) = chain.parent_side(0xA1, 1000).await;
    let c = chain.c;
    let previous = chain.stored(&c);
    chain.after(3 * LIMIT_MS).await;

    let mut echo = sent.clone();
    echo.insert(&c);
    chain.announce(c, &echo).await;
    assert_eq!(chain.stored(&c), previous);
    chain.after(LIMIT_MS - 1_000).await;
    assert_eq!(chain.stored(&c), previous);

    chain.cleanup().await;
}

#[tokio::test]
async fn a_held_filter_waits_out_the_limit_though_later_filters_push_its_match_out_of_the_history()
{
    let mut chain = Chain::new().await;
    let (_, lagged) = chain.lagged().await;
    let c = chain.c;
    let previous = chain.stored(&c);

    chain.announce(c, &lagged).await;
    for tag in 0xC0..0xC4 {
        chain.parent_side(tag, 1400).await;
    }
    chain.after(LIMIT_MS - 1_000).await;
    assert_eq!(chain.stored(&c), previous);

    chain.cleanup().await;
}

/// Refused for the latest filter, then that one is pushed out by four more
/// sent in the last second of the first wait: an echo of it is still fresh.
#[tokio::test]
async fn a_filter_held_for_the_latest_waits_from_its_replacement_though_later_filters_push_it_out()
{
    let mut chain = Chain::new().await;
    let (_, sent) = chain.parent_side(0xA1, 1000).await;
    let c = chain.c;
    let previous = chain.stored(&c);
    let mut echo = sent.clone();
    echo.insert(&c);

    chain.announce(c, &echo).await;
    chain.after(LIMIT_MS - 1_000).await;
    for tag in 0xC0..0xC4 {
        chain.parent_side(tag, 1400).await;
    }
    chain.after(1_000).await;
    assert_eq!(chain.stored(&c), previous);

    chain.cleanup().await;
}

#[tokio::test]
async fn a_fresher_announce_replaces_a_held_filter() {
    let mut chain = Chain::new().await;
    let (_, lagged) = chain.lagged().await;
    let c = chain.c;

    chain.announce(c, &lagged).await;
    let honest = region_of(&c, &addrs(0xE1, 200));
    chain.announce(c, &honest).await;
    assert_eq!(chain.stored(&c), Some(honest.clone()));
    assert!(chain.node().bloom_state.held_filter(&c).is_none());
    chain.after(LIMIT_MS).await;
    assert_eq!(chain.stored(&c), Some(honest));

    chain.cleanup().await;
}

/// The false-positive cap refuses the fresher announce, so the held one is
/// still the best this node has from C.
#[tokio::test]
async fn a_fresher_announce_above_the_false_positive_cap_leaves_the_held_filter_waiting() {
    let mut chain = Chain::new().await;
    let (_, lagged) = chain.lagged().await;
    let c = chain.c;
    let over = chain.node().metrics().bloom.fill_exceeded.get();

    chain.announce(c, &lagged).await;
    chain.announce(c, &filter_of(&addrs(0xE1, 4000))).await;
    assert_eq!(chain.node().metrics().bloom.fill_exceeded.get(), over + 1);
    chain.after(LIMIT_MS).await;
    assert_eq!(chain.stored(&c), Some(lagged));

    chain.cleanup().await;
}

#[tokio::test]
async fn an_announce_overtaken_by_the_one_held_is_stale() {
    let mut chain = Chain::new().await;
    let (_, lagged) = chain.lagged().await;
    let c = chain.c;
    let previous = chain.stored(&c);
    let stored = chain.sequence(&c);
    let stale = chain.node().metrics().bloom.stale.get();

    chain.announce_with(c, &lagged, stored + 2).await;
    let older = region_of(&c, &addrs(0xE1, 200));
    chain.announce_with(c, &older, stored + 1).await;
    assert_eq!(chain.stored(&c), previous);
    assert_eq!(chain.node().metrics().bloom.stale.get(), stale + 1);

    chain.after(LIMIT_MS).await;
    assert_eq!(chain.stored(&c), Some(lagged), "the held one is still held");

    chain.cleanup().await;
}

#[tokio::test]
async fn a_lagged_echo_followed_by_an_echo_of_the_latest_is_never_stored_and_the_later_one_waits_anew()
 {
    let mut chain = Chain::new().await;
    let (p_side, lagged) = chain.lagged().await;
    let (p, c) = (chain.p, chain.c);
    let previous = chain.stored(&c);

    chain.announce(c, &lagged).await;
    chain.after(50_000).await;
    let echo = region_of(&c, &p_side);
    chain.announce(c, &echo).await;
    chain.after(LIMIT_MS - 1_000).await;
    assert_eq!(chain.stored(&c), previous);
    assert_eq!(held(&chain.outgoing(p), &p_side[..20]), 0);
    chain.after(1_000).await;
    assert_eq!(chain.stored(&c), Some(echo));

    chain.cleanup().await;
}

/// The price of ending an honest child's refusal: an echo that is all the
/// child ever says is accepted in the end, since nothing tells the two apart.
#[tokio::test]
async fn a_lagged_echo_left_as_the_childs_last_announce_is_stored_after_99_s() {
    let mut chain = Chain::new().await;
    let (p_side, lagged) = chain.lagged().await;
    let (p, c) = (chain.p, chain.c);

    chain.announce(c, &lagged).await;
    chain.after(LIMIT_MS).await;
    assert_eq!(chain.stored(&c), Some(lagged));
    assert_eq!(held(&chain.outgoing(p), &p_side[..20]), 20);

    chain.cleanup().await;
}

#[tokio::test]
async fn a_step_of_the_wall_clock_neither_ages_a_sent_filter_nor_releases_a_held_one() {
    let mut chain = Chain::new().await;
    let (_, lagged) = chain.lagged().await;
    let c = chain.c;
    let previous = chain.stored(&c);

    crate::time::step_wall(3_600_000);
    chain.announce(c, &lagged).await;
    assert_eq!(chain.stored(&c), previous, "no sent filter aged");
    crate::time::step_wall(3_600_000);
    chain.after(0).await;
    assert_eq!(chain.stored(&c), previous, "the held filter still waits");

    chain.cleanup().await;
}

/// `nodes[from]` moves to a new address, drops `nodes[to]` without a word and
/// dials it from there, all delivered with no tick. `nodes[to]` still holds
/// the old peering, so it takes the dial as a redial.
pub(super) async fn redial_from_new_address(nodes: &mut [TestNode], from: usize, to: usize) {
    let peer = *nodes[to].node.node_addr();
    let transport = nodes[from].transport_id;
    nodes[from].addr = second_transport(&mut nodes[from], transport, 1280);
    nodes[from].node.remove_active_peer(&peer);
    initiate_handshake(nodes, from, to).await;
    while process_available_packets(nodes).await > 0 {}
}

/// U settles C's redial by moving the link onto the new session, which leaves
/// the filter stored from C, with its sequence, as it was. The filter held
/// from C is still C's last word.
#[tokio::test]
async fn a_filter_held_across_a_redial_of_the_child_is_merged_when_its_wait_ends() {
    let mut chain = Chain::dialed_by_children().await;
    let (region, _) = chain.parent_side(0xA1, 1000).await;
    chain.parent_shrinks().await;
    let c = chain.c;
    let previous = chain.stored(&c);
    let filter = region_of(&c, &region);
    chain.announce(c, &filter).await;
    let announced = chain.seq;

    // C's own next filter would go out on its tick, which does not run here.
    let link = |chain: &mut Chain| chain.node().get_peer(&c).map(|p| p.link_id());
    let before = link(&mut chain);
    let (u, from) = (chain.u, chain.index(&c));
    redial_from_new_address(&mut chain.nodes, from, u).await;
    for _ in 0..3 {
        crate::time::advance(Duration::from_secs(1));
        while process_available_packets(&mut chain.nodes).await > 0 {}
        for tn in chain.nodes.iter_mut() {
            tn.node.send_pending_tree_announces().await;
        }
    }
    let after = link(&mut chain);
    assert!(after.is_some(), "setup: C is linked again");
    assert_ne!(after, before, "setup: the redial took the peering over");
    assert_eq!(chain.node().tree_role(&c), TreeRole::Child, "setup");
    assert_eq!(chain.stored(&c), previous, "setup: its stored filter stays");

    chain.after(LIMIT_MS).await;
    assert_eq!(chain.stored(&c), Some(filter));
    assert_eq!(chain.sequence(&c), announced);

    chain.cleanup().await;
}

/// The message every child echo refusal is logged with.
const ECHO_LINE: &str =
    "FilterAnnounce from a tree child returns the filter we sent it, kept its previous filter";

#[tokio::test]
async fn only_the_first_child_echo_refusal_from_a_peer_in_each_interval_is_a_warning() {
    let mut chain = Chain::new().await;
    let (_, sent) = chain.parent_side(0xA1, 1000).await;
    let c = chain.c;
    let (accepted, rejected) = chain.counters();
    let mut echo = sent.clone();
    echo.insert(&c);

    let (logs, guard) = capture_logs_scoped();
    for _ in 0..3 {
        chain.announce(c, &echo).await;
    }
    crate::time::advance(std::time::Duration::from_millis(ECHO_WARN_MS));
    chain.announce(c, &echo).await;
    drop(guard);

    let levels: Vec<String> = logs
        .lines_with(ECHO_LINE)
        .iter()
        .map(|line| line.split(' ').next().unwrap_or("").to_string())
        .collect();
    assert_eq!(
        levels,
        ["WARN", "DEBUG", "DEBUG", "WARN"],
        "the first refusal and the first an interval later warn"
    );
    assert_eq!(
        chain.counters(),
        (accepted, rejected + 4),
        "every refusal is counted"
    );

    chain.cleanup().await;
}
