//! A tree child that returns the filter we sent it: its filter is stored, and
//! its previous one is merged instead until it is clear where the child is,
//! while honest child filters and parents' filters are merged as before.
//!
//! Each test runs a four-node chain and works at the node U that has both a
//! parent P and a child C, gives P's side real size with a synthetic announce,
//! sends U's filter to C, then delivers C's (or P's) announce through the real
//! handler and reads U's next filter to P. In some, U is a root and P another of
//! its children: there U is the one that pauses.

use super::bloom_moved::mesh;
use super::discovery::{claim_in_filter, lookup_request_payload};
use super::spanning_tree::{TestNode, cleanup_nodes, process_available_packets, run_tree_test};
use super::*;
use crate::node::diag::TreeRole;
use crate::proto::bloom::{BloomFilter, ECHO_MIN_BITS, ECHO_WARN_MS, FilterAnnounce, Standing};
use crate::testutil::capture_logs_scoped;

/// A converged mesh and, at node `u`, its child `c` and another tree peer `p`:
/// in a four-node chain its parent, at a root another child.
pub(super) struct Chain {
    nodes: Vec<TestNode>,
    u: usize,
    pub(super) p: NodeAddr,
    pub(super) c: NodeAddr,
}

impl Chain {
    /// Build the chain, find the node with both a parent and a child, and
    /// give C a small honest stored filter, its own address.
    pub(super) async fn new() -> Self {
        let nodes = run_tree_test(4, &[(0, 1), (1, 2), (2, 3)], false).await;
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
        Self::with_own_filter(Chain { nodes, u, p, c }).await
    }

    /// A root with two children, as U, with the limit `max_fpr` on the filters
    /// it accepts.
    async fn at_root(max_fpr: f64) -> Self {
        let nodes = mesh(3, &[(0, 1), (0, 2)], &[]).await;
        let [p, c] = [1, 2].map(|i| *nodes[i].node.node_addr());
        for child in [&p, &c] {
            let role = nodes[0].node.tree_role(child);
            assert_eq!(role, TreeRole::Child, "setup: of node 0, the root");
        }
        let u = 0;
        let mut chain = Chain { nodes, u, p, c };
        chain.configure(|bloom| bloom.max_inbound_fpr = max_fpr);
        Self::with_own_filter(chain).await
    }

    /// U below the root P, with the child C and a second one, which is returned.
    pub(super) async fn with_sibling() -> (Self, NodeAddr) {
        let nodes = mesh(4, &[(0, 1), (1, 2), (1, 3)], &[]).await;
        let [p, c, sibling] = [0, 2, 3].map(|i| *nodes[i].node.node_addr());
        let role = |addr| nodes[1].node.tree_role(addr);
        assert_eq!(role(&p), TreeRole::Parent, "setup");
        assert_eq!([role(&c), role(&sibling)], [TreeRole::Child; 2], "setup");
        let chain = Chain { nodes, u: 1, p, c };
        (Self::with_own_filter(chain).await, sibling)
    }

    /// Give C a small honest stored filter, its own address.
    async fn with_own_filter(mut self) -> Self {
        let c = self.c;
        let own = filter_of(&[c]);
        self.announce(c, &own).await;
        assert_eq!(self.stored(&c), Some(own), "setup: C's own filter");
        self
    }

    /// The node under test.
    pub(super) fn node(&mut self) -> &mut Node {
        &mut self.nodes[self.u].node
    }

    /// Deliver an announce of `filter` from `from` with its next sequence.
    pub(super) async fn announce(&mut self, from: NodeAddr, filter: &BloomFilter) {
        let node = self.node();
        let seq = node.get_peer(&from).expect("a peer").filter_sequence() + 1;
        let payload = FilterAnnounce::new(filter.clone(), seq).encode().unwrap();
        node.handle_filter_announce(&from, &payload[1..]).await;
    }

    /// U's ancestors, its parent and the root included.
    fn ancestors(&mut self) -> Vec<NodeAddr> {
        let node = self.node();
        let us = *node.node_addr();
        let coords = node.tree_state.my_coords().node_addrs();
        coords.copied().filter(|addr| *addr != us).collect()
    }

    /// The filter U holds for `peer`.
    pub(super) fn stored(&mut self, peer: &NodeAddr) -> Option<BloomFilter> {
        self.node().get_peer(peer)?.inbound_filter().cloned()
    }

    /// What U merges for `peer` into the filters it sends.
    pub(super) fn merged(&mut self, peer: &NodeAddr) -> Option<BloomFilter> {
        self.node().peer_inbound_filters().remove(peer)
    }

    /// Let `secs` seconds pass, U ticking once in each.
    pub(super) async fn seconds(&mut self, secs: u64) {
        for _ in 0..secs {
            crate::time::advance(std::time::Duration::from_secs(1));
            self.node().check_bloom_state().await;
        }
    }

    /// C returns what U sent it while U's parent claims C, for 10 seconds.
    async fn claimed_return(&mut self) -> BloomFilter {
        let (p, c) = (self.p, self.c);
        let us = *self.node().node_addr();
        // Claimed itself, U would take P for no witness.
        let (_, side) = filter_beside(&[p, c], addrs(0xA1, 1000), &[us]);
        self.announce(p, &side).await;
        let mut echo = self.send(c).await;
        echo.insert(&c);
        self.announce(c, &echo).await;
        self.seconds(10).await;
        echo
    }

    /// C sends the declaration that U holds of it again.
    async fn repeat_declaration(&mut self) {
        let c = self.c;
        let tree = &self.node().tree_state;
        let held = crate::proto::stp::TreeAnnounce::new(
            tree.peer_declaration(&c).unwrap().clone(),
            tree.peer_coords(&c).unwrap().clone(),
        );
        let payload = held.encode().unwrap();
        let stale = self.node().metrics().tree.stale.get();
        self.node().handle_tree_announce(&c, &payload[1..]).await;
        assert_eq!(
            self.node().metrics().tree.stale.get(),
            stale + 1,
            "setup: it is the declaration held already"
        );
    }

    /// What U concluded about its child C.
    pub(super) fn standing(&mut self) -> Option<Standing> {
        let c = self.c;
        self.node().bloom_state.child_standing(&c)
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
    pub(super) async fn send(&mut self, to: NodeAddr) -> BloomFilter {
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
    pub(super) async fn parent_side(
        &mut self,
        tag: u8,
        count: u16,
    ) -> (Vec<NodeAddr>, BloomFilter) {
        let (p, c) = (self.p, self.c);
        // Claiming C, P would be a witness that C is elsewhere.
        let (addrs, filter) = filter_beside(&[p], addrs(tag, count), &[c]);
        self.announce(p, &filter).await;
        assert_eq!(self.stored(&p), Some(filter), "setup: P's filter is stored");
        let sent = self.send(c).await;
        assert!(sent.count_ones() >= ECHO_MIN_BITS, "setup: above the floor");
        (addrs, sent)
    }

    /// Change U's `node.bloom` settings.
    fn configure(&mut self, set: impl FnOnce(&mut crate::config::BloomConfig)) {
        self.node().replace_context(|ctx| {
            let mut cfg = (*ctx.config).clone();
            set(&mut cfg.node.bloom);
            ctx.config = std::sync::Arc::new(cfg);
        });
    }

    /// Set U's `node.bloom.child_echo_threshold`.
    fn set_threshold(&mut self, threshold: f64) {
        self.configure(|bloom| bloom.child_echo_threshold = threshold);
    }

    /// How many announces U accepted, and how many of its child's were returns.
    fn counters(&mut self) -> (u64, u64) {
        let bloom = &self.node().metrics().bloom;
        (bloom.accepted.get(), bloom.child_returns.get())
    }

    /// How many requests for `target` have reached P, and how many C.
    async fn taken(&mut self, target: &NodeAddr) -> (usize, usize) {
        process_available_packets(&mut self.nodes).await;
        let at = |addr| {
            let of = |tn: &&TestNode| tn.node.node_addr() == addr;
            let node = &self.nodes.iter().find(of).expect("a node").node;
            let recent = node.lookups.recent().requests.values();
            recent.filter(|request| request.target == *target).count()
        };
        (at(&self.p), at(&self.c))
    }

    pub(super) async fn cleanup(mut self) {
        cleanup_nodes(&mut self.nodes).await;
    }
}

/// `count` distinct addresses whose bytes are all `tag` but the index.
pub(super) fn addrs(tag: u8, count: u16) -> Vec<NodeAddr> {
    (0..count)
        .map(|i| {
            let mut bytes = [tag; 16];
            bytes[1..3].copy_from_slice(&i.to_le_bytes());
            NodeAddr::from_bytes(bytes)
        })
        .collect()
}

/// A filter holding `addrs`.
pub(super) fn filter_of(addrs: &[NodeAddr]) -> BloomFilter {
    let mut f = BloomFilter::new();
    for a in addrs {
        f.insert(a);
    }
    f
}

/// A filter of `heads` and `addrs` that claims none of `not`, and the addresses
/// of `addrs` in it: the few that would make it claim one are left out. A
/// filter of a thousand addresses claims a given other one by chance in one of
/// fifty cases.
fn filter_beside(
    heads: &[NodeAddr],
    addrs: Vec<NodeAddr>,
    not: &[NodeAddr],
) -> (Vec<NodeAddr>, BloomFilter) {
    let claims = |filter: &BloomFilter| not.iter().any(|addr| filter.contains(addr));
    let mut filter = filter_of(heads);
    let mut kept = Vec::new();
    for addr in addrs {
        let mut more = filter.clone();
        more.insert(&addr);
        if !claims(&more) {
            filter = more;
            kept.push(addr);
        }
    }
    assert!(!claims(&filter));
    (kept, filter)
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
    let (accepted, returns) = chain.counters();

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
    assert_eq!(chain.merged(&c), previous, "C's previous filter is merged");
    assert_eq!(chain.stored(&c), Some(echo), "and its latest is stored");
    assert_eq!(chain.sequence(&c), previous_seq + 1, "with its sequence");
    assert_eq!(chain.counters(), (accepted + 1, returns + 1));

    chain.cleanup().await;
}

/// A return need not hold all of what was sent. What went round can lack a part
/// of the mesh, and hold some hundred nodes that left it: five sixths of what
/// was sent come back, and others with them.
#[tokio::test]
async fn a_child_returning_five_sixths_of_what_we_sent_it_never_reaches_the_filter_we_send_our_parent()
 {
    let mut chain = Chain::new().await;
    let (p, c) = (chain.p, chain.c);
    let us = *chain.node().node_addr();
    // C hangs elsewhere below P by now, and so P claims it. What comes back
    // claims all of U's ancestors. One in it by chance only, and not in what
    // comes back, would leave one of two claimed, which is not most of them.
    let ancestors = chain.ancestors();
    let heads = [ancestors.as_slice(), &[c]].concat();
    let (p_side, side) = filter_beside(&heads, addrs(0xA1, 1100), &[us]);
    chain.announce(p, &side).await;
    let sent = chain.send(c).await;

    let mut back = filter_of(&p_side[..p_side.len() * 4 / 5]);
    back.merge(&filter_of(&addrs(0xE1, 230))).unwrap();
    heads.iter().for_each(|head| back.insert(head));
    let overlap = back.overlap(&sent).unwrap();
    assert!((0.83..0.88).contains(&overlap), "setup: {overlap:.3}");
    let whole = back.echo_bound(0.8);
    assert!(overlap < whole, "control: not nearly all, {whole:.3}");
    chain.announce(c, &back).await;

    for s in 0..60 {
        let up = chain.outgoing(p);
        assert_eq!(held(&up, &p_side[..20]), 0, "defect: goes up after {s} s");
        let standing = if s < 10 {
            Standing::Doubted
        } else {
            Standing::Elsewhere
        };
        assert_eq!(chain.standing(), Some(standing), "after {s} s");
        chain.seconds(1).await;
    }

    chain.cleanup().await;
}

/// Whatever was concluded about a child ends with its next honest filter, and
/// nothing of before is kept in the place of that one.
#[tokio::test]
async fn an_honest_filter_that_follows_a_return_is_merged_again_at_once() {
    let mut chain = Chain::new().await;
    let (p, c) = (chain.p, chain.c);
    let us = *chain.node().node_addr();
    // An honest filter claims none of these, unless by chance.
    let others = [chain.ancestors().as_slice(), &[us]].concat();
    for (tag, concluded) in [
        (0xE1, Standing::Elsewhere),
        (0xE2, Standing::Tainted),
        (0xE3, Standing::Doubted),
    ] {
        // P claims C alone, so C has nothing else below it that P would lack.
        chain.announce(c, &filter_of(&[c])).await;
        let echo = chain.claimed_return().await;
        match concluded {
            // Another return after an honest filter is a new finding.
            Standing::Doubted => {
                chain.announce(c, &filter_of(&[c])).await;
                chain.announce(c, &echo).await;
            }
            Standing::Elsewhere => {}
            Standing::Tainted => {
                chain.repeat_declaration().await;
                chain.seconds(1).await;
            }
        }
        assert_eq!(chain.standing(), Some(concluded), "setup");

        let (subtree, honest) = filter_beside(&[c], addrs(tag, 200), &others);
        chain.announce(c, &honest).await;

        let up = chain.outgoing(p);
        assert_eq!(
            held(&up, &subtree),
            subtree.len(),
            "defect: after {concluded}"
        );
        assert!(
            up == honest.union(&filter_of(&[us])).unwrap(),
            "nothing but U's side goes up after {concluded}"
        );
        assert_eq!(chain.merged(&c), Some(honest));
        assert_eq!(chain.standing(), None);
    }

    chain.cleanup().await;
}

#[tokio::test]
async fn a_child_announcing_a_disjoint_subtree_of_200_entries_is_merged() {
    let mut chain = Chain::new().await;
    chain.parent_side(0xA1, 1000).await;
    let (p, c) = (chain.p, chain.c);
    let (accepted, returns) = chain.counters();

    let subtree = addrs(0xE1, 200);
    let mut filter = filter_of(&subtree);
    filter.insert(&c);
    chain.announce(c, &filter).await;

    assert_eq!(chain.stored(&c), Some(filter));
    assert_eq!(held(&chain.outgoing(p), &subtree[..20]), 20);
    assert_eq!(chain.counters(), (accepted + 1, returns));

    chain.cleanup().await;
}

/// C announces as its subtree `share` of the `total` entries U last sent it,
/// as a peer does whose subtree reached us through other tree peers before it
/// became our child. It must be merged.
async fn a_moved_subtree_is_merged(total: u16, share: u16) {
    let mut chain = Chain::new().await;
    let (p_side, sent) = chain.parent_side(0xA1, total).await;
    let c = chain.c;
    let (accepted, returns) = chain.counters();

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
    assert_eq!(chain.counters(), (accepted + 1, returns));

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
    let (accepted, returns) = chain.counters();

    let mut echo = sent.clone();
    echo.insert(&c);
    chain.announce(c, &echo).await;

    // With nothing of before, leaving it out would drop C's subtree outright.
    assert_eq!(chain.merged(&c), Some(echo));
    assert_eq!(chain.counters(), (accepted + 1, returns + 1));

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
    let (accepted, returns) = chain.counters();

    let mut echo = sent.clone();
    echo.insert(&p);
    chain.announce(p, &echo).await;

    assert_eq!(chain.stored(&p), Some(echo));
    assert_eq!(chain.counters(), (accepted + 1, returns));

    chain.cleanup().await;
}

#[tokio::test]
async fn a_child_echo_threshold_of_one_turns_the_guard_off() {
    let mut chain = Chain::new().await;
    let (_, sent) = chain.parent_side(0xA1, 1000).await;
    let c = chain.c;
    chain.set_threshold(1.0);
    let (accepted, returns) = chain.counters();

    let mut echo = sent.clone();
    echo.insert(&c);
    chain.announce(c, &echo).await;

    chain.seconds(30).await;
    assert_eq!(chain.standing(), None);
    assert_eq!(chain.merged(&c), Some(echo));
    assert_eq!(chain.counters(), (accepted + 1, returns));

    chain.cleanup().await;
}

/// An honest child announces 40 subtrees in turn, none of them in the filter
/// U sent it, at the threshold a node configured with `configured` runs at.
/// Returns how many U takes for a return.
async fn honest_returns(configured: f64) -> u64 {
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
    let returns = chain.counters().1 - before;
    chain.cleanup().await;
    returns
}

#[tokio::test]
async fn a_node_configured_with_a_low_child_echo_threshold_takes_no_honest_childs_filter_for_a_return()
 {
    for configured in [0.0, -1.0] {
        assert_eq!(
            honest_returns(configured).await,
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

    // It returns the current one too, later.
    let mut echo = current.clone();
    echo.insert(&c);
    chain.announce(c, &echo).await;

    let sample = &p_side[..20];
    assert_eq!(
        held(&chain.outgoing(p), sample),
        0,
        "P's own entries must not come back to P through C"
    );
    assert_eq!(chain.merged(&c), previous, "C's previous filter is merged");

    chain.cleanup().await;
}

/// A peer whose subtree reached us through our parent was sent a large filter
/// holding that subtree. Once it is our child, our parent's side no longer
/// holds the subtree, so the filter we send it next is the rest. The child
/// then announces its subtree, half of the earlier filter. It must be merged:
/// an honest subtree is no return, however much of a filter we sent it holds,
/// for it claims neither our parent nor us.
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
    let (accepted, returns) = chain.counters();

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
    assert_eq!(chain.counters(), (accepted + 1, returns));

    chain.cleanup().await;
}

/// C, a child of the root U, had 200 nodes below it, and then returns what U
/// sent it with 200 entries of nodes that are gone. Returns what it announced
/// before and last.
pub(super) async fn return_at_the_root(max_fpr: f64) -> (Chain, BloomFilter, BloomFilter) {
    let mut chain = Chain::at_root(max_fpr).await;
    let (p, c) = (chain.p, chain.c);
    let us = *chain.node().node_addr();
    let (_, honest) = filter_beside(&[c], addrs(0xE1, 200), &[p, us]);
    chain.announce(c, &honest).await;
    let (_, sent) = chain.parent_side(0xA1, 400).await;
    let gone = filter_of(&addrs(0xE2, 200));
    let back = sent.union(&honest).unwrap().union(&gone).unwrap();
    chain.announce(c, &back).await;
    assert_eq!(chain.stored(&c), Some(back.clone()), "setup");
    (chain, honest, back)
}

/// What a node concludes on a tick changes what its neighbours are to be sent
/// although nothing arrived. On a quiet mesh there is no other occasion.
#[tokio::test]
async fn what_is_concluded_about_a_child_on_a_tick_goes_out_although_nobody_announces() {
    let (mut chain, honest, back) = return_at_the_root(0.20).await;
    let (p, c) = (chain.p, chain.c);
    let us = filter_of(&[*chain.node().node_addr()]);
    let (logs, guard) = capture_logs_scoped();
    for s in 1..30 {
        chain.seconds(1).await;
        let (merged, what) = match s {
            ..10 => (honest.clone(), "the filter of before, in doubt"),
            10..18 => (filter_of(&[c]), "its address, in the pause"),
            _ => (back.clone(), "its filter, after the pause"),
        };
        assert!(
            chain.node().bloom_state.last_sent_filter(&p) == Some(&merged.union(&us).unwrap()),
            "P was sent something else for C after {s} s than {what}"
        );
    }
    drop(guard);
    let only = logs.lines_with("Merging only the address of a looped tree child");
    assert_eq!(only.len(), 1, "{only:?}");
    assert!(only[0].starts_with("DEBUG") && only[0].contains("why=\"pause\""));
    let whole = logs.lines_with("Merging the whole filter of a looped tree child again");
    assert_eq!(whole.len(), 1, "{whole:?}");
    chain.cleanup().await;
}

/// The limit that counts is this node's own, which its neighbours share only by
/// default.
#[tokio::test]
async fn a_looped_child_is_left_at_its_address_while_all_is_over_the_nodes_own_limit() {
    // At 0.01 a node accepts about 830 entries, and here are 1,050 in all.
    for (max_fpr, over) in [(0.01, true), (0.20, false)] {
        let (mut chain, _, back) = return_at_the_root(max_fpr).await;
        let (p, c) = (chain.p, chain.c);
        let (_, more) = filter_beside(&[p], addrs(0xA1, 650), &[c]);
        chain.announce(p, &more).await;
        assert_eq!(chain.stored(&p), Some(more.clone()), "setup");
        let all = more.union(&back).unwrap();
        assert_eq!(all.fpr() > max_fpr, over, "setup: {}", all.fpr());

        let (logs, guard) = capture_logs_scoped();
        // The doubt, and the pause.
        chain.seconds(20).await;
        drop(guard);
        let only = logs.lines_with("Merging only the address of a looped tree child");
        let limit = only.iter().filter(|line| line.contains("why=\"limit\""));
        assert_eq!(limit.count(), usize::from(over), "{only:?}");
        for s in 20..60 {
            assert_eq!(chain.standing(), Some(Standing::Tainted));
            let merged = if over { filter_of(&[c]) } else { back.clone() };
            assert!(chain.merged(&c) == Some(merged), "at {max_fpr}, {s} s");
            chain.seconds(1).await;
        }
        chain.cleanup().await;
    }
}

/// The warning about a child is closed by a line of its own when the child
/// leaves, or restarts, as it is when its filter becomes an honest one.
#[tokio::test]
async fn a_looped_child_that_leaves_or_restarts_ends_the_finding_in_the_log() {
    const LEFT: &str = "A tree child that returned the filter we sent it left or restarted";
    for restarts in [false, true] {
        let (mut chain, _, _) = return_at_the_root(0.20).await;
        let (p, c) = (chain.p, chain.c);
        chain.seconds(12).await;
        assert_eq!(chain.standing(), Some(Standing::Tainted), "setup");
        let (logs, guard) = capture_logs_scoped();
        if restarts {
            // What a restart of the peer does to its place in the tree.
            chain.node().tree_state.remove_peer(&c);
            chain.seconds(1).await;
        } else {
            let root = *chain.node().node_addr();
            let of_c = chain
                .nodes
                .iter()
                .position(|tn| *tn.node.node_addr() == c)
                .unwrap();
            let held = chain.node().tree_state.peer_declaration(&c).unwrap();
            let mut moved = crate::proto::stp::ParentDeclaration::new(c, p, held.sequence() + 1, 0);
            let identity = chain.nodes[of_c].node.identity();
            crate::node::tree::sign_declaration(&mut moved, identity).unwrap();
            let path = crate::proto::stp::TreeCoordinate::from_addrs(vec![c, p, root]).unwrap();
            let payload = crate::proto::stp::TreeAnnounce::new(moved, path)
                .encode()
                .unwrap();
            chain.node().handle_tree_announce(&c, &payload[1..]).await;
        }
        drop(guard);
        assert_eq!(chain.node().tree_role(&c), TreeRole::None, "setup");
        assert_eq!(chain.standing(), None);
        let lines = logs.lines_with(LEFT);
        assert_eq!(lines.len(), 1, "restarts: {restarts}, {lines:?}");
        assert!(lines[0].contains("was=looped"), "{lines:?}");
        chain.cleanup().await;
    }
}

/// C returns U's filter while P's claims C and nothing of U's, so that U takes
/// C for elsewhere. Returns what C announced.
pub(super) async fn elsewhere() -> (Chain, BloomFilter) {
    let mut chain = Chain::new().await;
    let echo = chain.claimed_return().await;
    assert_eq!(chain.standing(), Some(Standing::Elsewhere));
    (chain, echo)
}

#[tokio::test]
async fn show_bloom_tells_on_both_renders_what_is_concluded_about_a_child_and_nothing_of_others() {
    let mut chain = Chain::new().await;
    let c = hex::encode(chain.c.as_bytes());
    let shown = |node: &mut Node| {
        let on_loop = crate::control::queries::show_bloom(node);
        node.record_stats_history();
        let off_loop = crate::control::queries::show_bloom_from_handle(&node.control_read_handle());
        assert_eq!(on_loop["peer_filters"], off_loop["peer_filters"]);
        let rows = on_loop["peer_filters"].as_array().unwrap().clone();
        assert_eq!(rows.len(), 2, "setup: P and C");
        let (of_c, other): (Vec<_>, Vec<_>) = rows.iter().partition(|row| row["peer"] == c);
        assert_eq!(other[0]["returns"], serde_json::Value::Null);
        of_c[0]["returns"].clone()
    };
    assert_eq!(shown(chain.node()), serde_json::Value::Null);
    chain.claimed_return().await;
    assert_eq!(shown(chain.node()), "elsewhere");
    chain.repeat_declaration().await;
    chain.seconds(1).await;
    assert_eq!(shown(chain.node()), "looped");
    chain.cleanup().await;
}

#[tokio::test]
async fn a_child_that_another_peer_claims_is_treated_as_a_peer_outside_the_tree() {
    use crate::proto::lookup::LookupView;
    let (mut chain, echo) = elsewhere().await;
    let (p, c) = (chain.p, chain.c);
    assert_eq!(chain.merged(&c), None);
    assert_eq!(held(&chain.outgoing(p), &addrs(0xA1, 20)), 0);
    // It is sent everything, as a peer outside the tree is, and a lookup is
    // sent to it only when no tree peer matches.
    assert!(chain.outgoing(c).contains(&p));
    let view = chain.node().lookup_view();
    assert!(!view.is_tree_peer(&c) && view.is_tree_peer(&p));
    assert!(view.peers_reaching(&c).any(|peer| peer == c));
    assert_eq!(chain.stored(&c), Some(echo));
    chain.cleanup().await;
}

/// What U sends by that rule. For an address both P and C claim it asks P alone,
/// on its own account and for another. For one that only C claims it asks nobody
/// itself, and hands another's request to C as to a peer outside the tree.
#[tokio::test]
async fn a_child_taken_for_elsewhere_is_only_passed_a_lookup_of_another_that_no_tree_peer_matches()
{
    let (mut chain, _) = elsewhere().await;
    let (p, c) = (chain.p, chain.c);
    let [both, only_c] = [0xB1, 0xB2].map(make_node_addr);
    claim_in_filter(chain.node(), &p, &both);
    claim_in_filter(chain.node(), &c, &both);
    let fell_back = |chain: &mut Chain| {
        let lookup = &chain.node().metrics().lookup;
        lookup.req_fallback_forwarded.get()
    };
    let before = fell_back(&mut chain);

    let outcome = chain.node().maybe_initiate_lookup(&both).await;
    assert_eq!(outcome.fanout(), Some(1), "defect: it asks C as well");
    assert_eq!(chain.taken(&both).await, (1, 0), "P alone is asked");
    let request = lookup_request_payload(0xF1, &both);
    let other = make_node_addr(0xCC);
    chain.node().handle_lookup_request(&other, &request).await;
    assert_eq!(chain.taken(&both).await, (2, 0), "P alone is passed it");
    assert_eq!(fell_back(&mut chain), before);

    claim_in_filter(chain.node(), &c, &only_c);
    let outcome = chain.node().maybe_initiate_lookup(&only_c).await;
    assert_eq!(outcome.fanout(), Some(0), "defect: it asks C");
    assert_eq!(chain.taken(&only_c).await, (0, 0));
    let request = lookup_request_payload(0xF2, &only_c);
    chain.node().handle_lookup_request(&other, &request).await;
    assert_eq!(chain.taken(&only_c).await, (0, 1), "C is passed it");
    assert_eq!(fell_back(&mut chain), before + 1, "outside the tree");

    assert_eq!(chain.standing(), Some(Standing::Elsewhere), "throughout");
    chain.cleanup().await;
}

#[tokio::test]
async fn a_lookup_is_matched_against_the_latest_filter_of_a_doubted_child() {
    use crate::proto::lookup::LookupView;
    let mut chain = Chain::new().await;
    let (_, sent) = chain.parent_side(0xA1, 1000).await;
    let (p, c) = (chain.p, chain.c);
    chain.announce(c, &sent).await;
    assert_eq!(chain.standing(), Some(Standing::Doubted));
    assert_eq!(held(&chain.outgoing(p), &addrs(0xA1, 20)), 0, "setup");
    let view = chain.node().lookup_view();
    let reaching = |addr: &NodeAddr| view.peers_reaching(addr).any(|peer| peer == c);
    assert!(view.is_tree_peer(&c));
    assert_eq!(addrs(0xA1, 20).iter().filter(|a| reaching(a)).count(), 20);
    chain.cleanup().await;
}

#[tokio::test]
async fn a_repeated_declaration_of_a_child_taken_for_elsewhere_makes_it_ours_again() {
    let (mut chain, _) = elsewhere().await;
    chain.repeat_declaration().await;
    chain.seconds(1).await;
    assert_eq!(chain.standing(), Some(Standing::Tainted));
    chain.cleanup().await;
}

#[tokio::test]
async fn a_child_that_repeated_its_declaration_before_its_return_is_not_taken_for_elsewhere() {
    let mut chain = Chain::new().await;
    chain.repeat_declaration().await;
    chain.claimed_return().await;
    assert_eq!(chain.standing(), Some(Standing::Tainted));
    chain.cleanup().await;
}

#[tokio::test]
async fn only_the_first_finding_about_a_child_in_each_interval_is_a_warning() {
    let mut chain = Chain::new().await;
    let (_, sent) = chain.parent_side(0xA1, 1000).await;
    let c = chain.c;
    let (accepted, returns) = chain.counters();
    let mut echo = sent.clone();
    echo.insert(&c);
    let mut own = BloomFilter::new();
    own.insert(&c);

    let (logs, guard) = capture_logs_scoped();
    for pause in [0, 1, ECHO_WARN_MS / 1000] {
        chain.announce(c, &own).await;
        chain.seconds(pause).await;
        // What went out meanwhile may have left the history.
        chain.send(c).await;
        chain.announce(c, &echo).await;
        chain.seconds(10).await;
        assert_eq!(chain.standing(), Some(Standing::Tainted));
    }
    drop(guard);

    let levels: Vec<String> = logs
        .lines_with("A tree child returns the filter we sent it")
        .iter()
        .filter(|line| line.contains("now=looped"))
        .map(|line| line.split(' ').next().unwrap_or("").to_string())
        .collect();
    assert_eq!(levels, ["WARN", "DEBUG", "WARN"]);
    assert_eq!(chain.counters(), (accepted + 6, returns + 3));

    chain.cleanup().await;
}
