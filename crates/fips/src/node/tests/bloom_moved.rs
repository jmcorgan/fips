//! A region of the mesh that moves under another tree child when a link is
//! lost, and whether every node can still be looked up from every other once
//! the child echo guard has had time to tell the moved region from an echo.
//!
//! Every node runs its real maintenance tick once a simulated second, link
//! rekeys and receiver reports included, and everything sent in that second
//! is delivered before the next. The two ends of the lost link notice the
//! loss in the same second, or either one ten seconds before the other. The
//! order decides whether the moved child's filter meets a filter its new
//! ancestor has already replaced or the one it last sent.
//!
//! By default a region moves two hops below the root in each order, and one
//! hop below it with a redial of the root meanwhile. The one-hop moves alone,
//! the two regions that trade places (where each refusal keeps the filter the
//! other one matches standing) with and without further changes behind both
//! refused children, the random meshes and the cut of every tree link in turn
//! are ignored as long-running; `testing/ignored-tests.txt` lists them.

use super::bloom_echo::redial_from_new_address;
use super::spanning_tree::*;
use super::*;
use rand::{RngExt, SeedableRng};

/// Seconds a moved region is given after the second end of the link has
/// noticed.
const SETTLE_SECS: u64 = 250;

/// The same for a random mesh and for two regions that trade places. Several
/// nodes on the way up can refuse there one after another, each once an
/// acceptance further down has changed what it is sent, so their waits can
/// add up.
const MESH_SECS: u64 = 400;

/// Seconds between the two ends noticing, when they do not notice together.
const NOTICE_GAP_SECS: u64 = 10;

/// Seconds between two changes of what a stirred node announces: less than the
/// 99 s a refused filter waits.
const STIR_SECS: u64 = 60;

/// Which end of the lost tree link notices the loss first.
#[derive(Clone, Copy, Debug)]
enum Notice {
    /// Both in the same second.
    Together,
    /// The end on the root's side.
    RootSide,
    /// The end the moved region hangs from.
    FarSide,
}

/// Move the clocks one second on, tick every node, and deliver what they sent.
pub(super) async fn second(nodes: &mut [TestNode]) {
    crate::time::advance(Duration::from_secs(1));
    crate::time::step_wall(1_000);
    for tn in nodes.iter_mut() {
        tn.node.tick(false).await;
    }
    for _ in 0..12 {
        tokio::task::yield_now().await;
        if process_available_packets(nodes).await == 0 {
            break;
        }
    }
}

/// The index of each node's parent; a root is its own.
fn parents(nodes: &[TestNode]) -> Vec<usize> {
    let addrs: Vec<NodeAddr> = nodes.iter().map(|t| *t.node.node_addr()).collect();
    nodes
        .iter()
        .map(|t| {
            let parent = t.node.tree_state().my_declaration().parent_id();
            addrs.iter().position(|a| a == parent).expect("a node")
        })
        .collect()
}

/// The pairs `(from, to)` with a hop on their tree path whose next peer's
/// filter does not claim `to`, so a lookup of `to` stops there.
fn unreachable(nodes: &[TestNode]) -> Vec<(usize, usize)> {
    let addrs: Vec<NodeAddr> = nodes.iter().map(|t| *t.node.node_addr()).collect();
    let parents = parents(nodes);
    let to_root = |mut i: usize| {
        let mut path = vec![i];
        while parents[i] != i && path.len() <= nodes.len() {
            i = parents[i];
            path.push(i);
        }
        path
    };
    let up: Vec<Vec<usize>> = (0..nodes.len()).map(to_root).collect();
    let mut broken = Vec::new();
    for from in 0..nodes.len() {
        for to in (0..nodes.len()).filter(|to| *to != from) {
            assert_eq!(up[from].last(), up[to].last(), "the tree has one root");
            let meet = up[from].iter().find(|x| up[to].contains(x)).unwrap();
            let climb = up[from].iter().take_while(|x| *x != meet);
            let descend = up[to].iter().take_while(|x| *x != meet);
            let path: Vec<usize> = climb
                .chain([meet])
                .copied()
                .chain(descend.copied().collect::<Vec<_>>().into_iter().rev())
                .collect();
            let whole = path.windows(2).all(|hop| {
                hop[1] == to
                    || nodes[hop[0]]
                        .node
                        .get_peer(&addrs[hop[1]])
                        .is_some_and(|p| p.may_reach(&addrs[to]))
            });
            if !whole {
                broken.push((from, to));
            }
        }
    }
    broken
}

/// A leaf-only node behind `node` joins, or leaves if it is there, so that
/// what `node` announces changes by one entry.
fn stir(node: &mut Node) {
    let extra = make_node_addr(200);
    if !node.bloom_state.remove_leaf_dependent(&extra) {
        node.bloom_state.add_leaf_dependent(extra);
    }
    node.bloom_state.note_inbound_change();
}

/// Assert that no pair is left in `broken`, naming a few if any is.
fn assert_found(broken: &[(usize, usize)]) {
    assert!(
        broken.is_empty(),
        "{} pairs cannot look each other up: {:?} ...",
        broken.len(),
        &broken[..broken.len().min(5)]
    );
}

/// What a run saw.
#[derive(Debug)]
struct Healing {
    /// Announces refused by the child echo guard, over all nodes.
    refused: u64,
    /// Seconds from the first end noticing until no pair was unreachable and
    /// none was again, or `None` when some were at the end.
    healed: Option<u64>,
    /// The pairs still unreachable at the end.
    left: Vec<(usize, usize)>,
}

/// Lose the tree links `links`, each from a node to its child, noticed in the
/// order `notice`, and tick until `secs` seconds after both ends of each have.
/// Every [`STIR_SECS`] of those, each node in `stirred` changes what it
/// announces.
async fn lose_links(
    nodes: &mut [TestNode],
    links: &[(usize, usize)],
    notice: Notice,
    secs: u64,
    stirred: &[usize],
) -> Healing {
    assert_eq!(unreachable(nodes), [], "setup: every pair is reachable");
    let refusals = |nodes: &[TestNode]| -> u64 {
        nodes
            .iter()
            .map(|t| t.node.metrics().bloom.child_role_rejected.get())
            .sum()
    };
    let before = refusals(nodes);
    let drop_at = |nodes: &mut [TestNode], root_side: bool| {
        for &(upper, lower) in links {
            let (at, gone) = if root_side {
                (upper, lower)
            } else {
                (lower, upper)
            };
            let gone = *nodes[gone].node.node_addr();
            nodes[at]
                .node
                .remove_active_peer(&gone)
                .expect("setup: the end held the other");
        }
    };
    let gap = match notice {
        Notice::Together => {
            drop_at(nodes, true);
            drop_at(nodes, false);
            0
        }
        Notice::RootSide | Notice::FarSide => {
            let root_side = matches!(notice, Notice::RootSide);
            drop_at(nodes, root_side);
            for _ in 0..NOTICE_GAP_SECS {
                second(nodes).await;
            }
            drop_at(nodes, !root_side);
            NOTICE_GAP_SECS
        }
    };
    let mut healed = None;
    let mut left = Vec::new();
    for s in 1..=secs {
        if s % STIR_SECS == 0 {
            for &i in stirred {
                stir(&mut nodes[i].node);
            }
        }
        second(nodes).await;
        // The scan is slow on 50 nodes, and healing is timed only roughly.
        if s % 10 == 0 {
            left = unreachable(nodes);
            healed = left.is_empty().then(|| healed.unwrap_or(gap + s));
        }
    }
    Healing {
        refused: refusals(nodes) - before,
        healed,
        left,
    }
}

/// A converged mesh of `n` nodes with the links `edges` and `spare`, whose
/// root is node 0.
///
/// The links `spare`, which carry no tree link at first, are made once the
/// tree over `edges` has settled. Made with the others, one could bring its
/// node the first path to the root on a slow host, and the hold-down after a
/// parent switch would then keep that node on it.
async fn mesh(n: usize, edges: &[(usize, usize)], spare: &[(usize, usize)]) -> Vec<TestNode> {
    let mut ids: Vec<Identity> = (0..n).map(|_| Identity::generate()).collect();
    // The root is the node with the smallest address.
    ids.sort_by_key(|i| *i.node_addr());
    let mut nodes = Vec::new();
    for id in ids {
        nodes.push(node_as(id, crate::config::Config::default(), 1280).await);
    }
    let mut nodes = converge_nodes(nodes, edges).await;
    drain_all_packets(&mut nodes, false).await;
    let mut nodes = converge_nodes(nodes, spare).await;
    drain_all_packets(&mut nodes, false).await;
    nodes
}

/// A root with two branches: `above` nodes in a line down to the node the
/// region hangs from, which has `leaves` leaves, and `across` nodes in a line
/// whose last is also linked to that node. The region moves from the first
/// branch to the end of the second when the link above it is lost.
///
/// Node 0 is the root, node `1 + above` the one the region hangs from, and
/// node `1 + above + across` the end of the second branch.
async fn moving_region(leaves: usize, above: usize, across: usize) -> Vec<TestNode> {
    let head = 1 + above;
    let last = head + across;
    let n = last + 2 + leaves;
    let mut edges: Vec<(usize, usize)> = (1..=head).map(|i| (i - 1, i)).collect();
    // Dialed by the child: the root takes a later redial of it only on a link
    // the child dialed (FRC-2201 Section 5.7).
    edges.push((head + 1, 0));
    edges.extend((head + 2..=last).map(|i| (i - 1, i)));
    // A node that stays put on a third branch.
    edges.push((0, last + 1));
    edges.extend((last + 2..n).map(|leaf| (head, leaf)));
    let nodes = mesh(n, &edges, &[(head, last)]).await;
    let parent = parents(&nodes);
    assert_eq!(parent[head], head - 1, "setup: the region is on branch one");
    let from = if across == 1 { 0 } else { last - 1 };
    assert_eq!(parent[last], from, "setup: branch two does not pass it");
    nodes
}

/// Lose the link above the region of [`moving_region`].
async fn region_moves(leaves: usize, above: usize, across: usize, notice: Notice) -> Healing {
    let head = 1 + above;
    let last = head + across;
    let mut nodes = moving_region(leaves, above, across).await;
    let healing = lose_links(&mut nodes, &[(head - 1, head)], notice, SETTLE_SECS, &[]).await;
    eprintln!(
        "leaves={leaves} above={above} across={across} {notice:?}: refused {}, healed {:?}, left {}",
        healing.refused,
        healing.healed,
        healing.left.len()
    );
    assert_eq!(parents(&nodes)[head], last, "the region moved");
    cleanup_nodes(&mut nodes).await;
    healing
}

/// Two regions that trade places: each loses the link to the node it hangs
/// from and moves to a branch the other one left.
struct Trade {
    /// The links but those to the leaves and those the heads move to. Node 0
    /// is the root.
    edges: &'static [(usize, usize)],
    /// The two links lost, each from a node to the head of a region.
    lost: [(usize, usize); 2],
    /// The node each head moves under, by a link that carries none of the
    /// tree before.
    moves_to: [usize; 2],
}

/// Both regions pass the root before and after, under its children 1 and 3.
/// Until it stores what one child announces, the filter it sends the other
/// still holds the region that one just announced.
const AT_ONE_NODE: Trade = Trade {
    edges: &[(0, 1), (1, 2), (0, 3), (3, 4), (1, 5), (3, 6), (0, 7)],
    lost: [(1, 5), (3, 6)],
    moves_to: [4, 2],
};

/// The two children stand under different nodes: the root refuses node 1, and
/// node 4 refuses node 5. Neither sees that the other one's refusal is what
/// keeps the filter it matches from being replaced.
const AT_TWO_NODES: Trade = Trade {
    edges: &[
        (0, 1),
        (1, 2),
        (2, 3),
        (0, 4),
        (4, 5),
        (1, 6),
        (5, 7),
        (0, 8),
    ],
    lost: [(1, 6), (5, 7)],
    moves_to: [5, 3],
};

/// Assert that two regions of 30 leaves that trade places can be looked up
/// from everywhere in the end, while the nodes in `stirred` go on announcing
/// changes.
async fn regions_that_trade_places_are_found_again(
    trade: Trade,
    notice: Notice,
    stirred: &[usize],
) {
    let leaves = 30;
    let heads = trade.lost.map(|(_, head)| head);
    let first = 1 + trade.edges.iter().map(|e| e.0.max(e.1)).max().unwrap();
    let mut edges = trade.edges.to_vec();
    edges.extend((0..2 * leaves).map(|i| (heads[i % 2], first + i)));
    let spare = [0, 1].map(|i| (trade.moves_to[i], heads[i]));
    let mut nodes = mesh(first + 2 * leaves, &edges, &spare).await;
    let hang_from = |nodes: &[TestNode]| {
        let parents = parents(nodes);
        heads.map(|head| parents[head])
    };
    let before = trade.lost.map(|(upper, _)| upper);
    assert_eq!(hang_from(&nodes), before, "setup: before the trade");

    let healing = lose_links(&mut nodes, &trade.lost, notice, MESH_SECS, stirred).await;
    eprintln!(
        "trade {:?} {notice:?} stirred {stirred:?}: refused {}, healed {:?}, left {}",
        trade.lost,
        healing.refused,
        healing.healed,
        healing.left.len()
    );
    assert_eq!(hang_from(&nodes), trade.moves_to, "the regions traded");
    assert!(healing.refused > 0, "control: the guard refused something");
    assert_found(&healing.left);
    cleanup_nodes(&mut nodes).await;
}

/// Assert that a moved region of 30 leaves was refused as an echo, so the
/// guard was in play, and could be looked up from everywhere in the end.
async fn a_moved_region_is_found_again(above: usize, across: usize, notice: Notice) {
    let healing = region_moves(30, above, across, notice).await;
    assert!(healing.refused > 0, "control: the guard refused something");
    assert_found(&healing.left);
}

#[tokio::test]
#[ignore = "long-running (about 20 s); run explicitly with --ignored"]
async fn a_region_that_moves_under_another_child_is_found_again_when_both_ends_notice_together() {
    a_moved_region_is_found_again(0, 1, Notice::Together).await;
}

#[tokio::test]
#[ignore = "long-running (about 20 s); run explicitly with --ignored"]
async fn a_region_that_moves_under_another_child_is_found_again_when_the_root_side_notices_first() {
    a_moved_region_is_found_again(0, 1, Notice::RootSide).await;
}

#[tokio::test]
#[ignore = "long-running (about 20 s); run explicitly with --ignored"]
async fn a_region_that_moves_under_another_child_is_found_again_when_the_far_side_notices_first() {
    a_moved_region_is_found_again(0, 1, Notice::FarSide).await;
}

#[tokio::test]
async fn a_region_that_moves_two_hops_below_the_root_is_found_again_when_both_ends_notice_together()
{
    a_moved_region_is_found_again(2, 2, Notice::Together).await;
}

#[tokio::test]
async fn a_region_that_moves_two_hops_below_the_root_is_found_again_when_the_root_side_notices_first()
 {
    a_moved_region_is_found_again(2, 2, Notice::RootSide).await;
}

#[tokio::test]
async fn a_region_that_moves_two_hops_below_the_root_is_found_again_when_the_far_side_notices_first()
 {
    a_moved_region_is_found_again(2, 2, Notice::FarSide).await;
}

#[tokio::test]
#[ignore = "long-running (about 60 s); run explicitly with --ignored"]
async fn two_regions_that_trade_places_between_two_children_of_one_node_are_found_again_when_both_ends_notice_together()
 {
    regions_that_trade_places_are_found_again(AT_ONE_NODE, Notice::Together, &[]).await;
}

#[tokio::test]
#[ignore = "long-running (about 60 s); run explicitly with --ignored"]
async fn two_regions_that_trade_places_between_two_children_of_one_node_are_found_again_when_the_root_side_notices_first()
 {
    regions_that_trade_places_are_found_again(AT_ONE_NODE, Notice::RootSide, &[]).await;
}

#[tokio::test]
#[ignore = "long-running (about 60 s); run explicitly with --ignored"]
async fn two_regions_that_trade_places_between_two_children_of_one_node_are_found_again_when_the_far_side_notices_first()
 {
    regions_that_trade_places_are_found_again(AT_ONE_NODE, Notice::FarSide, &[]).await;
}

#[tokio::test]
#[ignore = "long-running (about 60 s); run explicitly with --ignored"]
async fn two_regions_that_trade_places_between_children_of_different_nodes_are_found_again_when_both_ends_notice_together()
 {
    regions_that_trade_places_are_found_again(AT_TWO_NODES, Notice::Together, &[]).await;
}

#[tokio::test]
#[ignore = "long-running (about 60 s); run explicitly with --ignored"]
async fn two_regions_that_trade_places_between_children_of_different_nodes_are_found_again_when_the_root_side_notices_first()
 {
    regions_that_trade_places_are_found_again(AT_TWO_NODES, Notice::RootSide, &[]).await;
}

#[tokio::test]
#[ignore = "long-running (about 60 s); run explicitly with --ignored"]
async fn two_regions_that_trade_places_between_children_of_different_nodes_are_found_again_when_the_far_side_notices_first()
 {
    regions_that_trade_places_are_found_again(AT_TWO_NODES, Notice::FarSide, &[]).await;
}

/// The far sides notice first here and in the next test, so each refused
/// child's filter matches the one it was last sent. Each of the two then
/// announces a small change more often than its wait lasts.
#[tokio::test]
#[ignore = "long-running (about 60 s); run explicitly with --ignored"]
async fn two_regions_that_trade_places_between_two_children_of_one_node_are_found_again_although_both_children_go_on_announcing()
 {
    regions_that_trade_places_are_found_again(AT_ONE_NODE, Notice::FarSide, &[1, 3]).await;
}

#[tokio::test]
#[ignore = "long-running (about 60 s); run explicitly with --ignored"]
async fn two_regions_that_trade_places_between_children_of_different_nodes_are_found_again_although_both_children_go_on_announcing()
 {
    regions_that_trade_places_are_found_again(AT_TWO_NODES, Notice::FarSide, &[1, 5]).await;
}

/// The far side notices first, so the root holds the moved child's filter for
/// matching the one it last sent. While it does, the child loses its side of
/// the link and dials the root from a new address, and its new peering repeats
/// the announce.
#[tokio::test]
async fn a_moved_region_is_found_again_when_its_new_ancestor_is_redialed_while_the_filter_is_held()
{
    let mut nodes = moving_region(30, 0, 1).await;
    let (root, head, child) = (0, 1, 2);
    let addrs = [root, head, child].map(|i| *nodes[i].node.node_addr());
    nodes[head].node.remove_active_peer(&addrs[root]);
    for _ in 0..NOTICE_GAP_SECS {
        second(&mut nodes).await;
    }
    nodes[root].node.remove_active_peer(&addrs[head]);
    for _ in 0..40 {
        second(&mut nodes).await;
    }
    let holds = |nodes: &[TestNode]| {
        let bloom = &nodes[root].node.bloom_state;
        bloom.held_filter(&addrs[child]).is_some()
    };
    assert!(holds(&nodes), "setup: the root holds the child's filter");

    let link = |nodes: &[TestNode]| {
        nodes[root]
            .node
            .get_peer(&addrs[child])
            .map(|p| p.link_id())
    };
    let before = link(&nodes);
    redial_from_new_address(&mut nodes, child, root).await;
    for _ in 0..5 {
        second(&mut nodes).await;
    }
    let after = link(&nodes);
    assert!(after.is_some(), "setup: the child is linked again");
    assert_ne!(after, before, "setup: the redial took the peering over");
    assert!(holds(&nodes), "the root holds the filter announced again");
    // The root settles a redial by moving the link onto the new session, which
    // sends the child nothing again: a filter of the root's that changes is
    // what gives the child, whose peering is new, the root's side of the mesh.
    stir(&mut nodes[root].node);
    for _ in 0..SETTLE_SECS {
        second(&mut nodes).await;
    }
    assert_eq!(parents(&nodes)[head], child, "the region moved");
    assert_found(&unreachable(&nodes));
    cleanup_nodes(&mut nodes).await;
}

/// The edges of a connected random mesh of `n` nodes: a random tree and
/// `extra` further links.
fn random_edges(rng: &mut rand::rngs::StdRng, n: usize, extra: usize) -> Vec<(usize, usize)> {
    let mut edges: Vec<(usize, usize)> = (1..n).map(|i| (rng.random_range(0..i), i)).collect();
    while edges.len() < n - 1 + extra {
        let (a, b) = (rng.random_range(0..n), rng.random_range(0..n));
        let edge = (a.min(b), a.max(b));
        if a != b && !edges.contains(&edge) {
            edges.push(edge);
        }
    }
    edges
}

/// Whether the mesh of `n` nodes stays in one piece without the link `cut`.
fn stays_whole(n: usize, edges: &[(usize, usize)], cut: (usize, usize)) -> bool {
    let mut seen = vec![false; n];
    let mut next = vec![cut.0];
    seen[cut.0] = true;
    while let Some(x) = next.pop() {
        for &(a, b) in edges.iter().filter(|e| **e != cut) {
            for (u, v) in [(a, b), (b, a)] {
                if u == x && !seen[v] {
                    seen[v] = true;
                    next.push(v);
                }
            }
        }
    }
    seen.iter().all(|s| *s)
}

/// The converged random mesh of 50 nodes that `seed` gives, and its links.
///
/// The nodes do not re-evaluate their parents every minute as they do by
/// default. Such a switch moves a region of its own and leaves a few pairs
/// unreachable for some seconds with the guard on or off, so one shortly
/// before the end of a run would read as a region never found.
async fn random_mesh(extra: usize, seed: u64) -> (Vec<TestNode>, Vec<(usize, usize)>) {
    let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
    let edges = random_edges(&mut rng, 50, extra);
    let mut config = crate::config::Config::default();
    config.node.tree.reeval_interval_secs = 0;
    let mut nodes = Vec::new();
    for _ in 0..50 {
        let secret: [u8; 32] = std::array::from_fn(|_| rng.random());
        let id = Identity::from_secret_bytes(&secret).unwrap();
        nodes.push(node_as(id, config.clone(), 1280).await);
    }
    let mut nodes = converge_nodes(nodes, &edges).await;
    drain_all_packets(&mut nodes, false).await;
    (nodes, edges)
}

/// Lose the link above `lower` in the mesh `seed` gives, or above the root's
/// child with the most nodes behind it when `lower` is `None`. `None` when
/// that link is not there or losing it splits the mesh.
async fn cut_in_random_mesh(
    extra: usize,
    seed: u64,
    lower: Option<usize>,
    notice: Notice,
) -> Option<Healing> {
    let (mut nodes, edges) = random_mesh(extra, seed).await;
    let parents = parents(&nodes);
    let lower = lower.unwrap_or_else(|| {
        let behind = |k: usize| {
            let addr = *nodes[k].node.node_addr();
            let below = |t: &&TestNode| {
                let coords = t.node.tree_state().my_coords();
                coords.node_addrs().any(|a| *a == addr)
            };
            nodes.iter().filter(below).count()
        };
        let root = root(&parents);
        (0..nodes.len())
            .filter(|i| *i != root && parents[*i] == root)
            .max_by_key(|i| behind(*i))
            .expect("the root has a child")
    });
    let upper = parents[lower];
    let cut = (upper.min(lower), upper.max(lower));
    let mut healing = None;
    if upper != lower && stays_whole(nodes.len(), &edges, cut) {
        healing = Some(lose_links(&mut nodes, &[(upper, lower)], notice, MESH_SECS, &[]).await);
    }
    cleanup_nodes(&mut nodes).await;
    healing
}

/// The node that is its own parent.
fn root(parents: &[usize]) -> usize {
    (0..parents.len())
        .find(|i| parents[*i] == *i)
        .expect("a root")
}

/// Run each of `cuts` (extra links, seed, the node below the lost link) and
/// assert that enough of them met the guard and none left a pair unreachable.
async fn no_cut_leaves_a_pair_unreachable(
    cuts: impl IntoIterator<Item = (usize, u64, Option<usize>)>,
    notice: Notice,
    ran_at_least: usize,
) {
    let (mut ran, mut refused, mut slowest, mut broken) = (0, 0, None, Vec::new());
    for (extra, seed, lower) in cuts {
        let Some(healing) = cut_in_random_mesh(extra, seed, lower, notice).await else {
            continue;
        };
        ran += 1;
        refused += u64::from(healing.refused > 0);
        slowest = slowest.max(healing.healed.map(|at| (at, extra, seed, lower)));
        if !healing.left.is_empty() {
            broken.push((extra, seed, lower, healing.left.len()));
        }
    }
    eprintln!(
        "{notice:?}: {ran} cuts, {refused} with a refusal; \
         slowest to heal (s, extra links, seed, node cut): {slowest:?}"
    );
    assert!(ran >= ran_at_least, "control: only {ran} cuts ran");
    assert!(refused > 0, "control: the guard refused something");
    assert_eq!(broken, [], "(extra links, seed, node cut, pairs lost)");
}

/// The root loses its largest branch in each of 30 random meshes.
async fn a_random_mesh_heals(notice: Notice) {
    let cuts = [15, 40]
        .into_iter()
        .flat_map(|extra| (0..15).map(move |seed| (extra, seed, None)));
    no_cut_leaves_a_pair_unreachable(cuts, notice, 20).await;
}

/// Each tree link of three random meshes is lost in turn.
async fn each_tree_link_heals(notice: Notice) {
    let cuts = (0..3).flat_map(|seed| (0..50).map(move |lower| (40, seed, Some(lower))));
    no_cut_leaves_a_pair_unreachable(cuts, notice, 100).await;
}

#[tokio::test]
#[ignore = "long-running (minutes); run explicitly with --ignored"]
async fn random_meshes_whose_root_loses_its_largest_branch_heal_when_both_ends_notice_together() {
    a_random_mesh_heals(Notice::Together).await;
}

#[tokio::test]
#[ignore = "long-running (minutes); run explicitly with --ignored"]
async fn random_meshes_whose_root_loses_its_largest_branch_heal_when_the_root_side_notices_first() {
    a_random_mesh_heals(Notice::RootSide).await;
}

#[tokio::test]
#[ignore = "long-running (minutes); run explicitly with --ignored"]
async fn random_meshes_whose_root_loses_its_largest_branch_heal_when_the_far_side_notices_first() {
    a_random_mesh_heals(Notice::FarSide).await;
}

#[tokio::test]
#[ignore = "long-running (minutes); run explicitly with --ignored"]
async fn random_meshes_that_lose_any_one_tree_link_heal_when_both_ends_notice_together() {
    each_tree_link_heals(Notice::Together).await;
}

#[tokio::test]
#[ignore = "long-running (minutes); run explicitly with --ignored"]
async fn random_meshes_that_lose_any_one_tree_link_heal_when_the_root_side_notices_first() {
    each_tree_link_heals(Notice::RootSide).await;
}

#[tokio::test]
#[ignore = "long-running (minutes); run explicitly with --ignored"]
async fn random_meshes_that_lose_any_one_tree_link_heal_when_the_far_side_notices_first() {
    each_tree_link_heals(Notice::FarSide).await;
}
