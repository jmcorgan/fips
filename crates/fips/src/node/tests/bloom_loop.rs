//! A whole mesh in which one node goes on taking a peer for its tree child
//! after that peer moved below another node. The peer then returns the filters
//! it is sent, the tree closes the loop, and an entry that leaves the mesh
//! would go round it for ever. Entries leave and join every second here, and
//! what the root claims is compared with what is there.
//!
//! The root is node 0, with the children 1, 2 and 3. Node 4 hangs from 2 and is
//! linked to 1, which holds it for a child: 0, 2, 4, 1, 0 is the loop.

use super::bloom_moved::second;
use super::spanning_tree::*;
use super::*;
use crate::node::diag::TreeRole;
use crate::proto::bloom::{BloomFilter, Standing};
use std::collections::VecDeque;

/// Seconds an entry that left may need on its way out of an honest tree.
const OUT_SECS: u64 = 20;

/// Seconds a new entry may need to reach the root.
const IN_SECS: u64 = 5;

/// Entries replaced each second, of [`ENTRIES`].
const CHURN: usize = 3;
const ENTRIES: usize = 400;

/// How many of a hundred entries that left the root may claim by chance: one of
/// the thirty at the start of a test is three.
const BY_CHANCE: usize = 5;

struct Mesh {
    nodes: Vec<TestNode>,
    /// Leaves with their host and when they joined, oldest first.
    live: VecDeque<(NodeAddr, usize, u64)>,
    gone: Vec<(NodeAddr, u64)>,
    joined: u32,
    now: u64,
}

impl Mesh {
    /// The settled mesh; the child echo guard is off at the nodes in `off`.
    async fn new(off: &[usize]) -> Self {
        let mut ids: Vec<Identity> = (0..9).map(|_| Identity::generate()).collect();
        // The root is the node with the smallest address.
        ids.sort_by_key(|i| *i.node_addr());
        let mut nodes = Vec::new();
        for (i, id) in ids.into_iter().enumerate() {
            let mut config = crate::config::Config::default();
            if off.contains(&i) {
                config.node.bloom.child_echo_threshold = 1.0;
            }
            nodes.push(node_as(id, config, 1280).await);
        }
        let edges = [
            (0, 1),
            (0, 2),
            (0, 3),
            (2, 4),
            (1, 5),
            (2, 6),
            (3, 7),
            (3, 8),
        ];
        let mut nodes = converge_nodes(nodes, &edges).await;
        drain_all_packets(&mut nodes, false).await;
        let mut nodes = converge_nodes(nodes, &[(1, 4)]).await;
        drain_all_packets(&mut nodes, false).await;
        let mut mesh = Self {
            nodes,
            live: VecDeque::new(),
            gone: Vec::new(),
            joined: 0,
            now: 0,
        };
        for _ in 0..ENTRIES {
            mesh.join();
        }
        mesh.seconds(30).await;
        assert!(mesh.is_clean(), "setup");
        mesh
    }

    fn join(&mut self) {
        let mut bytes = [0x5A; 16];
        bytes[..4].copy_from_slice(&self.joined.to_le_bytes());
        let host = 5 + self.joined as usize % 4;
        self.joined += 1;
        let addr = NodeAddr::from_bytes(bytes);
        let state = &mut self.nodes[host].node.bloom_state;
        state.add_leaf_dependent(addr);
        state.note_inbound_change();
        self.live.push_back((addr, host, self.now));
    }

    async fn seconds(&mut self, n: u64) {
        for _ in 0..n {
            self.now += 1;
            for _ in 0..CHURN {
                let (addr, host, _) = self.live.pop_front().unwrap();
                let state = &mut self.nodes[host].node.bloom_state;
                assert!(state.remove_leaf_dependent(&addr));
                state.note_inbound_change();
                self.gone.push((addr, self.now));
                self.join();
            }
            second(&mut self.nodes).await;
        }
    }

    /// Node 1 takes node 4 for its child and never learns better: whatever
    /// node 4 announces is older than the declaration held.
    fn hold_wrongly(&mut self) {
        let [us, child] = [1, 4].map(|i| *self.nodes[i].node.node_addr());
        let above = self.nodes[1].node.tree_state().my_coords().clone();
        let path = std::iter::once(child).chain(above.node_addrs().copied());
        let ancestry = crate::proto::stp::TreeCoordinate::from_addrs(path.collect()).unwrap();
        let false_one = crate::proto::stp::ParentDeclaration::new(child, us, 1 << 40, 0);
        let node = &mut self.nodes[1].node;
        assert!(node.tree_state.update_peer(false_one, ancestry));
        assert_eq!(node.tree_role(&child), TreeRole::Child);
    }

    /// Everything the root merges.
    fn root(&self) -> BloomFilter {
        let root = &self.nodes[0].node;
        root.bloom_state
            .compute_outgoing_filter(&make_node_addr(201), &root.peer_inbound_filters())
    }

    /// How many of a hundred entries that left [`OUT_SECS`] ago or longer the
    /// root still claims. It claims one of two thousand others by chance.
    fn stale(&self) -> usize {
        let root = self.root();
        let left = self.gone.iter().filter(|(_, at)| at + OUT_SECS <= self.now);
        let (all, held) = left.fold((0, 0), |(all, held), (addr, _)| {
            (all + 1, held + usize::from(root.contains(addr)))
        });
        (100 * held + all / 2) / all.max(1)
    }

    /// How many entries the root does not claim although they are there.
    fn missing(&self) -> usize {
        let root = self.root();
        self.live
            .iter()
            .filter(|(addr, _, at)| at + IN_SECS <= self.now && !root.contains(addr))
            .count()
    }

    /// The root claims what is there and nothing that left.
    fn is_clean(&self) -> bool {
        self.stale() <= BY_CHANCE && self.missing() == 0
    }

    /// The wrong child is still where it is, and still held.
    async fn cleanup(mut self) {
        let [x, y] = [2, 4].map(|i| *self.nodes[i].node.node_addr());
        assert_eq!(
            self.nodes[4].node.tree_state().my_declaration().parent_id(),
            &x
        );
        assert_eq!(self.nodes[1].node.tree_role(&y), TreeRole::Child);
        cleanup_nodes(&mut self.nodes).await;
    }
}

/// Of the entries that left while the loop stood, how many go round when no
/// node looks out for it. What the other tests find gone was there to find.
#[tokio::test]
async fn without_the_guard_entries_that_left_the_mesh_go_round_a_loop_for_ever() {
    let mut mesh = Mesh::new(&[0, 1, 2, 3, 4, 5, 6, 7, 8]).await;
    mesh.hold_wrongly();
    mesh.seconds(120).await;
    // Of those that left since the loop began, and the 30 seconds before.
    let stale = mesh.stale();
    assert!(stale > 60, "{stale} of a hundred");
    mesh.cleanup().await;
}

#[tokio::test]
async fn a_node_that_holds_a_wrong_child_lets_nothing_go_round_through_it() {
    let mut mesh = Mesh::new(&[]).await;
    mesh.hold_wrongly();
    let mut found = Vec::new();
    for _ in 0..12 {
        mesh.seconds(10).await;
        found.push((mesh.stale(), mesh.missing(), mesh.is_clean()));
    }
    assert!(found[2..].iter().all(|now| now.2), "{found:?}");
    let y = *mesh.nodes[4].node.node_addr();
    assert_eq!(
        mesh.nodes[1].node.bloom_state.child_standing(&y),
        Some(Standing::Elsewhere)
    );
    mesh.cleanup().await;
}

#[tokio::test]
async fn the_root_clears_a_loop_below_a_child_that_does_not_look_out_for_it() {
    // Only the root looks out.
    let mut mesh = Mesh::new(&[1, 2, 3, 4, 5, 6, 7, 8]).await;
    mesh.hold_wrongly();
    let pauses = |mesh: &Mesh| mesh.nodes[0].node.metrics().bloom.child_pauses.get();
    while pauses(&mesh) == 0 {
        mesh.seconds(1).await;
        assert!(mesh.now < 330, "no pause; {} stale", mesh.stale());
    }
    // One more trip round the loop.
    mesh.seconds(5).await;
    let u = *mesh.nodes[1].node.node_addr();
    assert_eq!(
        mesh.nodes[0].node.bloom_state.child_standing(&u),
        Some(Standing::Tainted),
        "the loop stands"
    );
    assert!(mesh.is_clean(), "{} {}", mesh.stale(), mesh.missing());
    mesh.cleanup().await;
}
