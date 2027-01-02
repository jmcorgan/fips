//! What the routing parts keep in a peer's record: the peer's place in the
//! spanning tree, when this node last announced its own place to it and whether
//! it owes it an announce, and the filter the peer last sent.
//!
//! It is the routing parts' state, filed with the peer because it goes with the
//! peer. They read it from the peer and change it by these methods alone.
//!
//! Two other places write it, for a change of the peer itself. What a transition
//! resets in the peer's record ([`PeerTable::settle`], `../../../peer/data.rs`)
//! has the filter and the place in the tree among it, and owes the peer an
//! announce. And a new peer is given the least time between announces, and when
//! it was last sent one where that is carried over, before it is installed
//! (`../exec/install.rs`).

use fips_core::identity::NodeAddr;

use super::PeerTable;
use crate::proto::bloom::BloomFilter;
use crate::proto::stp::{ParentDeclaration, TreeCoordinate};

impl PeerTable {
    /// Whether `peer` may be sent a tree announce at `now_ms`. One that may not
    /// yet is owed it from here on ([`PeerTable::owe_tree`]). `None` when no
    /// such peer is held.
    pub(in crate::node) fn may_announce_tree(
        &mut self,
        peer: &NodeAddr,
        now_ms: u64,
    ) -> Option<bool> {
        let held = self.peers.get_mut(peer)?;
        let may = held.can_send_tree_announce(now_ms);
        if !may {
            held.mark_tree_announce_pending();
        }
        Some(may)
    }

    /// `peer` was sent a tree announce at `now_ms`, and is owed none.
    pub(in crate::node) fn announced_tree(&mut self, peer: &NodeAddr, now_ms: u64) {
        if let Some(held) = self.peers.get_mut(peer) {
            held.record_tree_announce_sent(now_ms);
        }
    }

    /// `peer` is owed a tree announce, which a later tick sends.
    pub(in crate::node) fn owe_tree(&mut self, peer: &NodeAddr) {
        if let Some(held) = self.peers.get_mut(peer) {
            held.mark_tree_announce_pending();
        }
    }

    /// Every peer but `except` is owed a tree announce.
    pub(in crate::node) fn owe_tree_all(&mut self, except: Option<&NodeAddr>) {
        for (addr, held) in self.peers.iter_mut() {
            if Some(addr) != except {
                held.mark_tree_announce_pending();
            }
        }
    }

    /// `peer` declared its place in the tree, heard at `now_ms`.
    pub(in crate::node) fn place_in_tree(
        &mut self,
        peer: &NodeAddr,
        declaration: ParentDeclaration,
        ancestry: TreeCoordinate,
        now_ms: u64,
    ) {
        if let Some(held) = self.peers.get_mut(peer) {
            held.update_tree_position(declaration, ancestry, now_ms);
        }
    }

    /// `peer` sent `filter` under `sequence`, heard at `now_ms`. Returns the
    /// filter it replaces, if there was one.
    pub(in crate::node) fn store_filter(
        &mut self,
        peer: &NodeAddr,
        filter: BloomFilter,
        sequence: u64,
        now_ms: u64,
    ) -> Option<BloomFilter> {
        let held = self.peers.get_mut(peer)?;
        held.update_filter(filter, sequence, now_ms)
    }

    /// The mutation lane's break `TreeCarryAcrossRestart`: keep when `peer`, which
    /// a restart removes, was last sent a tree announce, for the install that
    /// follows to take.
    pub(in crate::node) fn carry_tree(&mut self, peer: &NodeAddr) {
        let held = self.peers.get(peer);
        self.tree_carry = held.map(|held| (*peer, held.last_tree_announce_sent_ms()));
    }

    /// Take what [`PeerTable::carry_tree`] kept, if it is of `peer`.
    pub(in crate::node) fn carried_tree(&mut self, peer: &NodeAddr) -> Option<Option<u64>> {
        let (of, sent) = self.tree_carry.take()?;
        (of == *peer).then_some(sent)
    }
}
