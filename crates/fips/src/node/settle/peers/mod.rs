//! Everything the node holds of its peers, in one owner.
//!
//! [`PeerTable`] holds the authenticated peers, the session indices that are
//! out and the links' numbers. It decides and never acts: it opens no
//! connection, sends nothing, reads no clock and logs nothing, and names no part
//! of the node. What needs any of those is given to it, or is left to the
//! caller. Two of its calls of an active peer, which build a peer and move one
//! onto another session, have the peer read the peer clock itself.

mod links;
mod machines;
mod maps;

use std::ops::Deref;

use crate::peer::ActivePeer;
use crate::utils::index::IndexAllocator;
use fips_core::identity::NodeAddr;
use fips_core::transport::LinkId;

pub(in crate::node) use links::{LinkTable, pair};
#[cfg(test)]
pub(in crate::node) use links::{Paths, recorded};
pub(in crate::node) use machines::Lent;
pub(in crate::node) use maps::{BindMap, HandshakeMap, PeerMap, Redial, RedialMap};

/// The node's peers.
///
/// The peers are read through `Deref`, as the map they are in is. A change to
/// one goes through [`PeerTable::get_mut`] and its like, and there is no
/// `DerefMut`.
pub(in crate::node) struct PeerTable {
    /// The authenticated peers, by their verified address.
    peers: PeerMap,
    /// The session indices that are out, each drawn for a handshake or a
    /// rekey and given back when its lease goes.
    indices: IndexAllocator,
    /// The next link's number.
    next_link: u64,
}

impl Deref for PeerTable {
    type Target = PeerMap;

    fn deref(&self) -> &PeerMap {
        &self.peers
    }
}

impl<'a> IntoIterator for &'a PeerTable {
    type Item = (&'a NodeAddr, &'a ActivePeer);
    type IntoIter = std::collections::hash_map::Iter<'a, NodeAddr, ActivePeer>;

    fn into_iter(self) -> Self::IntoIter {
        self.peers.iter()
    }
}

impl PeerTable {
    /// The table of a node with no peers.
    pub(in crate::node) fn new() -> Self {
        Self {
            peers: PeerMap::default(),
            indices: IndexAllocator::new(),
            next_link: 1,
        }
    }

    /// A number no link of the node has had.
    pub(in crate::node) fn next_link_id(&mut self) -> LinkId {
        let id = LinkId::new(self.next_link);
        self.next_link += 1;
        id
    }

    /// A promotion's new peer, replacing any peer held at `addr`.
    pub(in crate::node) fn install(&mut self, addr: NodeAddr, peer: ActivePeer) {
        self.peers.install(addr, peer);
    }

    /// The peer at `addr`, taken out of the map.
    pub(in crate::node) fn take(&mut self, addr: &NodeAddr) -> Option<ActivePeer> {
        self.peers.take(addr)
    }

    /// The peer at `addr`, to update.
    pub(in crate::node) fn get_mut(&mut self, addr: &NodeAddr) -> Option<&mut ActivePeer> {
        self.peers.get_mut(addr)
    }

    /// Every peer, to update in place.
    pub(in crate::node) fn values_mut(
        &mut self,
    ) -> std::collections::hash_map::ValuesMut<'_, NodeAddr, ActivePeer> {
        self.peers.values_mut()
    }

    /// Every peer with its address, to update in place.
    pub(in crate::node) fn iter_mut(
        &mut self,
    ) -> std::collections::hash_map::IterMut<'_, NodeAddr, ActivePeer> {
        self.peers.iter_mut()
    }

    /// The number [`PeerTable::next_link_id`] gives next (test builds only).
    #[cfg(test)]
    pub(in crate::node) fn next_link(&self) -> u64 {
        self.next_link
    }

    /// The peer map itself, for a test that writes it past its writers.
    /// Marks the map planted.
    #[cfg(test)]
    pub(in crate::node) fn raw(&mut self) -> &mut std::collections::HashMap<NodeAddr, ActivePeer> {
        self.peers.raw()
    }
}
