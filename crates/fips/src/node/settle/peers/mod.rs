//! Everything the node holds of its peers, in one owner.
//!
//! [`PeerTable`] holds the authenticated peers. It decides and never acts: it
//! opens no connection, sends nothing, reads no clock and logs nothing, and
//! names no part of the node. What needs any of those is given to it, or is
//! left to the caller.

mod links;
mod maps;

use std::ops::Deref;

use crate::peer::ActivePeer;
use fips_core::identity::NodeAddr;

pub(in crate::node) use links::{LinkTable, pair};
#[cfg(test)]
pub(in crate::node) use links::{Paths, recorded};
pub(in crate::node) use maps::{BindMap, HandshakeMap, PeerMap, Redial, RedialMap};

/// The node's peers.
///
/// The peers are read through `Deref`, as the map they are in is. A change to
/// one goes through [`PeerTable::get_mut`] and its like, and there is no
/// `DerefMut`.
#[derive(Default)]
pub(in crate::node) struct PeerTable {
    /// The authenticated peers, by their verified address.
    peers: PeerMap,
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

    /// The peer map itself, for a test that writes it past its writers.
    /// Marks the map planted.
    #[cfg(test)]
    pub(in crate::node) fn raw(&mut self) -> &mut std::collections::HashMap<NodeAddr, ActivePeer> {
        self.peers.raw()
    }
}
