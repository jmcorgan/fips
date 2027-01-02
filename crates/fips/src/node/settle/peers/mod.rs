//! What the node holds of its peers, in one owner.
//!
//! [`PeerTable`] holds the authenticated peers, the settlement core, the links,
//! the handshakes in flight, the dials still connecting, the pending redials,
//! the session indices and the peer each names, the links' numbers, and what is
//! kept beside the links' path machines. It decides and never acts: it
//! opens no connection, sends nothing, reads no clock and logs nothing, and
//! names no part of the node. What needs any of those is given to it, or is
//! left to the caller. So nothing of these changes but by a method here, and a
//! method that changes the core rebuilds what is cached of it. Two of its calls
//! of an active peer, which build a peer and move one onto another session,
//! have the peer read the peer clock itself.

mod connects;
mod handshakes;
mod links;
mod listings;
mod machines;
mod maps;
mod paths;
mod routing;
mod step;
mod writers;

#[cfg(unix)]
use std::collections::HashSet;
use std::ops::Deref;

use crate::node::rate_limit::HandshakeRateLimiter;
use crate::node::settle::Core;
use crate::peer::{ActivePeer, PeerInstant};
use crate::utils::index::IndexAllocator;
use fips_core::identity::NodeAddr;
use fips_core::proto::rekey::RecordStore;
use fips_core::transport::LinkId;

pub(in crate::node) use connects::PendingConnect;
pub(in crate::node) use links::{LinkTable, pair};
#[cfg(test)]
pub(in crate::node) use links::{Paths, recorded};
pub(in crate::node) use listings::Feed;
#[cfg(test)]
pub(in crate::node) use listings::{
    BEACON_SILENCE, HEARD_REOFFER, LISTED_MAX, Listings, MDNS_REOFFER,
};
pub(in crate::node) use machines::Lent;
pub(in crate::node) use maps::{BindMap, HandshakeMap, PeerMap, Redial, RedialMap};
pub(in crate::node) use paths::{PathDriver, PathSteps, pathed};
#[cfg(any(test, debug_assertions))]
pub(in crate::node) use step::{current, last};

/// The node's peers.
///
/// The peers are read through `Deref`, as the map they are in is. There is no
/// `DerefMut`: a change to one is a method, named for what happened.
pub(in crate::node) struct PeerTable {
    /// The authenticated peers, by their verified address.
    peers: PeerMap,
    /// The settlement core's table, the one copy of each of its parts the
    /// node holds ([`Core`]). Its link records are those the link table's index
    /// is derived from (`links`). Its handshake legs are those in flight: each
    /// dial's and each answer's msg1, resend schedule, deadline and the session
    /// index lease it holds, keyed by the link table's number for its link; a
    /// dial's msg2 is found by the index its msg1 carried. Its restart gates
    /// remember of each peer identity when its last accepted restart or
    /// replacement of a heard peering stamped the dampener, the ephemerals of
    /// the msg1s that promoted a peering not yet heard from, and its link
    /// sessions that ended without one authenticated frame, which drive the
    /// msg1 refusal, with the msg1s that refusal has refused, for the lines
    /// that report them; keyed on identity and held here rather than on
    /// [`ActivePeer`], because the teardown, replacement or removal they bound
    /// destroys the peer entry itself.
    core: Core,
    /// The active links, with the lookup of the link at a pair.
    links: LinkTable,
    /// The node's entries for the handshakes in flight, keyed by `LinkId`:
    /// each one's Noise crypto and the bookkeeping the settlement core's leg
    /// does not hold. An entry is added at a dial or at the answer of a msg1
    /// and dropped when its handshake is promoted, given up or reaped. A
    /// handshake's resends and deadline are its leg's, which `core` holds.
    handshakes: HandshakeMap,
    /// The dials whose connection is not open yet, in the order they asked for
    /// it. Each has its link and its handshake's entry already.
    connects: Vec<PendingConnect>,
    /// The pending redials, one per held identity at most: a cache of
    /// `core`'s, by each leg's link and index, rebuilt after every step.
    redials: RedialMap,
    /// How many inputs of each kind the core was handed, by the input's name
    /// (test builds only).
    #[cfg(test)]
    inputs: std::collections::BTreeMap<&'static str, u64>,
    /// The session indices that are out, each drawn for a handshake or a
    /// rekey and given back when its lease goes.
    indices: IndexAllocator,
    /// The next link's number.
    next_link: u64,
    /// The replay record of each closed link, under the peer's address and
    /// startup epoch, handed to the next link with that peer at that epoch.
    /// Held here because closing a link destroys its peer entry.
    records: RecordStore<PeerInstant>,
    /// Rate limiter for msg1 processing (DoS protection).
    limiter: HandshakeRateLimiter,
    /// Our session indices, each with the peer whose session uses it: what an
    /// established frame is found by.
    by_index: BindMap,
    /// The session indices whose receive cipher and replay window a decrypt
    /// worker holds. A frame naming one goes to the workers; any other is opened
    /// by its peer's rekey machine.
    #[cfg(unix)]
    on_workers: HashSet<u32>,
    /// The buffer the links' rekey machines open frames into, kept across frames
    /// so an open reuses its allocation. Its contents mean nothing between
    /// calls.
    open_buf: Vec<u8>,
    /// What is kept beside the links' path machines: the connections a machine
    /// asked for and those left to close, the wake, the carrier readings and what
    /// the node's sources list.
    paths: PathDriver,
    /// The mutation lane's break `TreeCarryAcrossRestart`: the peer a
    /// restart's removal took out, and when it was last sent a tree
    /// announce, for the install that follows to carry.
    tree_carry: Option<(NodeAddr, Option<u64>)>,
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
    /// The table of a node with no peers, which decides by `core`, keeps the
    /// replay records of closed links in `records` and admits msg1s by
    /// `limiter`.
    pub(in crate::node) fn new(
        core: Core,
        records: RecordStore<PeerInstant>,
        limiter: HandshakeRateLimiter,
    ) -> Self {
        Self {
            peers: PeerMap::default(),
            core,
            links: LinkTable::default(),
            handshakes: HandshakeMap::default(),
            connects: Vec::new(),
            redials: RedialMap::default(),
            #[cfg(test)]
            inputs: std::collections::BTreeMap::new(),
            indices: IndexAllocator::new(),
            next_link: 1,
            records,
            limiter,
            by_index: BindMap::default(),
            #[cfg(unix)]
            on_workers: HashSet::new(),
            open_buf: Vec::new(),
            paths: PathDriver::default(),
            tree_carry: None,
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

    /// The peer at `addr`, to update, for the few changes that no method here
    /// makes yet; `../tests/writers.rs` lists them.
    pub(in crate::node) fn get_mut(&mut self, addr: &NodeAddr) -> Option<&mut ActivePeer> {
        self.peers.get_mut(addr)
    }

    /// Every peer, to update in place (test builds only).
    #[cfg(test)]
    pub(in crate::node) fn values_mut(
        &mut self,
    ) -> std::collections::hash_map::ValuesMut<'_, NodeAddr, ActivePeer> {
        self.peers.values_mut()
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
