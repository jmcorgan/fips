//! What the node keeps beside the links' path machines: the connections they
//! wait for, those their released paths left to close, when one next has work,
//! the carrier last read for each link, and what the node's sources list for each
//! peer. The machines themselves are the peers' own.

use std::collections::{HashMap, HashSet};

use fips_core::identity::NodeAddr;
use fips_core::proto::path::PathRef;
use fips_core::transport::{LinkId, TransportAddr, TransportId};

use super::listings::Listings;
use crate::peer::PeerInstant;

/// A connection a released path held, to close once the step that released
/// it is done. FRC-1203 forbids closing one the peer still sends on.
#[derive(Debug)]
pub(in crate::node) struct Closing {
    /// The local transport.
    pub(in crate::node) transport: TransportId,
    /// The peer's address on it.
    pub(in crate::node) addr: TransportAddr,
    /// The peer.
    pub(in crate::node) node: NodeAddr,
    /// The link whose path was released, which the close rule leaves out
    /// when the drain asks it again.
    pub(in crate::node) link: LinkId,
    /// Whether the peer was removed, which a transport that tracks peers
    /// needs to clear the connection's verification.
    pub(in crate::node) removed: bool,
}

/// The carrier last read on a transport for one link, kept across reads so
/// that a read steps that link only on a loss or a return.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Carrier {
    /// Carrier at the last reading.
    Up,
    /// No carrier at the last reading.
    Down,
    /// No carrier at the last reading, and a loss the link has not been told
    /// of may lie behind it: the transport has gone unread since, so the
    /// carrier may have come back and gone again, or it was read only for
    /// the carrier's return.
    Lapsed,
}

impl Carrier {
    /// The reading kept for `up` on a transport read for losses too, if
    /// `losses`, or for returns alone.
    fn read(up: bool, losses: bool) -> Self {
        match (up, losses) {
            (true, _) => Self::Up,
            (false, true) => Self::Down,
            (false, false) => Self::Lapsed,
        }
    }

    /// Whether a reading of `up` after the reading kept, `was`, is a loss or
    /// a return. A first reading of no carrier is a loss and a first reading
    /// of carrier is not a return. After a gap with no carrier kept, every
    /// reading is one: no carrier is a loss the gap may have hidden, and
    /// carrier is a return.
    fn edge(was: Option<Self>, up: bool) -> bool {
        match was {
            None | Some(Self::Up) => !up,
            Some(Self::Down) => up,
            Some(Self::Lapsed) => true,
        }
    }

    /// The reading kept for a link and transport a read leaves out, or `None`
    /// to drop it: a reading of carrier is dropped, so the next reading is a
    /// first one, and a reading of no carrier lapses.
    fn unread(self) -> Option<Self> {
        match self {
            Self::Up => None,
            Self::Down | Self::Lapsed => Some(Self::Lapsed),
        }
    }
}

/// The node's side of the links' path machines.
#[derive(Debug, Default)]
pub(in crate::node) struct PathDriver {
    /// The connections a machine asked for, with the peer whose machine
    /// asked, until they settle.
    connecting: Vec<(NodeAddr, PathRef)>,
    /// The connections released paths held, left to close.
    closing: Vec<Closing>,
    /// No later than the earliest instant at which some link's machine has
    /// work; `None` while none has any.
    wake: Option<PeerInstant>,
    /// The machines the path tick has stepped, for tests.
    #[cfg(test)]
    pub(in crate::node) polls: u64,
    /// The carrier last read for each link on each interface-bound transport
    /// it has a use for (`carrier_uses` in `../../handlers/path.rs`), to tell a loss or a return from
    /// no change at that link. It goes with the link or the transport.
    carrier: HashMap<(LinkId, TransportId), Carrier>,
    /// What the node's sources list for each linked peer, as candidates.
    pub(in crate::node) listings: Listings,
}

impl PathDriver {
    /// Whether the path tick has anything to do: a machine's wake, a
    /// connection to settle or one to close. A node with multipath disabled
    /// never has any, so its event loop does not run the tick.
    pub(in crate::node) fn armed(&self) -> bool {
        self.wake.is_some() || !self.connecting.is_empty() || !self.closing.is_empty()
    }

    /// Queue the connection at `to`, which a released path of `node`'s link
    /// `link` held, to close once the step that released it is done;
    /// `removed` says the release is part of the peer's removal.
    pub(in crate::node) fn close_later(
        &mut self,
        to: PathRef,
        node: NodeAddr,
        link: LinkId,
        removed: bool,
    ) {
        self.closing.push(Closing {
            transport: to.transport,
            addr: to.addr,
            node,
            link,
            removed,
        });
    }

    /// Take the connections left to close. One left while they are closed waits
    /// for the next take.
    pub(in crate::node) fn take_closing(&mut self) -> Vec<Closing> {
        std::mem::take(&mut self.closing)
    }

    /// `node`'s machine waits for the connection asked for at `to`.
    pub(in crate::node) fn wait_for(&mut self, node: NodeAddr, to: PathRef) {
        self.connecting.push((node, to));
    }

    /// Take the connections the machines wait for, in the order they were asked
    /// for. One still opening is put back ([`PathDriver::wait_for`]), and it
    /// and one asked for meanwhile wait for the next take.
    pub(in crate::node) fn take_waiting(&mut self) -> Vec<(NodeAddr, PathRef)> {
        std::mem::take(&mut self.connecting)
    }

    /// `node` is removed, and its machine waits for no connection.
    pub(in crate::node) fn forget_waiting(&mut self, node: &NodeAddr) {
        self.connecting.retain(|(waits, _)| waits != node);
    }

    /// Whether some machine's wake may be due at `now`.
    pub(in crate::node) fn due(&self, now: PeerInstant) -> bool {
        self.wake.is_some_and(|wake| wake <= now)
    }

    /// The machines due were stepped, and `next` is the earliest wake of all.
    pub(in crate::node) fn rewake(&mut self, next: Option<PeerInstant>) {
        self.wake = next;
    }

    /// Carrier is about to be read on the transports of `used`, each with the
    /// link it is read for. A reading kept of any other is dropped, unless
    /// `present` says its link and its transport are still there and it is of no
    /// carrier, which lapses.
    pub(in crate::node) fn lapse(
        &mut self,
        used: &HashSet<(LinkId, TransportId)>,
        present: impl Fn(LinkId, TransportId) -> bool,
    ) {
        self.carrier.retain(|key, kept| {
            if used.contains(key) {
                return true;
            }
            match kept.unread().filter(|_| present(key.0, key.1)) {
                Some(lapsed) => {
                    *kept = lapsed;
                    true
                }
                None => false,
            }
        });
    }

    /// Carrier was read as `up` on a transport for a link, `key`, which takes
    /// losses there too if `losses`. Returns whether that is a loss or a return
    /// for the link.
    pub(in crate::node) fn carrier_read(
        &mut self,
        key: (LinkId, TransportId),
        up: bool,
        losses: bool,
    ) -> bool {
        let was = self.carrier.insert(key, Carrier::read(up, losses));
        Carrier::edge(was, up)
    }

    /// The peer on the link `from` moved onto the link `to`: its carrier
    /// readings are kept, under `to`.
    pub(in crate::node) fn move_carrier(&mut self, from: LinkId, to: LinkId) {
        let keys: Vec<(LinkId, TransportId)> = self
            .carrier
            .keys()
            .filter(|(link, _)| *link == from)
            .copied()
            .collect();
        for key in keys {
            if let Some(reading) = self.carrier.remove(&key) {
                self.carrier.insert((to, key.1), reading);
            }
        }
    }

    /// The addresses on `transport` a connect or a close is waiting on, for
    /// tests that account for every open connection.
    #[cfg(test)]
    pub(in crate::node) fn waiting(&self, transport: TransportId) -> Vec<TransportAddr> {
        let connects = self
            .connecting
            .iter()
            .filter(|(_, to)| to.transport == transport)
            .map(|(_, to)| to.addr.clone());
        let closes = self
            .closing
            .iter()
            .filter(|c| c.transport == transport)
            .map(|c| c.addr.clone());
        connects.chain(closes).collect()
    }

    /// How many carrier readings are kept, for tests of when they go.
    #[cfg(test)]
    pub(in crate::node) fn readings(&self) -> usize {
        self.carrier.len()
    }

    /// The connections waited for on `node`'s behalf, for tests that read a
    /// peer's state whole.
    #[cfg(test)]
    pub(in crate::node) fn connects(&self, node: &NodeAddr) -> Vec<PathRef> {
        self.connecting
            .iter()
            .filter(|(n, _)| n == node)
            .map(|(_, to)| to.clone())
            .collect()
    }

    /// The closes queued for `node`, each as its pair and whether the peer
    /// was removed, for tests that read a peer's state whole.
    #[cfg(test)]
    pub(in crate::node) fn closes(&self, node: &NodeAddr) -> Vec<(PathRef, bool)> {
        self.closing
            .iter()
            .filter(|c| c.node == *node)
            .map(|c| {
                let to = PathRef {
                    transport: c.transport,
                    addr: c.addr.clone(),
                };
                (to, c.removed)
            })
            .collect()
    }

    /// The transports `link` has a carrier reading kept for.
    #[cfg(test)]
    pub(in crate::node) fn carried(&self, link: LinkId) -> Vec<TransportId> {
        let mut kept: Vec<TransportId> = self
            .carrier
            .keys()
            .filter(|(l, _)| *l == link)
            .map(|(_, t)| *t)
            .collect();
        kept.sort_by_key(TransportId::as_u32);
        kept
    }

    /// Keep a no-carrier reading for `link` on `transport`, as a read that
    /// found the carrier gone would, for tests that plant a reading.
    #[cfg(test)]
    pub(in crate::node) fn plant_reading(&mut self, link: LinkId, transport: TransportId) {
        self.carrier.insert((link, transport), Carrier::Down);
    }

    /// Lower the wake to `at`, a machine's next wake, if that is earlier.
    pub(in crate::node) fn fold(&mut self, at: Option<PeerInstant>) {
        if let Some(at) = at {
            self.wake = Some(self.wake.map_or(at, |w| w.min(at)));
        }
    }
}
