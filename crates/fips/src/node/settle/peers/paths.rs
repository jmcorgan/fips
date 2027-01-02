//! The links' path machines, and what is kept beside them: the connections they
//! wait for, those their released paths left to close, when one next has work,
//! the carrier last read for each link, and what the node's sources list for each
//! peer.
//!
//! A machine is its peer's own, and is stepped here so that the wake it then asks
//! for is not missed. A list of connections is taken whole: what is added while
//! the caller works through it waits for the next take.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

use fips_core::identity::NodeAddr;
use fips_core::proto::path::{Env, Facts, Input, Outputs, PathRef};
use fips_core::transport::{LinkId, TransportAddr, TransportId};

use super::PeerTable;
use super::listings::{Feed, Listings};
use crate::identity::OsEntropy;
use crate::peer::{ActivePeer, LinkProfile, PeerBundle, PeerClock, PeerInstant, UdpSlot};
use crate::proto::settle::join::{self, Event, Joined, join};
use crate::proto::settle::links::{LinkNo, Proven};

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
    /// it has a use for ([`uses`]), to tell a loss or a return from no change at
    /// that link. It goes with the link or the transport.
    carrier: HashMap<(LinkId, TransportId), Carrier>,
    /// What the node's sources list for each linked peer, as candidates.
    listings: Listings,
}

impl PathDriver {
    /// Whether the path tick has anything to do: a machine's wake, a
    /// connection to settle or one to close. A node with multipath disabled
    /// never has any, so its event loop does not run the tick.
    pub(in crate::node) fn armed(&self) -> bool {
        self.wake.is_some() || !self.connecting.is_empty() || !self.closing.is_empty()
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

    /// What the node's sources list for each linked peer.
    #[cfg(test)]
    pub(in crate::node) fn listings(&self) -> &Listings {
        &self.listings
    }

    /// Lower the wake to `at`, a machine's next wake, if that is earlier.
    fn fold(&mut self, at: Option<PeerInstant>) {
        if let Some(at) = at {
            self.wake = Some(self.wake.map_or(at, |w| w.min(at)));
        }
    }
}

/// A transport that carrier is read on for a link, [`PeerTable::carrier_uses`].
pub(in crate::node) struct CarrierUse {
    /// The peer on the link.
    pub(in crate::node) peer: NodeAddr,
    link: LinkId,
    /// The transport.
    pub(in crate::node) transport: TransportId,
    /// Whether the link takes a loss of carrier there too, or its return alone.
    pub(in crate::node) losses: bool,
}

/// The transports `bundle`'s link has a use for carrier on, each with whether
/// the link takes a loss there too, or a return alone. A link of several
/// paths takes both on the transport of each path, in path order. A link
/// whose peer is capable takes a return on every other transport with a pair
/// held back, which the return releases (FRC-1203), however many paths it
/// holds. For a peer not known to be capable a pair is not read for:
/// releasing one would open capability probing.
fn uses(bundle: &PeerBundle) -> impl Iterator<Item = (TransportId, bool)> {
    let several = bundle.paths().len() > 1;
    let used = bundle.paths().paths().iter().filter(move |_| several);
    let capable = bundle.capable();
    let held = bundle.candidates().iter();
    let held = held.filter(move |e| capable && e.held());
    used.map(|p| (p.transport_id(), true))
        .chain(held.map(|e| (e.transport(), false)))
}

/// The instant at which `peer`'s path machine next has work, if it has any.
fn wake_of(peer: &ActivePeer) -> Option<PeerInstant> {
    peer.bundle().and_then(PeerBundle::next_wake)
}

/// What the core's join says of one step of a link's bundle: each output,
/// and after it the core input it stands for, if any.
pub(in crate::node) type PathSteps = Joined<LinkProfile, UdpSlot, PeerInstant>;

/// What the step of `peer`'s bundle that returned `out` stands for, read from
/// `bundle` after the step: each output, then the core input it stands for on
/// `link`, the core's number for the peer's link, if the table holds one. A
/// path the step released belongs to `released` where it is given, the link
/// a move left, and to `link` otherwise. A step with no bundle or no link to
/// read tells the core nothing. `None` only if the join refused the step,
/// which it never does.
pub(in crate::node) fn pathed(
    peer: NodeAddr,
    out: Outputs<UdpSlot>,
    bundle: Option<&PeerBundle>,
    link: Option<LinkNo>,
    released: Option<LinkNo>,
) -> Option<PathSteps> {
    let read = |p: &PathRef| bundle.map_or(Proven::Probing, |b| join::proven(b, p));
    let link = link.filter(|_| bundle.is_some());
    let event = Event::Paths {
        out,
        read: &read,
        link,
        released,
    };
    let Ok(steps) = join::<LinkProfile, PeerClock, OsEntropy, UdpSlot>(peer, event) else {
        debug_assert!(false, "the join refused a bundle's step");
        return None;
    };
    Some(steps)
}

/// The path machines.
impl PeerTable {
    /// What is kept beside the path machines, to read.
    pub(in crate::node) fn paths(&self) -> &PathDriver {
        &self.paths
    }

    /// The same, for a test that writes it past its writers.
    #[cfg(test)]
    pub(in crate::node) fn raw_paths(&mut self) -> &mut PathDriver {
        &mut self.paths
    }

    /// Step `input` into `peer`'s path machine at `now`, with the link's cost as
    /// it is measured now and the `facts` of the node's transports. Returns what
    /// it decided, for the caller to carry out in order, each step joined with
    /// what the settlement core is told of it. `None` when no such peer is held
    /// or it has no machine.
    pub(in crate::node) fn step_path(
        &mut self,
        peer: &NodeAddr,
        now: PeerInstant,
        input: Input,
        facts: &dyn Facts,
    ) -> Option<PathSteps> {
        let held = self.peers.get_mut(peer)?;
        let link = self.links.no(&held.link_id());
        let cost = held.live_cost();
        let bundle = held.bundle_mut()?;
        let out = bundle.step(now, input, &mut Env { facts, cost });
        self.paths.fold(bundle.next_wake());
        pathed(*peer, out, Some(bundle), link, None)
    }

    /// A machine has work at `at`, if it has any: the path tick is to run no
    /// later.
    pub(in crate::node) fn wake_paths(&mut self, at: Option<PeerInstant>) {
        self.paths.fold(at);
    }

    /// The peers whose path machines have work due at `now`, or `None` when the
    /// earliest wake is not due. Once those are stepped, the wake is taken again
    /// ([`PeerTable::rewake_paths`]).
    pub(in crate::node) fn paths_due(&mut self, now: PeerInstant) -> Option<Vec<NodeAddr>> {
        self.paths.wake.filter(|wake| *wake <= now)?;
        let due = self.peers.iter();
        let due = due.filter(|(_, peer)| wake_of(peer).is_some_and(|wake| wake <= now));
        let due: Vec<NodeAddr> = due.map(|(addr, _)| *addr).collect();
        #[cfg(test)]
        {
            self.paths.polls += due.len() as u64;
        }
        Some(due)
    }

    /// Take the earliest wake again, from what the machines themselves ask for.
    pub(in crate::node) fn rewake_paths(&mut self) {
        self.paths.wake = self.peers.values().filter_map(wake_of).min();
    }

    /// `peer`'s machine waits for the connection asked for at `to`.
    pub(in crate::node) fn wait_for(&mut self, peer: NodeAddr, to: PathRef) {
        self.paths.connecting.push((peer, to));
    }

    /// Take the connections the machines wait for, in the order they were asked
    /// for. One still opening is put back ([`PeerTable::wait_for`]).
    pub(in crate::node) fn take_waiting(&mut self) -> Vec<(NodeAddr, PathRef)> {
        std::mem::take(&mut self.paths.connecting)
    }

    /// `peer` is removed, and its machine waits for no connection.
    pub(in crate::node) fn forget_waiting(&mut self, peer: &NodeAddr) {
        self.paths.connecting.retain(|(waits, _)| waits != peer);
    }

    /// The connection at `to`, which a released path of `peer`'s link `link`
    /// held, is to be closed once the step that released it is done; `removed`
    /// says the release is part of the peer's removal.
    pub(in crate::node) fn close_later(
        &mut self,
        to: PathRef,
        peer: NodeAddr,
        link: LinkId,
        removed: bool,
    ) {
        self.paths.closing.push(Closing {
            transport: to.transport,
            addr: to.addr,
            node: peer,
            link,
            removed,
        });
    }

    /// Take the connections left to close.
    pub(in crate::node) fn take_closing(&mut self) -> Vec<Closing> {
        std::mem::take(&mut self.paths.closing)
    }
}

/// Carrier, on the transports that are bound to an interface.
impl PeerTable {
    /// The transports carrier is to be read on now, for each link that has a use
    /// for it there. A reading kept for a use that is gone is dropped if it was
    /// of carrier, and lapses if it was of none; either goes with its link, or
    /// with a transport that is not `present` any more.
    pub(in crate::node) fn carrier_uses(
        &mut self,
        present: impl Fn(&TransportId) -> bool,
    ) -> Vec<CarrierUse> {
        let mut used = Vec::new();
        let mut keys = HashSet::new();
        let mut links = HashSet::new();
        for (addr, peer) in self.peers.iter() {
            let link = peer.link_id();
            links.insert(link);
            for (transport, losses) in peer.bundle().into_iter().flat_map(uses) {
                if keys.insert((link, transport)) {
                    used.push(CarrierUse {
                        peer: *addr,
                        link,
                        transport,
                        losses,
                    });
                }
            }
        }
        self.paths.carrier.retain(|key, kept| {
            if keys.contains(key) {
                return true;
            }
            let (link, transport) = key;
            let present = links.contains(link) && present(transport);
            match kept.unread().filter(|_| present) {
                Some(lapsed) => {
                    *kept = lapsed;
                    true
                }
                None => false,
            }
        });
        used
    }

    /// Carrier was read for `used` as `up`. Returns whether that is a loss or a
    /// return for its link.
    pub(in crate::node) fn carrier_read(&mut self, used: &CarrierUse, up: bool) -> bool {
        let key = (used.link, used.transport);
        let was = self
            .paths
            .carrier
            .insert(key, Carrier::read(up, used.losses));
        Carrier::edge(was, up)
    }

    /// Whether `peer`'s link still has a use for the loss or the return, `up`, of
    /// carrier on `transport`. A loss where only a pair is held back is none.
    pub(in crate::node) fn wants_carrier(
        &self,
        peer: &NodeAddr,
        transport: TransportId,
        up: bool,
    ) -> bool {
        let bundle = self.peers.get(peer).and_then(|held| held.bundle());
        let mut used = bundle.into_iter().flat_map(uses);
        used.any(|(on, losses)| on == transport && (up || losses))
    }

    /// The peer on the link `from` moved onto the link `to`: its carrier
    /// readings are kept, under `to`.
    pub(in crate::node) fn move_carrier(&mut self, from: LinkId, to: LinkId) {
        let keys: Vec<(LinkId, TransportId)> = self
            .paths
            .carrier
            .keys()
            .filter(|(link, _)| *link == from)
            .copied()
            .collect();
        for key in keys {
            if let Some(reading) = self.paths.carrier.remove(&key) {
                self.paths.carrier.insert((to, key.1), reading);
            }
        }
    }
}

/// What the node's sources list for each linked peer. Each method returns the
/// inputs for the peer's path machine, for the caller to step in order.
impl PeerTable {
    /// `feed` reports one pair for `peer` at `now` ([`Listings::report`]).
    pub(in crate::node) fn list_pair(
        &mut self,
        peer: NodeAddr,
        feed: Feed,
        transport: TransportId,
        addr: TransportAddr,
        now: u64,
    ) -> Vec<Input> {
        self.paths.listings.report(peer, feed, transport, addr, now)
    }

    /// `feed` gives its whole list for `peer` at `now` ([`Listings::list`]).
    pub(in crate::node) fn list_pairs(
        &mut self,
        peer: NodeAddr,
        feed: Feed,
        pairs: &[(TransportId, TransportAddr)],
        now: u64,
    ) -> Vec<Input> {
        self.paths.listings.list(peer, feed, pairs, now)
    }

    /// mDNS no longer gives `addr` for `peer` ([`Listings::withdraw`]).
    pub(in crate::node) fn withdraw_pair(
        &mut self,
        peer: &NodeAddr,
        addr: SocketAddr,
    ) -> Vec<Input> {
        self.paths.listings.withdraw(peer, addr)
    }

    /// What the passing of time changes of the lists at `now`, each input with
    /// its peer. The lists of a peer that is not held go ([`Listings::expire`]).
    pub(in crate::node) fn expire_pairs(&mut self, now: u64) -> Vec<(NodeAddr, Input)> {
        let held = |peer: &NodeAddr| self.peers.contains_key(peer);
        self.paths.listings.expire(now, held)
    }

    /// The link's path to `peer` at (`transport`, `addr`) ended or moved away
    /// ([`Listings::left`]).
    pub(in crate::node) fn left_pair(
        &mut self,
        peer: &NodeAddr,
        transport: TransportId,
        addr: &TransportAddr,
    ) {
        self.paths.listings.left(peer, transport, addr);
    }

    /// `peer`'s path machine started again, with no candidates
    /// ([`Listings::forget`]).
    pub(in crate::node) fn forget_pairs(&mut self, peer: &NodeAddr) {
        self.paths.listings.forget(peer);
    }
}
