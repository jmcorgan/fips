//! The settlement core, and every step of it.
//!
//! The core holds one record of each link, each handshake leg and each held
//! peer, and decides what comes of an input. Everything that changes it goes
//! through a method here or through a writer of the links, so the caches of its
//! state, the links' index by pair and the pending redials, are rebuilt after
//! each change and never by a caller. A step returns what the core decided, for
//! the caller to run in order; the time is given.

#[cfg(test)]
use std::collections::HashMap;

use crate::node::AddrKey;
#[cfg(test)]
use crate::node::order::{Act, Inner};
use crate::node::settle::Core;
use crate::peer::{ActivePeer, PeerInstant};
use crate::proto::settle::input::Input;
use crate::proto::settle::links::{Dir, LinkNo, Pair, Placement};
use crate::proto::settle::output::Output;
#[cfg(test)]
use crate::proto::settle::table::Held;
use crate::transport::Link;
use fips_core::identity::NodeAddr;
use fips_core::proto::rekey::IndexLease;
use fips_core::transport::{LinkId, TransportAddr, TransportId};

#[cfg(test)]
use super::recorded;
use super::{LinkTable, PeerTable, RedialMap};

/// The pair `peer` is at, as its link's transport and current address give
/// it, or an empty address on transport 0 for a peer that has neither.
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub(in crate::node) fn current(peer: &ActivePeer) -> Pair {
    Pair {
        transport: peer.transport_id().unwrap_or_else(|| TransportId::new(0)),
        addr: peer
            .current_addr()
            .cloned()
            .unwrap_or_else(|| TransportAddr::new(Vec::new())),
    }
}

/// The core's record of `peer`, held on the core's link `link`, from the
/// peer's own facts: its epoch, the pair it is at, whether it is heard, the
/// instants of its promotion and of its last frame (the instant it was
/// last heard at, once a frame came or, on a heard peering, once it
/// differs from its promotion), and the ephemeral of the msg1 it was
/// promoted from. An unheard peering has had no frame, and the core reads
/// its floor from its promotion and counts its end as silent, so a test
/// that backdates its promotion alone gives it no last frame. A test's
/// resync plants it (test builds only).
#[cfg(test)]
fn held_as(peer: &ActivePeer, link: LinkNo) -> Held<PeerInstant> {
    Held {
        link,
        epoch: peer.remote_epoch().unwrap_or_default(),
        current: current(peer),
        heard: peer.is_heard(),
        installed: peer.promoted_at(),
        last: last(peer),
        setup: peer.setup_ephemeral(),
        sending: None,
    }
}

/// The instant of `peer`'s last frame, as the core holds it: the instant
/// it was last heard at, once a frame came or, on a heard peering, once it
/// differs from its promotion.
#[cfg_attr(not(debug_assertions), allow(dead_code))]
pub(in crate::node) fn last(peer: &ActivePeer) -> Option<PeerInstant> {
    let framed = peer.heard() || (peer.is_heard() && peer.heard_at() != peer.promoted_at());
    framed.then_some(peer.heard_at())
}

/// The name a test's count of the inputs goes under for `input`.
#[cfg(test)]
fn kind_of(input: &Input) -> &'static str {
    match input {
        Input::Dial(_) => "Dial",
        Input::Connecting { .. } => "Connecting",
        Input::Punched(_) => "Punched",
        Input::ConnectFailed { .. } => "ConnectFailed",
        Input::Arrived { .. } => "Arrived",
        Input::Msg1 { .. } => "Msg1",
        Input::Replace(_) => "Replace",
        Input::Redial(_) => "Redial",
        Input::LegHeard { .. } => "LegHeard",
        Input::Hello(_) => "Hello",
        Input::Abandon { .. } => "Abandon",
        Input::Msg2 { .. } => "Msg2",
        Input::Restarted { .. } => "Restarted",
        Input::PeerEpoch { .. } => "PeerEpoch",
        Input::Ended { .. } => "Ended",
        Input::Orphaned { .. } => "Orphaned",
        Input::Heard { .. } => "Heard",
        Input::Disconnect { .. } => "Disconnect",
        Input::Dead { .. } => "Dead",
        Input::Admin { .. } => "Admin",
        Input::Unbar { .. } => "Unbar",
        Input::Adopted { .. } => "Adopted",
        Input::Sent { .. } => "Sent",
        Input::SendFailed { .. } => "SendFailed",
        Input::Unsendable { .. } => "Unsendable",
        Input::Moved { .. } => "Moved",
        Input::Switched { .. } => "Switched",
        Input::Released { .. } => "Released",
        Input::Capable { .. } => "Capable",
        Input::State { .. } => "State",
        Input::Flow(x) => match *x {},
    }
}

impl PeerTable {
    /// The settlement core, to read.
    pub(in crate::node) fn core(&self) -> &Core {
        &self.core
    }

    /// The links, and the lookup of the link at a pair, to read.
    pub(in crate::node) fn links(&self) -> &LinkTable {
        &self.links
    }

    /// The pending redials, to read.
    pub(in crate::node) fn redials(&self) -> &RedialMap {
        &self.redials
    }

    /// Hand the core `input` at `now`, and return what it decided, for the
    /// caller to run in order.
    pub(in crate::node) fn step(&mut self, input: Input, now: PeerInstant) -> Vec<Output> {
        #[cfg(test)]
        {
            self.resync();
            self.count(&input);
        }
        let out = self.core.step(input, now);
        self.stepped();
        out
    }

    /// Run the handshake legs' timers at `now`: the msg1 resends due, and the
    /// legs past their deadline reaped.
    pub(in crate::node) fn poll(&mut self, now: PeerInstant) -> Vec<Output> {
        let out = self.core.poll(now);
        self.stepped();
        out
    }

    /// The reap [`PeerTable::poll`] makes of the leg on `link` alone, if it is
    /// past its deadline at `now`, and no resend.
    pub(in crate::node) fn reap_leg(&mut self, link: LinkNo, now: PeerInstant) -> Vec<Output> {
        let out = self.core.reap_leg(link, now);
        self.stepped();
        out
    }

    /// A frame of `peer`, of link message type `kind`, authenticated from
    /// `from` at `now`. The step changes no link record, so the caches are not
    /// rebuilt, and nothing it decides is run. The peer keeps the instant of
    /// its last frame as the core holds it.
    pub(in crate::node) fn hear(&mut self, peer: NodeAddr, from: Pair, kind: u8, now: PeerInstant) {
        let input = Input::Heard { peer, from, kind };
        #[cfg(test)]
        {
            self.resync();
            self.count(&input);
        }
        let _ = self.core.step(input, now);
        // The mutation lane's break: the peer's copy goes stale.
        if !node_fault!(HeldCacheStale)
            && let Some(at) = self.core.held(&peer).and_then(|h| h.last)
            && let Some(p) = self.peers.get_mut(&peer)
        {
            p.heard_at_core(at);
        }
    }

    /// Make the core's record of a link, and of the peer held on it, follow
    /// what the link's bundle already decided, `input`. Nothing the step
    /// decides is run.
    pub(in crate::node) fn pathed(&mut self, input: Input, now: PeerInstant) {
        let _ = self.core.step(input, now);
        self.stepped();
    }

    /// The bundle of the link `link`, which the core numbers `no`, released its
    /// path at `key`; `keep` if the peer may still send there. Returns the
    /// connections the close rule closes for it.
    pub(in crate::node) fn released(
        &mut self,
        (link, no): (LinkId, LinkNo),
        key: &AddrKey,
        keep: bool,
        now: PeerInstant,
    ) -> Vec<Pair> {
        #[cfg(test)]
        self.resync();
        let input = Input::Released {
            link: no,
            pair: super::pair(key),
            keep,
        };
        let out = self.core.step(input, now);
        self.links.unclaimed(&mut self.core, link, key);
        self.stepped();
        out.into_iter()
            .find_map(|o| {
                if let Output::Release { closes, .. } = o {
                    Some(closes)
                } else {
                    None
                }
            })
            .unwrap_or_default()
    }

    /// Take the handshake leg off `link`, if it holds one, with the answer and
    /// the pending redial the core held for it, for a handshake that ended for a
    /// cause the core has no input for. The caller holds its lease now.
    pub(in crate::node) fn take_leg(&mut self, link: LinkId) -> Option<IndexLease> {
        let no = self.links.no(&link)?;
        let lease = self.core.drop_leg(no);
        self.stepped();
        lease
    }

    /// Count one msg1 of `peer` refused by the restart gates, for the log of
    /// the refusals withheld ([`Core::count_refused`]).
    pub(in crate::node) fn count_refused(&mut self, peer: &NodeAddr) -> Option<u32> {
        self.core.count_refused(peer)
    }

    /// Take the count of `peer`'s refused msg1s, for the line that reports the
    /// refusals it withheld.
    pub(in crate::node) fn take_refused(&mut self, peer: &NodeAddr) -> u32 {
        self.core.take_refused(peer)
    }

    /// Rebuild the caches of the core's state after a step: the links' index,
    /// and the pending redials by their legs' indices.
    fn stepped(&mut self) {
        self.links.stepped(&mut self.core);
        let pending: Vec<_> = self
            .core
            .redials()
            .map(|(peer, no)| {
                (
                    *peer,
                    self.links.id(no),
                    self.core.legs().get(no).map(|leg| leg.index()),
                )
            })
            .collect();
        self.redials.rebuild(pending.into_iter());
    }

    /// A new link outside any handshake, which the core numbers.
    pub(in crate::node) fn open_link(&mut self, link: Link) {
        self.links.open(&mut self.core, link);
    }

    /// A new link the core numbered `no` at a dial or an admitted msg1.
    pub(in crate::node) fn bind_link(&mut self, link: Link, no: LinkNo) {
        self.links.bind(&mut self.core, link, no);
    }

    /// The link `id` is closed, and taken out.
    pub(in crate::node) fn close_link(&mut self, id: &LinkId) -> Option<Link> {
        #[cfg(test)]
        if self.links.contains_key(id) {
            act!(Act::Inner(Inner::Link));
        }
        self.links.close(&mut self.core, id)
    }

    /// The link `id` of an abandoned dial to `key` is dropped, whether or not
    /// the table still has it.
    pub(super) fn forget_link(&mut self, id: &LinkId, key: &AddrKey) {
        self.links.forget(&mut self.core, id, key);
    }

    /// The link `id` is held by `peer` now, as the core's install or move has it.
    pub(in crate::node) fn hold_link(&mut self, id: &LinkId, peer: NodeAddr) {
        self.links.held(&mut self.core, id, peer);
    }

    /// A link's path moved, which the core's record already follows.
    pub(in crate::node) fn follow_link(&mut self) {
        self.links.follow(&mut self.core);
    }

    /// The link `id` switched to its path at `to`.
    pub(in crate::node) fn claim_path(&mut self, id: LinkId, to: AddrKey) {
        self.links.claimed(&mut self.core, id, to);
    }

    /// The core's record of the link it numbers `no` says `dir` set it up now.
    pub(in crate::node) fn turn_link(&mut self, no: LinkNo, dir: Dir) {
        self.links.turned(no, dir);
    }

    /// The connection of the link `id` is open.
    pub(in crate::node) fn link_connected(&mut self, id: &LinkId) {
        if let Some(link) = self.links.get_mut(id) {
            link.set_connected();
        }
    }

    /// The link `id`, to update, for the node's public method that hands one
    /// out and nothing else: a change of the node's own is a method here.
    pub(in crate::node) fn link_mut(&mut self, id: &LinkId) -> Option<&mut Link> {
        self.links.get_mut(id)
    }

    /// The close rule: whether a live link other than `except` uses the
    /// connection at `key` ([`LinkTable::used`]).
    pub(in crate::node) fn used(&self, key: &AddrKey, except: LinkId) -> bool {
        self.links.used(self.core.links(), key, except)
    }

    /// Where a msg1 from `key` stands among the links ([`LinkTable::placement`]),
    /// the identity the handshake on a link expects read from its entry.
    pub(in crate::node) fn placement(&self, key: &AddrKey) -> Placement {
        self.links.placement(self.core.links(), key, |link| {
            let entry = self.handshakes.get(&link);
            let entry = entry.filter(|entry| entry.leg().is_some())?;
            Some(*entry.conn_expected_identity()?.node_addr())
        })
    }

    /// Write into the settlement core's link records what a test changed
    /// past the writers, before the core next reads them: the paths, and
    /// whether its bundle found it capable, of each peer a test mutator
    /// flagged past the feed, which the flag then no longer marks, each
    /// record held by its peer; a record for each link a test put in the
    /// link map, and for the link of each peer it planted on a link the map
    /// lacks, at the pair the peer is at; and each entry it wrote in the
    /// index, named in the index through its link's record, or opening one.
    /// The core's record of each planted peer, and of each peer a test
    /// setter changed, takes that peer's facts. With nothing planted or
    /// flagged it writes nothing (test builds only).
    #[cfg(test)]
    pub(in crate::node) fn resync(&mut self) {
        if node_fault!(ResyncSkipped) {
            return;
        }
        let holders: HashMap<LinkId, NodeAddr> = self
            .peers
            .iter()
            .map(|(addr, peer)| (peer.link_id(), *addr))
            .collect();
        let held = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.past_feed())
            .map(|(addr, peer)| {
                let capable = peer.bundle().is_some_and(|b| b.capable());
                (peer.link_id(), *addr, recorded(peer), capable)
            })
            .collect();
        // A peer a test planted on a link the map lacks gets a record at
        // the pair it is at.
        let unrecorded = self
            .peers
            .iter()
            .filter(|(_, peer)| {
                self.links.no(&peer.link_id()).is_none()
                    && !self.links.contains_key(&peer.link_id())
            })
            .map(|(addr, peer)| {
                // A peer planted with no transport or address is held at an
                // empty address on transport 0.
                let at = current(peer);
                let capable = peer.bundle().is_some_and(|b| b.capable());
                (peer.link_id(), *addr, at, recorded(peer), capable)
            })
            .collect();
        self.links
            .resync(&mut self.core, held, unrecorded, &holders);
        // The core holds each peer as the node does: one a test planted, or
        // wrote into the peer map afresh on another link, and one a test
        // setter or mutator changed past the writers, is held from its own
        // facts; one a test took out past the writers is no longer held. A
        // peer the core holds on another link than the node, in a map no
        // test wrote, is one the core has moved and the node is moving: it
        // is left as the core holds it.
        let planted: Vec<(NodeAddr, Held<PeerInstant>)> = self
            .peers
            .iter()
            .filter_map(|(addr, peer)| {
                let no = self.links.no(&peer.link_id())?;
                let held = self.core.held(addr);
                let moved = held.is_some_and(|h| h.link != no);
                let plant = held.is_none()
                    || (moved && self.peers.planted())
                    || (peer.past_feed() && !moved);
                plant.then(|| (*addr, held_as(peer, no)))
            })
            .collect();
        for (addr, held) in planted {
            self.core.plant(addr, held);
        }
        // Only a test that wrote the peer map itself takes a peer out past
        // the writers: otherwise a peer the core holds and the map lacks is
        // one the core has installed and the node is installing.
        let gone: Vec<NodeAddr> = self
            .core
            .held_peers()
            .filter(|addr| self.peers.planted() && !self.peers.contains_key(addr))
            .copied()
            .collect();
        for addr in gone {
            let _ = self.core.unadopt(&addr);
        }
        for peer in self.peers.values_mut() {
            peer.set_fed(false);
        }
    }

    /// Give each link a test put in the link table itself a record, and so a
    /// number, as the resync does (test builds only).
    #[cfg(test)]
    pub(in crate::node) fn number_planted_links(&mut self) {
        let holders: HashMap<LinkId, NodeAddr> = self
            .peers
            .iter()
            .map(|(addr, peer)| (peer.link_id(), *addr))
            .collect();
        self.links
            .resync(&mut self.core, Vec::new(), Vec::new(), &holders);
    }

    /// Count `input` under its kind (test builds only).
    #[cfg(test)]
    fn count(&mut self, input: &Input) {
        *self.inputs.entry(kind_of(input)).or_insert(0) += 1;
    }

    /// How many inputs named `kind` the core was handed (test builds only).
    #[cfg(test)]
    pub(in crate::node) fn seen(&self, kind: &str) -> u64 {
        self.inputs.get(kind).copied().unwrap_or(0)
    }

    /// The core itself, for a test that writes it past its decisions.
    #[cfg(test)]
    pub(in crate::node) fn raw_core(&mut self) -> &mut Core {
        &mut self.core
    }

    /// The link table itself, for a test that writes it past its writers.
    #[cfg(test)]
    pub(in crate::node) fn raw_links(&mut self) -> &mut LinkTable {
        &mut self.links
    }

    /// The link table and the core beside it, for a test that drives a writer
    /// of the table that only a test has.
    #[cfg(test)]
    pub(in crate::node) fn raw_parts(&mut self) -> (&mut LinkTable, &mut Core) {
        (&mut self.links, &mut self.core)
    }
}
