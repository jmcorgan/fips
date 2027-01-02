//! The settlement core's decisions, taken by the node.
//!
//! Each decision site builds the core's [`Input`] after any Noise read and
//! hands it to [`Node::decide`], which has the peer table step its core at the
//! instant every settlement input takes ([`Node::settle_now`]) and returns the
//! outputs for the site to run, front to back. [`Node::core_tick`] runs the
//! handshake legs' timers the same way.

use crate::node::Node;
use crate::node::settle::exec::{By, Removed};
use crate::peer::PeerInstant;
use crate::proto::settle::input::Input;
use crate::proto::settle::links::{LinkNo, Pair};
use crate::proto::settle::output::Output;
use fips_core::identity::NodeAddr;
use fips_core::transport::{TransportAddr, TransportId};

impl Node {
    /// Take out of `out` the `Retire` that follows each `Remove`, the core's
    /// retirement of the removed peer's link: the connections it closes, by the
    /// peer removed, for the removal's run to close.
    pub(in crate::node) fn retired(out: &mut Vec<Output>) -> Vec<(NodeAddr, Vec<Pair>)> {
        let mut taken = Vec::new();
        let mut i = 0;
        while i + 1 < out.len() {
            if let (Output::Remove { peer, .. }, Output::Retire { .. }) = (&out[i], &out[i + 1]) {
                let peer = *peer;
                if let Output::Retire { closes, .. } = out.remove(i + 1) {
                    taken.push((peer, closes));
                }
            }
            i += 1;
        }
        taken
    }

    /// The connections the removal of `peer` closes, taken from `retired`.
    pub(in crate::node) fn closes_of(
        retired: &mut Vec<(NodeAddr, Vec<Pair>)>,
        peer: &NodeAddr,
    ) -> Vec<Pair> {
        retired
            .iter()
            .position(|(p, _)| p == peer)
            .map(|i| retired.remove(i).1)
            .unwrap_or_default()
    }

    /// Hand the settlement core `input` now, and return what it decided,
    /// for the caller to run in order.
    pub(in crate::node) fn decide(&mut self, input: Input) -> Vec<Output> {
        self.decide_at(input, Self::settle_now())
    }

    /// [`Node::decide`] at `now`: for an input that opens a handshake leg
    /// the node stamped at `now`, so the leg counts its deadline and
    /// resends from that instant.
    pub(in crate::node) fn decide_at(&mut self, input: Input, now: PeerInstant) -> Vec<Output> {
        self.peers.step(input, now)
    }

    /// Run the handshake legs' timers at `now`: the msg1 resends due, and
    /// the legs past their deadline reaped.
    pub(in crate::node) fn core_tick(&mut self, now: PeerInstant) -> Vec<Output> {
        self.peers.poll(now)
    }

    /// [`Node::core_tick`]'s reap of the leg on the core's link `link` alone, if
    /// it is past its deadline at `now`, and no resend.
    pub(in crate::node) fn reap(&mut self, link: LinkNo, now: PeerInstant) -> Vec<Output> {
        self.peers.reap_leg(link, now)
    }

    /// Give `lease`'s index back to the allocator.
    pub(in crate::node) fn free_lease(&mut self, lease: crate::proto::rekey::IndexLease) {
        self.peers.free_lease(lease);
    }

    /// Tell the core the node gave up unfinished the dial or leg on its
    /// link `id`, for a cause the core has no timer of its own for: a
    /// connection that failed or was abandoned, a dial whose msg1 could not
    /// be built, a failed leg, a traversal's adoption. The leg's lease, if
    /// it held one, goes back to the allocator, and the connections the
    /// link's retirement leaves unused are returned for the caller to close.
    /// Nothing when the link has no record.
    pub(in crate::node) fn give_up(&mut self, id: fips_core::transport::LinkId) -> Vec<Pair> {
        let Some(link) = self.peers.links().no(&id) else {
            return Vec::new();
        };
        let mut closes = Vec::new();
        for o in self.decide(Input::ConnectFailed { link }) {
            match o {
                Output::Free { lease } => self.free_lease(lease),
                Output::Retire { closes: c, .. } => closes = c,
                other => debug_assert!(false, "a dial given up gave {other:?}"),
            }
        }
        closes
    }

    /// Close the transport connection at each pair of `closes`, which the
    /// core's close rule found no live link uses.
    pub(in crate::node) async fn close_each(&mut self, closes: Vec<Pair>) {
        for pair in closes {
            if let Some(transport) = self.runtime.transports.get(&pair.transport) {
                transport.close_connection(&pair.addr).await;
            }
        }
    }

    /// The link the core opened for the input that gave `out`: a dial's
    /// `Opened`, or an admitted msg1's `Ask`.
    pub(in crate::node) fn opened(out: &[Output]) -> Option<LinkNo> {
        out.iter().find_map(|o| match o {
            Output::Opened { link } | Output::Ask { link, .. } => Some(*link),
            _ => None,
        })
    }

    /// Tell the core a frame of `peer` authenticated from `transport` and
    /// `addr`, of link message type `kind`: the peering is heard, at its
    /// last frame now, and the gates forget what a frame makes them forget.
    /// What it changes is the peer table's ([`PeerTable::hear`](super::PeerTable::hear)).
    pub(in crate::node) fn hear(
        &mut self,
        peer: NodeAddr,
        transport: TransportId,
        addr: &TransportAddr,
        kind: u8,
    ) {
        let from = Pair {
            transport,
            addr: addr.clone(),
        };
        self.peers.hear(peer, from, kind, Self::settle_now());
    }

    /// Hand the core a removal it decides, `input` (a link dead, an
    /// orphaned bundle, a `Disconnect`, an operator disconnect or a rekey
    /// teardown), and remove the peer it says to remove. Returns the
    /// removal, marked as noted for a reconnect so the removal's plan
    /// schedules none of its own, whether the core asked for a reconnect,
    /// and the core's other outputs.
    pub(in crate::node) fn decide_removal(
        &mut self,
        input: Input,
    ) -> (Option<Removed>, bool, Vec<Output>) {
        let peer = match &input {
            Input::Dead { peer }
            | Input::Orphaned { peer }
            | Input::Disconnect { peer }
            | Input::Admin { peer }
            | Input::Ended { peer } => Some(*peer),
            _ => None,
        };
        let silent = peer.and_then(|p| self.gates().silent(&p));
        let out = self.decide(input);
        self.take_removal(silent, out)
    }

    /// Run the removal in `out`, outputs the core decided: remove the peer
    /// it says to remove, `silent` being the identity's silent count read
    /// before the core stepped. Returns what [`Node::decide_removal`]
    /// returns.
    pub(in crate::node) fn take_removal(
        &mut self,
        silent: Option<u32>,
        mut out: Vec<Output>,
    ) -> (Option<Removed>, bool, Vec<Output>) {
        let mut removed = None;
        let mut retry = false;
        let mut rest = Vec::new();
        let mut retired = Self::retired(&mut out);
        for o in out {
            match o {
                Output::Remove { peer, why } => {
                    removed = self
                        .remove(&peer, why, By::Core { silent })
                        .map(|r| Removed { noted: true, ..r });
                    let closes = Self::closes_of(&mut retired, &peer);
                    if let Some(r) = removed.as_mut() {
                        self.retire_closes(peer, r, closes);
                    }
                }
                Output::Retry { .. } => retry = true,
                Output::Free { lease } => self.free_lease(lease),
                other => rest.push(other),
            }
        }
        (removed, retry, rest)
    }

    /// Stop holding the peer at `peer` in the core, after a test removed it
    /// by a removal of its own (test builds only).
    #[cfg(test)]
    pub(in crate::node) fn unadopt(&mut self, peer: &NodeAddr) {
        let _ = self.peers.raw_core().unadopt(peer);
    }

    /// How many inputs named `kind` the node handed the core (test builds
    /// only).
    #[cfg(test)]
    pub(in crate::node) fn seen(&self, kind: &str) -> u64 {
        self.peers.seen(kind)
    }
}
