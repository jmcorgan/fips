//! The handshakes in flight, before a peer comes of one: what the node holds of
//! each beside the settlement core's leg, how many msg1s it takes on, and what a
//! closed link left for the next one with its peer.
//!
//! An entry and its link go together when a handshake comes to nothing, so that
//! is one method here. What an entry holds is read and written by the message
//! handlers, through [`PeerTable::handshake_mut`].

use fips_core::identity::NodeAddr;
use fips_core::node::rate_limit::{Msg1Class, Msg1Refusal, PendingHandshake};
use fips_core::proto::rekey::{IndexLease, Record};
use fips_core::transport::{LinkId, TransportId};

use super::{HandshakeMap, PeerTable};
use crate::node::AddrKey;
#[cfg(test)]
use crate::node::order::{Act, Inner};
#[cfg(test)]
use crate::node::rate_limit::HandshakeRateLimiter;
use crate::peer::PeerInstant;
use crate::peer::handshake::Handshake;
use crate::time::HostInstant;

impl PeerTable {
    /// The entries of the handshakes in flight, to read.
    pub(in crate::node) fn handshakes(&self) -> &HandshakeMap {
        &self.handshakes
    }

    /// The entry of the handshake on `link`, to update.
    pub(in crate::node) fn handshake_mut(&mut self, link: &LinkId) -> Option<&mut Handshake> {
        self.handshakes.get_mut(link)
    }

    /// A handshake begun on `link` at a dial or an answered msg1, replacing any
    /// entry the link had.
    pub(in crate::node) fn add_handshake(&mut self, link: LinkId, entry: Handshake) {
        self.handshakes.add(link, entry);
    }

    /// The entry of the handshake on `link`, made by `make` if there is none.
    pub(in crate::node) fn ensure_handshake(
        &mut self,
        link: LinkId,
        make: impl FnOnce() -> Handshake,
    ) -> &mut Handshake {
        self.handshakes.ensure(link, make)
    }

    /// Put `lease` in the entry of the handshake on `link`, for its promotion,
    /// and give back the one it held. Returns whether there is an entry: with
    /// none, `lease` is given back itself.
    pub(in crate::node) fn lease_handshake(&mut self, link: &LinkId, lease: IndexLease) -> bool {
        let Some(entry) = self.handshakes.get_mut(link) else {
            self.free_lease(lease);
            return false;
        };
        if let Some(old) = entry.set_conn_our_index(lease) {
            self.free_lease(old);
        }
        true
    }

    /// Drop the entry of the handshake on `link`, if it has one: the handshake
    /// was promoted, given up or reaped.
    pub(in crate::node) fn drop_entry(&mut self, link: LinkId) {
        #[cfg(test)]
        if self.handshakes.contains_key(&link) {
            act!(Act::Inner(Inner::Entry));
        }
        self.handshakes.drop(link);
    }

    /// Drop the handshake on `link`, its entry and the link, once the core has
    /// retired the link. Returns the transport the handshake was on, if it had
    /// an entry that named one.
    ///
    /// `unsent` is the pair of a dial given up before its msg1 went out, or of
    /// an answer whose msg2 could not be sent: its link is forgotten whether or
    /// not the table still has it ([`PeerTable::forget_link`]), rather than
    /// closed.
    pub(in crate::node) fn drop_handshake(
        &mut self,
        link: LinkId,
        unsent: Option<&AddrKey>,
    ) -> Option<TransportId> {
        let entry = self.handshakes.get(&link);
        let transport = entry.and_then(|entry| entry.conn_transport_id());
        self.drop_entry(link);
        match unsent {
            Some(pair) => self.forget_link(&link, pair),
            None => {
                self.close_link(&link);
            }
        }
        transport
    }

    /// Admit a msg1 of `class` at `now`, or say which limit refuses it. The
    /// guard holds its place among the msg1s in hand until it is dropped.
    pub(in crate::node) fn admit_msg1(
        &mut self,
        class: Msg1Class,
        now: HostInstant,
    ) -> Result<PendingHandshake, Msg1Refusal> {
        self.limiter.start_handshake(class, now)
    }

    /// Keep `record`, the replay record of a closed link with `peer` at its
    /// startup `epoch`, for the next link with it at that epoch.
    pub(in crate::node) fn file_record(
        &mut self,
        peer: NodeAddr,
        epoch: [u8; 8],
        record: Record<PeerInstant>,
    ) {
        act!(Act::Inner(Inner::Filed));
        self.records.file(peer, epoch, record);
    }

    /// The replay record kept for `peer` at `epoch`, taken, or an empty one.
    pub(in crate::node) fn take_record(
        &mut self,
        peer: &NodeAddr,
        epoch: [u8; 8],
    ) -> Record<PeerInstant> {
        self.records.take(peer, epoch)
    }

    /// How many replay records are kept (test builds only).
    #[cfg(test)]
    pub(in crate::node) fn records(&self) -> usize {
        self.records.len()
    }

    /// The limiter of msg1s, to read (test builds only).
    #[cfg(test)]
    pub(in crate::node) fn limiter(&self) -> &HandshakeRateLimiter {
        &self.limiter
    }

    /// The limiter itself, for a test that spends it.
    #[cfg(test)]
    pub(in crate::node) fn raw_limiter(&mut self) -> &mut HandshakeRateLimiter {
        &mut self.limiter
    }

    /// The handshake entries themselves, for a test that writes them past their
    /// writers.
    #[cfg(test)]
    pub(in crate::node) fn raw_handshakes(&mut self) -> &mut HandshakeMap {
        &mut self.handshakes
    }
}
