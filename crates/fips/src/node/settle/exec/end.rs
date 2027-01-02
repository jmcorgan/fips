//! The end of a handshake that installs no peer.
//!
//! A dial or an answer is given up, refused or reaped in many places, and each
//! has the same left to do once the settlement core has retired its link: the
//! handshake's entry and the link go, and the connections the core found no
//! live link uses are closed. What a place says and counts about it stays
//! there, before or after the call as it was.
//!
//! What the node holds goes before the first connection is closed. Nothing
//! waited for in between sees a link the core has already retired.

use crate::node::{AddrKey, Node};
use crate::proto::settle::links::Pair;
use fips_core::transport::{LinkId, TransportId};

impl Node {
    /// Drop what the node holds of the handshake on `link`, its entry and the
    /// link, once the core has retired the link. Returns the transport the
    /// handshake was on, if it had an entry that named one.
    ///
    /// `unsent` is the pair of a dial given up before its msg1 went out, or of
    /// an answer whose msg2 could not be sent: its link is forgotten whether or
    /// not the table still has it ([`PeerTable::forget_link`]), rather than closed.
    ///
    /// [`PeerTable::forget_link`]: crate::node::settle::PeerTable::forget_link
    pub(in crate::node) fn drop_handshake(
        &mut self,
        link: LinkId,
        unsent: Option<&AddrKey>,
    ) -> Option<TransportId> {
        let entry = self.handshakes.get(&link);
        let transport = entry.and_then(|entry| entry.conn_transport_id());
        self.remove_handshake(link);
        match unsent {
            Some(pair) => self.peers.forget_link(&link, pair),
            None => {
                self.remove_link(&link);
            }
        }
        transport
    }

    /// Give up the dial on `link` of `pair`, which has sent no msg1: the core
    /// has nothing to close for it.
    pub(in crate::node) fn drop_unsent_dial(&mut self, link: LinkId, pair: &AddrKey) {
        let closes = self.give_up(link);
        debug_assert!(
            closes.is_empty(),
            "a dial given up before its msg1 closed {closes:?}"
        );
        self.drop_handshake(link, Some(pair));
    }

    /// End the handshake on `link`: [`Node::drop_handshake`], then each
    /// connection of `closes`, in order. A transport adopted from a NAT
    /// traversal that is left with nothing on it is not dropped: the sweep of
    /// unused ones finds it.
    pub(in crate::node) async fn end_handshake(
        &mut self,
        link: LinkId,
        unsent: Option<&AddrKey>,
        closes: Vec<Pair>,
    ) -> Option<TransportId> {
        let transport = self.drop_handshake(link, unsent);
        self.close_each(closes).await;
        transport
    }

    /// End the handshake leg on `link`, which the core retired with the
    /// connections `closes` left unused, and drop the transport it was on if
    /// that was adopted from a NAT traversal and nothing else is on it.
    pub(in crate::node) async fn retired_leg(&mut self, link: LinkId, closes: Vec<Pair>) {
        if let Some(transport) = self.end_handshake(link, None, closes).await {
            self.cleanup_bootstrap_transport_if_unused(transport);
        }
    }
}
