//! The record of the transports adopted from NAT traversals: which they are,
//! and for each the peer it was adopted for, which says what an
//! unknown-version datagram on it is evidence of, and since when nothing has
//! been on it.
//!
//! A transport is adopted, and its record dropped with it, in
//! `../lifecycle/mod.rs` and `Node::cleanup_bootstrap_transport_if_unused`,
//! which the tick calls, from `../handlers/timeout.rs`, for a transport that
//! has gone unused. The evidence is judged for the receive loop,
//! `../dataplane/rx_loop.rs`, which logs it.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

use fips_core::identity::NodeAddr;
use fips_core::transport::TransportId;

/// The peer a bootstrap transport was adopted for: who it is and the address
/// the traversal reached it at.
#[derive(Debug)]
struct BootstrapPeer {
    /// The peer's npub (bech32).
    npub: String,
    /// The peer's node address, derived from `npub`.
    node_addr: NodeAddr,
    /// The remote address the traversal punched through to.
    remote_addr: SocketAddr,
    /// Set once a link to this peer has been seen on any transport.
    linked: bool,
    /// Monotonic ms ([`crate::time::mono_ms`]) when the transport was first
    /// seen with nothing on it, `None` while something is.
    unused_since: Option<u64>,
}

/// Whether an unknown-version datagram may set the protocol-mismatch
/// cooldown for the peer a bootstrap transport was adopted for.
///
/// The datagram is unauthenticated. The evidence it can carry is only that
/// it came from the address the traversal reached and arrived before any
/// link to that peer existed; after a link, the peer has already completed a
/// handshake in our version. This is not proof of origin: an off-path sender
/// who can spoof that address and port can still set the cooldown once,
/// before the first link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::node) enum MismatchEvidence<'a> {
    /// The transport is not an adopted bootstrap transport.
    NotBootstrap,
    /// The datagram did not come from the traversed address.
    ForeignSource,
    /// A link to the traversed peer exists or has existed.
    AfterLink,
    /// From the traversed address before any link: the cooldown applies to
    /// this npub.
    Traversed(&'a str),
}

impl MismatchEvidence<'_> {
    /// The stable field value naming this case in a log record.
    pub(in crate::node) fn label(&self) -> &'static str {
        match self {
            MismatchEvidence::NotBootstrap => "not-bootstrap",
            MismatchEvidence::ForeignSource => "foreign-source",
            MismatchEvidence::AfterLink => "after-link",
            MismatchEvidence::Traversed(_) => "traversed",
        }
    }
}

/// A socket address with an IPv4-mapped IPv6 address taken as IPv4, so a
/// dual-stack socket's view of a source matches the traversal's.
fn canonical_socket(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// The transports adopted from NAT traversals.
#[derive(Default)]
pub(in crate::node) struct Adopted {
    /// Per-peer UDP transports adopted from NAT traversal handoff.
    ids: HashSet<TransportId>,

    /// The originating peer of each adopted bootstrap transport, captured
    /// when the node adopts its traversal. Populated alongside `ids`; cleared
    /// in `cleanup_bootstrap_transport_if_unused`. Used by the rx loop to
    /// route fatal-protocol-mismatch observations back to the Nostr-discovery
    /// `failure_state` for long cooldown application.
    peers: HashMap<TransportId, BootstrapPeer>,
}

impl Adopted {
    /// Whether `id` is an adopted bootstrap transport.
    pub(in crate::node) fn contains(&self, id: &TransportId) -> bool {
        self.ids.contains(id)
    }

    /// Register an adopted bootstrap transport, its originating peer and the
    /// address the traversal reached that peer at.
    pub(in crate::node) fn insert(
        &mut self,
        id: TransportId,
        npub: String,
        node_addr: NodeAddr,
        remote_addr: SocketAddr,
    ) {
        self.ids.insert(id);
        self.peers.insert(
            id,
            BootstrapPeer {
                npub,
                node_addr,
                remote_addr,
                linked: false,
                unused_since: None,
            },
        );
    }

    /// Judge whether an unknown-version datagram on the transport `id` from
    /// `source` may set the protocol-mismatch cooldown. `peer_linked` says
    /// whether a node currently has an established link.
    pub(in crate::node) fn evidence(
        &self,
        id: &TransportId,
        source: Option<SocketAddr>,
        peer_linked: impl Fn(&NodeAddr) -> bool,
    ) -> MismatchEvidence<'_> {
        let Some(peer) = self.peers.get(id) else {
            return MismatchEvidence::NotBootstrap;
        };
        if source.map(canonical_socket) != Some(canonical_socket(peer.remote_addr)) {
            return MismatchEvidence::ForeignSource;
        }
        if peer.linked || peer_linked(&peer.node_addr) {
            return MismatchEvidence::AfterLink;
        }
        MismatchEvidence::Traversed(&peer.npub)
    }

    /// Latch every bootstrap peer that now has an established link, so a
    /// mismatch from its address stays refused after the link drops.
    pub(in crate::node) fn note_linked(&mut self, peer_linked: impl Fn(&NodeAddr) -> bool) {
        for peer in self.peers.values_mut() {
            if peer_linked(&peer.node_addr) {
                peer.linked = true;
            }
        }
    }

    /// The adopted bootstrap transports that nothing has been on for
    /// `limit_ms` at `now_ms`, a reading of [`crate::time::mono_ms`].
    /// `used` says whether something is on a transport now; one it says so of
    /// starts its time over.
    pub(in crate::node) fn unused(
        &mut self,
        now_ms: u64,
        limit_ms: u64,
        used: impl Fn(TransportId) -> bool,
    ) -> Vec<TransportId> {
        let mut unused = Vec::new();
        for (id, peer) in &mut self.peers {
            if used(*id) {
                peer.unused_since = None;
                continue;
            }
            let since = *peer.unused_since.get_or_insert(now_ms);
            if now_ms.saturating_sub(since) >= limit_ms {
                unused.push(*id);
            }
        }
        unused
    }

    /// Drop an adopted bootstrap transport from both collections.
    pub(in crate::node) fn remove(&mut self, id: &TransportId) {
        self.ids.remove(id);
        self.peers.remove(id);
    }
}

#[cfg(test)]
#[path = "tests/adopted.rs"]
mod tests;
