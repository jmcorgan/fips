//! The node's side of its per-destination path MTUs, and the size a direct link
//! carries.
//!
//! `PathMtus` in the core (`fips_core::node::path_mtus`) holds the path MTU of
//! each destination, and decides which value stays and what the IPv6 adapter is
//! to be told. The methods here give it the seed of a direct link and the
//! releases, tell the adapter what it returns at once, and log what became of
//! each. An answered lookup and a session's own signals reach it from their
//! handlers, and the expiry from the tick.
//!
//! The size a direct link carries is worked out here: what one of its paths
//! takes, the value a direct peer's entry is seeded with, and the lowering of
//! the sessions routed over the link when its path narrows.

use crate::ipv6tun::link::PeerKey;
use crate::node::Node;
use crate::node::runtime::Transports;
use crate::node::settle::PeerMap;
pub(crate) use crate::proto::framing::payload_limit;
use fips_core::identity::{Ipv6Address, NodeAddr};
use fips_core::node::path_mtus::Write;
use fips_core::transport::{TransportAddr, TransportId};
use tracing::{debug, warn};

/// One path MTU entry, on the host's clock.
#[cfg(test)]
pub(crate) type PathMtuEntry = fips_core::node::path_mtus::PathMtuEntry<crate::time::HostInstant>;

/// [`Node::effective_mtu`] of the node with these `peers` and `transports`,
/// for a caller that has another part of the node to change.
fn effective_mtu(
    peers: &PeerMap,
    transports: &Transports,
    peer: &NodeAddr,
    transport_id: TransportId,
    addr: &TransportAddr,
) -> Option<u16> {
    let transport = transports.get(&transport_id)?;
    let link_mtu = transport.link_mtu(addr);
    let oriented = transport.transport_type().connection_oriented;
    let proven = peers.get(peer).and_then(|p| {
        let paths = p.bundle()?.paths();
        paths.get(paths.find(transport_id, addr)?)?.live().mtu()
    });
    let carried = crate::proto::path::carried(usize::from(link_mtu), proven, oriented);
    Some(u16::try_from(carried).unwrap_or(link_mtu))
}

/// [`Node::next_mtu`], as [`effective_mtu`] is [`Node::effective_mtu`].
pub(in crate::node) fn next_mtu(
    peers: &PeerMap,
    transports: &Transports,
    peer: &NodeAddr,
) -> Option<u16> {
    let p = peers.get(peer)?;
    let tid = p.transport_id()?;
    match p.current_addr() {
        Some(addr) => effective_mtu(peers, transports, peer, tid, addr),
        None => transports.get(&tid).map(|t| t.mtu()),
    }
}

// The log lines below name the module they were first in as their target, a
// seed's the lookup handler's and a release's the node's own, so a log filter or
// a script that names one goes on matching them.
impl Node {
    /// The largest frame `peer`'s path at (`transport_id`, `addr`) carries:
    /// the link MTU this node applies to it, or the smaller size the link's
    /// path machine has proven the path carries (FRC-1203), by the rule the
    /// path machine also judges a `FilterAnnounce` by (`path::carried`). A
    /// path proven at no size above the smallest, a path on a
    /// connection-oriented transport, and every path of a link with
    /// multipath off, has the link MTU. `None` when the transport is not
    /// registered.
    pub(in crate::node) fn effective_mtu(
        &self,
        peer: &NodeAddr,
        transport_id: TransportId,
        addr: &TransportAddr,
    ) -> Option<u16> {
        effective_mtu(
            &self.peers,
            &self.runtime.transports,
            peer,
            transport_id,
            addr,
        )
    }

    /// The largest frame the link to the direct peer `peer` carries where it
    /// sends now: [`Self::effective_mtu`] of its active path, or the
    /// transport's MTU while the link has no address. `None` when the peer
    /// or its transport is unknown.
    pub(in crate::node) fn next_mtu(&self, peer: &NodeAddr) -> Option<u16> {
        next_mtu(&self.peers, &self.runtime.transports, peer)
    }

    /// Lower every session whose next hop is `peer` to `mtu` at once; a
    /// session's own path MTU rises only on its destination's notifications.
    pub(in crate::node) fn tighten_via(&mut self, peer: &NodeAddr, mtu: u16) {
        for dest in self.sessions.dests() {
            let via_peer = self
                .find_next_hop(&dest)
                .is_some_and(|hop| hop.node_addr() == peer);
            if via_peer {
                self.sessions.routed(&dest, mtu);
            }
        }
    }

    /// Seed the path MTU of a directly-connected peer.
    ///
    /// Called when an FMP link-layer peer is promoted to active. The seed
    /// value is the local outgoing-link MTU on the peer's transport, or the
    /// smaller size its path is proven to carry ([`Self::effective_mtu`]),
    /// which is the actual link constraint for direct-link traffic. Whether it
    /// replaces what is stored is `PathMtus::seed`'s rule.
    ///
    /// Without this seed, configured/auto-connect peers (which establish
    /// sessions without going through the discovery Lookup flow) have no
    /// entry for their Ipv6Address, causing `per_flow_max_mss` to fall back to
    /// the global ceiling and the SYN-time TCP MSS clamp to over-estimate the
    /// effective path.
    pub(in crate::node) fn seed_path_mtu_for_link_peer(
        &mut self,
        peer_addr: &NodeAddr,
        peer_key: PeerKey,
        transport_id: TransportId,
        addr: &TransportAddr,
    ) {
        self.seed_mtu(peer_addr, peer_key, transport_id, addr, false);
    }

    /// [`Self::seed_path_mtu_for_link_peer`], with `relink` true when the
    /// peer's traffic has moved to another path of its link: the value is
    /// then replaced outright, as for a move to another transport, since a
    /// tighter value learned on the old path describes a path the peer's
    /// traffic no longer takes, or when the active path's proven size has
    /// changed, either way.
    pub(in crate::node) fn seed_mtu(
        &mut self,
        peer_addr: &NodeAddr,
        peer_key: PeerKey,
        transport_id: TransportId,
        addr: &TransportAddr,
        relink: bool,
    ) {
        let Some(link_mtu) = self.effective_mtu(peer_addr, transport_id, addr) else {
            debug!(
                target: "fips::node::handlers::lookup",
                peer = %self.peer_display_name(peer_addr),
                transport_id = %transport_id,
                "seed_path_mtu_for_link_peer: transport not registered, skipping seed"
            );
            return;
        };
        // A locally derived MTU is deliberately exempt from the actionable
        // floor, so this seeds the value either way, and a narrow link is not
        // by itself worth reporting: BLE negotiates its MTU per connection and
        // lands below the floor routinely, where the tight clamp the seed
        // produces is exactly what the flow needs. Warn only where the link
        // admits no TCP payload byte at all, since there the SYN-time clamp
        // has nothing usable to derive and drops the peer onto the
        // conservative fallback ceiling for as long as the link stands.
        if crate::ipv6tun::mtu::mss_ceiling(link_mtu) == 0 {
            warn!(
                target: "fips::node::handlers::lookup",
                peer = %self.peer_display_name(peer_addr),
                link_mtu = link_mtu,
                "Link MTU leaves no room for a TCP payload byte; TCP to this peer \
                 will not work until the link or the transport's mtu setting changes"
            );
        }
        let fips_addr = Ipv6Address::from_node_addr(peer_addr);
        let (seeded, news) =
            self.path_mtus
                .seed(fips_addr, peer_key, transport_id, link_mtu, relink);
        self.runtime.adapter.tell(news);
        match seeded.write {
            Write::Kept { existing } => debug!(
                target: "fips::node::handlers::lookup",
                peer = %self.peer_display_name(peer_addr),
                fips_addr = %fips_addr,
                link_mtu = link_mtu,
                existing = existing,
                "seed_path_mtu_for_link_peer: keeping tighter existing value"
            ),
            Write::Wrote { prior, len } => debug!(
                target: "fips::node::handlers::lookup",
                peer = %self.peer_display_name(peer_addr),
                fips_addr = %fips_addr,
                link_mtu = link_mtu,
                prior = ?prior,
                prior_transport = ?seeded.prior_transport,
                transport_id = %transport_id,
                relinked = seeded.relinked,
                map_len = len,
                "seed_path_mtu_for_link_peer: wrote link MTU"
            ),
        }
    }

    /// Drop the path MTU learned for a destination whose path is no longer
    /// valid, then restore what is known locally.
    ///
    /// A path MTU comes from two sources: values a remote party supplied
    /// (discovery responses, `MtuExceeded`, path MTU notifications) and the
    /// link MTU this node reads from its own transport configuration for a
    /// directly connected peer. When the path is declared broken or the session
    /// goes away, the remote-supplied value describes a path that no longer
    /// exists and must not outlive it, but the locally derived one is still
    /// true. Removing the entry and then re-running the link-peer seed keeps
    /// the second while discarding the first; a plain removal would silently
    /// drop a direct peer back to the conservative ceiling until its link
    /// re-handshakes.
    ///
    /// The session's own estimate described the same dead path, so it goes
    /// too. Every caller but the PathBroken route closes the session before
    /// calling this, so there is one to change only on that route, where the
    /// session survives the event.
    pub(in crate::node) fn path_mtu_lookup_release(&mut self, addr: &NodeAddr) {
        self.sessions.path_gone(addr);
        let name = self.peer_display_name(addr);
        self.release_path_mtu(addr, &name);
    }

    /// The part of [`Self::path_mtu_lookup_release`] beside the session: the
    /// stored value, for a caller whose session to `addr` keeps its own
    /// estimate. The line calls the destination `name`.
    pub(in crate::node) fn release_path_mtu(&mut self, addr: &NodeAddr, name: &str) {
        let fips_addr = Ipv6Address::from_node_addr(addr);
        let (released, news) = self.path_mtus.release(&fips_addr);
        self.runtime.adapter.tell(news);
        if released {
            debug!(
                target: "fips::node",
                dest = %name,
                fips_addr = %fips_addr,
                "Released path_mtu_lookup entry for an invalidated path"
            );
        }
        self.reseed_path_mtu(addr);
    }

    /// Seed the path MTU of `addr` again from its link, if it is a peer whose
    /// link is up: an entry that is dropped may have been sitting on top of a
    /// seed, since a tighter remote claim overwrites a direct peer's link MTU.
    pub(in crate::node) fn reseed_path_mtu(&mut self, addr: &NodeAddr) {
        if let Some(peer) = self.peers.get(addr)
            && let Some(transport_id) = peer.transport_id()
            && let Some(transport_addr) = peer.current_addr().cloned()
        {
            let key = PeerKey::from_xonly(&peer.pubkey());
            self.seed_path_mtu_for_link_peer(addr, key, transport_id, &transport_addr);
        }
    }
}
