//! Per-destination path MTU state, published to the IPv6 adapter.
//!
//! Every writer, the release paths and the expiry pass live in the node.
//! The map records, beside each entry, the key of the peer it describes, and
//! every change to it is pushed to the adapter while one is attached, so the
//! adapter's copy follows the map without reading it.
//!
//! The size a direct link carries is worked out here too: what one of its
//! paths takes, the value a direct peer's entry is seeded with, and the
//! lowering of the sessions routed over the link when its path narrows.

use crate::ipv6tun::link::{FromMesh, HostLink, PeerKey};
use crate::node::Node;
use crate::node::runtime::Transports;
use crate::node::settle::PeerMap;
pub(crate) use crate::proto::framing::payload_limit;
use fips_core::identity::{Ipv6Address, NodeAddr};
use fips_core::transport::{TransportAddr, TransportId};
use std::collections::HashMap;
use std::collections::hash_map::Iter;
use tracing::{debug, warn};

/// One `path_mtu_lookup` entry: the MTU the TCP MSS clamp reads, plus how
/// the entry is released.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathMtuEntry {
    /// Path MTU in bytes.
    pub mtu: u16,
    /// The instant, on the route clock (`Node::route_now`), at which a
    /// discovery `LookupResponse` supplied this value, or `None` for an
    /// entry that some event releases instead of a timer.
    ///
    /// The discovery carrier is the one with no release path: it writes an
    /// entry for a destination this node may never open a session with, and
    /// every caller of `path_mtu_lookup_release` fires on session or peer
    /// state.
    /// A link MTU this node derived from its own transport, and a value
    /// learned inside a session, are both released by an event that says the
    /// thing they describe is gone, so they carry no deadline.
    pub learned: Option<crate::time::HostInstant>,
}

impl PathMtuEntry {
    /// An entry released by an event rather than a timer: a locally derived
    /// link MTU, or a value learned inside a session.
    pub fn held(mtu: u16) -> Self {
        Self { mtu, learned: None }
    }

    /// A remote party's claim stored at `at` for a destination with no
    /// other release path. Expires.
    pub fn learned(mtu: u16, at: crate::time::HostInstant) -> Self {
        Self {
            mtu,
            learned: Some(at),
        }
    }
}

/// The per-destination path MTU map, keyed by [`Ipv6Address`] (the IPv6
/// form of a peer's node address).
///
/// Every insert and every removal goes through here. An insert normally
/// names the peer's key, and while an adapter is attached each change to a
/// keyed entry reaches it as a [`FromMesh::PathMtu`] in the order the map
/// saw it. An entry stored without a key (`insert_unkeyed`) is never
/// published.
#[derive(Default)]
pub(crate) struct PathMtuMap {
    /// The entries themselves.
    entries: HashMap<Ipv6Address, PathMtuEntry>,
    /// The key of the peer each entry describes.
    keys: HashMap<Ipv6Address, PeerKey>,
    /// Where changes go while the adapter wants the path MTU feed.
    feed: Option<HostLink>,
}

impl PathMtuMap {
    /// The entry for `addr`.
    pub(crate) fn get(&self, addr: &Ipv6Address) -> Option<&PathMtuEntry> {
        self.entries.get(addr)
    }

    /// How many entries the map holds.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Every entry.
    pub(crate) fn iter(&self) -> Iter<'_, Ipv6Address, PathMtuEntry> {
        self.entries.iter()
    }

    /// Store `entry` for `addr`, the address of the peer whose key is `key`,
    /// and publish it. Returns the entry it replaced.
    pub(crate) fn insert(
        &mut self,
        addr: Ipv6Address,
        key: PeerKey,
        entry: PathMtuEntry,
    ) -> Option<PathMtuEntry> {
        debug_assert_eq!(
            key.address(),
            addr,
            "a path MTU entry under another peer's key"
        );
        self.keys.insert(addr, key);
        self.publish(key, Some(entry));
        self.entries.insert(addr, entry)
    }

    /// Store `entry` for `addr` with no key and without publishing it.
    ///
    /// Only for an entry whose peer key is unknown, which no production
    /// writer reaches: the session writers fall back to it only if their
    /// session has no key, and their admission rules exclude that. Tests
    /// that seed the map by address use it. A key-less entry never reaches
    /// the adapter, so one that replaces a keyed entry releases it there.
    pub(crate) fn insert_unkeyed(
        &mut self,
        addr: Ipv6Address,
        entry: PathMtuEntry,
    ) -> Option<PathMtuEntry> {
        if let Some(key) = self.keys.remove(&addr) {
            self.publish(key, None);
        }
        self.entries.insert(addr, entry)
    }

    /// Drop the entry for `addr` and publish the release. Returns it.
    pub(crate) fn remove(&mut self, addr: &Ipv6Address) -> Option<PathMtuEntry> {
        let removed = self.entries.remove(addr);
        if let Some(key) = self.keys.remove(addr) {
            self.publish(key, None);
        }
        removed
    }

    /// Start publishing to `feed`, first replaying every entry.
    pub(crate) fn attach(&mut self, feed: HostLink) {
        for (addr, entry) in &self.entries {
            if let Some(key) = self.keys.get(addr) {
                feed.send(FromMesh::PathMtu {
                    peer: *key,
                    payload_limit: Some(payload_limit(entry.mtu)),
                });
            }
        }
        self.feed = Some(feed);
    }

    /// Stop publishing.
    pub(crate) fn detach(&mut self) {
        self.feed = None;
    }

    /// Send one change to the adapter, if one is attached.
    fn publish(&self, key: PeerKey, entry: Option<PathMtuEntry>) {
        if let Some(feed) = &self.feed {
            feed.send(FromMesh::PathMtu {
                peer: key,
                payload_limit: entry.map(|e| payload_limit(e.mtu)),
            });
        }
    }
}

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

// The log lines below name the lookup handler's module as their target, so a
// log filter or a script that names that module goes on matching them.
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
        let dests: Vec<NodeAddr> = self.sessions.keys().copied().collect();
        for dest in dests {
            let via_peer = self
                .find_next_hop(&dest)
                .is_some_and(|hop| hop.node_addr() == peer);
            if via_peer && let Some(mmp) = self.sessions.get_mut(&dest).and_then(|s| s.mmp_mut()) {
                mmp.path_mtu.seed_source_mtu(mtu);
            }
        }
    }

    /// Seed `path_mtu_lookup` for a directly-connected peer.
    ///
    /// Called when an FMP link-layer peer is promoted to active. The seed
    /// value is the local outgoing-link MTU on the peer's transport, or the
    /// smaller size its path is proven to carry ([`Self::effective_mtu`]),
    /// which is the actual link constraint for direct-link traffic. Stored only
    /// when no tighter value exists: discovery's reverse-path bottleneck
    /// or MMP `MtuExceeded` reactive learning take precedence when smaller.
    ///
    /// Without this seed, configured/auto-connect peers (which establish
    /// sessions without going through the discovery Lookup flow) leave
    /// `path_mtu_lookup` empty for their Ipv6Address, causing
    /// `per_flow_max_mss` to fall back to the global ceiling and the
    /// SYN-time TCP MSS clamp to over-estimate the effective path.
    ///
    /// The never-loosen rule is scoped to a single link. A tighter value is
    /// evidence about the path it was measured on, so re-seeding from a
    /// *different* transport than the one that last seeded this destination
    /// replaces it outright: the peer has moved, and the old measurement
    /// describes a path it no longer uses. Without that, a peer once
    /// reachable only over a low-MTU link stays clamped to it for the process
    /// lifetime even after moving to a wider one.
    ///
    /// A destination with no prior seed keeps the never-loosen rule unchanged
    /// — nothing yet says which link its value describes, so a value learned
    /// from discovery or from reactive `MtuExceeded` is assumed to be about
    /// the link now being seeded and is not discarded.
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
        let fips_addr = fips_core::identity::Ipv6Address::from_node_addr(peer_addr);
        // Only a *prior seed from another transport* proves the peer has
        // moved. With no prior seed the existing value came from discovery or
        // reactive learning about the path we are seeding now, so the
        // never-loosen rule still applies to it.
        let prior_seed = self.path_mtu_seeded_by.get(&fips_addr).copied();
        let relinked = relink || prior_seed.is_some_and(|prior| prior != transport_id);
        // Recorded whether or not the value changes: the next seed needs to
        // know which link this one described, otherwise a peer whose first
        // seed was declined never registers a link at all and a later move
        // cannot be detected.
        self.path_mtu_seeded_by.insert(fips_addr, transport_id);
        match self.path_mtu_lookup.get(&fips_addr).copied() {
            Some(existing) if !relinked && existing.mtu <= link_mtu => {
                // Keep the tighter learned value; never loosen within a link.
                // `relinked` is the case upstream's held/release lifecycle does
                // not reach: two links to one peer can be up at once, so the
                // old entry is never released and a wider seed from the new
                // transport would otherwise be refused forever.
                debug!(
                    target: "fips::node::handlers::lookup",
                    peer = %self.peer_display_name(peer_addr),
                    fips_addr = %fips_addr,
                    link_mtu = link_mtu,
                    existing = existing.mtu,
                    "seed_path_mtu_for_link_peer: keeping tighter existing value"
                );
            }
            other => {
                // Held, not expiring: this describes a link this node can see
                // for itself, and it is released when the link goes.
                self.path_mtu_lookup.insert(
                    fips_addr,
                    peer_key,
                    crate::node::path_mtu::PathMtuEntry::held(link_mtu),
                );
                debug!(
                    target: "fips::node::handlers::lookup",
                    peer = %self.peer_display_name(peer_addr),
                    fips_addr = %fips_addr,
                    link_mtu = link_mtu,
                    prior = ?other,
                    prior_transport = ?prior_seed,
                    transport_id = %transport_id,
                    relinked = relinked,
                    map_len = self.path_mtu_lookup.len(),
                    "seed_path_mtu_for_link_peer: wrote link MTU"
                );
            }
        }
    }
}
