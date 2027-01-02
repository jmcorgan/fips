//! Path candidate intake (FRC-1203): what the node's sources say about
//! where a linked peer may be reachable, turned into the `Candidate` and
//! `Unlisted` inputs of the peer's path machine.
//!
//! The peer table keeps what each source lists, and says what a report gives
//! (`../settle/peers/listings.rs`): most are repeats, and give nothing.
//!
//! Every intake step runs only with multipath enabled; with it disabled
//! the node reports nothing and lists nothing. [`mdns_lane`], which chooses
//! the UDP instance of an mDNS advert, also serves the dial of a new peer and
//! so runs either way.

use std::collections::HashMap;
use std::net::SocketAddr;

use fips_core::proto::path::{Input, Source};

use crate::config::{PeerAddress, PeerConfig};
use crate::node::Node;
use crate::node::settle::Feed;
use crate::transport::{TransportHandle, udp_dial_addr};
use fips_core::identity::{NodeAddr, PeerIdentity};
use fips_core::transport::{TransportAddr, TransportId};

/// What an mDNS event says of an address of a linked peer.
#[derive(Debug)]
pub(in crate::node) enum Advert {
    /// It is advertised, and reached at this pair.
    Found(TransportId, TransportAddr),
    /// It is advertised no longer.
    Gone(SocketAddr),
}

/// A UDP transport an mDNS advert may be attributed to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) struct UdpLane {
    /// The transport.
    pub(in crate::node) id: TransportId,
    /// The OS index of the interface it is bound to, if it is bound to one.
    pub(in crate::node) ifindex: Option<u32>,
    /// Its local address.
    pub(in crate::node) local: SocketAddr,
    /// Whether its socket is IPv6 only (`IPV6_V6ONLY`).
    pub(in crate::node) only_v6: bool,
}

/// The UDP transport an mDNS advert of `addr` that arrived on `interfaces`
/// is dialled from, and is a path candidate on for a linked peer, with the
/// address it reaches it at: among the `lanes` that can send to `addr`, one
/// bound to one of those interfaces, or else the one a configured address
/// takes. Either way a lane of `addr`'s own address family comes before a
/// dual-stack one, and then the lowest id.
/// With two instances bound to two interfaces, the advert's own interface is
/// the one its address is reachable on.
pub(in crate::node) fn mdns_lane(
    lanes: &[UdpLane],
    addr: SocketAddr,
    interfaces: &[u32],
) -> Option<(TransportId, SocketAddr)> {
    lanes
        .iter()
        .filter_map(|l| Some((l, udp_dial_addr(l.local, l.only_v6, addr)?)))
        .min_by_key(|(l, dial)| {
            let arrived = l.ifindex.is_some_and(|i| interfaces.contains(&i));
            (!arrived, *dial != addr, l.id.as_u32())
        })
        .map(|(l, dial)| (l.id, dial))
}

/// The OS index of the interface the UDP transport `handle` is bound to,
/// if it names one that exists now. Only unix maps a name to an index.
fn bound_index(handle: &TransportHandle) -> Option<u32> {
    let TransportHandle::Udp(udp) = handle else {
        return None;
    };
    let name = udp.interface()?;
    #[cfg(unix)]
    {
        let name = std::ffi::CString::new(name).ok()?;
        // SAFETY: `name` is a valid NUL-terminated string for the call's
        // duration.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        (index != 0).then_some(index)
    }
    #[cfg(not(unix))]
    {
        let _ = name;
        None
    }
}

impl Node {
    /// The UDP transports an mDNS advert may be attributed to: operational and
    /// not carrying a NAT traversal, with their bound interfaces.
    pub(in crate::node) fn udp_lanes(&self) -> Vec<UdpLane> {
        self.runtime
            .transports
            .iter()
            .filter(|(id, handle)| {
                handle.transport_type().name == "udp"
                    && handle.is_operational()
                    && !self.runtime.transports.adopted().contains(id)
            })
            .filter_map(|(id, handle)| {
                Some(UdpLane {
                    id: *id,
                    ifindex: bound_index(handle),
                    local: handle.local_addr()?,
                    only_v6: handle.only_v6(),
                })
            })
            .collect()
    }

    /// `feed` reports that the linked peer `peer` may be reachable at
    /// (`transport`, `addr`): step what the report gives into the peer's
    /// path machine. Nothing is listed or stepped with multipath disabled,
    /// or for a peer the node does not hold.
    pub(in crate::node) async fn intake(
        &mut self,
        peer: &NodeAddr,
        feed: Feed,
        transport: TransportId,
        addr: TransportAddr,
    ) {
        if !self.config().node.path.enabled || !self.peers.contains_key(peer) {
            return;
        }
        let now = crate::time::mono_ms();
        let inputs = self
            .paths
            .listings
            .report(*peer, feed, transport, addr, now);
        for input in inputs {
            self.step_path(peer, input).await;
        }
    }

    /// Take what an mDNS event says of an address of the linked peer `peer`.
    pub(in crate::node) async fn intake_mdns(&mut self, peer: &NodeAddr, advert: Advert) {
        match advert {
            Advert::Found(transport, addr) => {
                self.intake(peer, Feed::Mdns, transport, addr).await;
            }
            // With multipath disabled nothing is listed, so nothing is
            // withdrawn.
            Advert::Gone(addr) => {
                for input in self.paths.listings.withdraw(peer, addr) {
                    self.step_path(peer, input).await;
                }
            }
        }
    }

    /// Unlist what the feeds have gone silent on, offer what was withdrawn
    /// and came back once it may be, and drop the listings of peers no
    /// longer held, stepping each input into its peer's machine. Runs on the
    /// discovery tick.
    pub(in crate::node) async fn intake_expire(&mut self) {
        if !self.config().node.path.enabled {
            return;
        }
        let now = crate::time::mono_ms();
        let peers = &self.peers;
        let inputs = self
            .paths
            .listings
            .expire(now, |peer| peers.contains_key(peer));
        for (peer, input) in inputs {
            self.step_path(&peer, input).await;
        }
    }

    /// Read the facts again: step every linked peer's path machine with a
    /// poll, so a change in the facts its rules read (the peer ACL, a
    /// transport started or adopted) takes effect within one discovery
    /// tick, whatever source fed its candidates. The capability gate and a
    /// Dead path's cadence then read the facts as they are now (FRC-1203), and
    /// the poll offers again each candidate a rule refused, so an ACL reload
    /// or an added transport admits it without a fresh report of it. A poll is
    /// used rather than a step at each place a fact changes, since those are
    /// several and a missed one is silent, while a poll before a machine's
    /// next wake, with the facts unchanged, does nothing. Runs on the
    /// discovery tick; nothing is stepped with multipath disabled.
    pub(in crate::node) async fn reread(&mut self) {
        if !self.config().node.path.enabled {
            return;
        }
        let linked: Vec<NodeAddr> = self.peers.keys().copied().collect();
        for peer in linked {
            self.step_path(&peer, Input::Poll).await;
        }
    }

    /// The path machine of the link to `peer` has started again with an
    /// empty candidate table, at a promotion or a won crossed handshake:
    /// forget what the feeds listed for the old one, so each feed's next
    /// report offers its pairs to the new one, and offer the peer's
    /// configured and advertised addresses to it now.
    pub(in crate::node) async fn paths_renewed(&mut self, peer: &NodeAddr) {
        if !self.config().node.path.enabled {
            return;
        }
        self.paths.listings.forget(peer);
        let config = self.config_of(peer);
        self.offer_configured(peer, config.as_ref()).await;
    }

    /// Offer every linked peer's configured addresses, and the direct
    /// endpoints of its cached Nostr advert, as whole lists: a pair new to
    /// a list is a candidate, and one gone from it is unlisted. A linked
    /// peer the configuration does not name lists none. Runs on the
    /// discovery tick and after the configured peers change.
    pub(in crate::node) async fn offer_configs(&mut self) {
        if !self.config().node.path.enabled {
            return;
        }
        let configs: HashMap<NodeAddr, PeerConfig> = self
            .config()
            .peers()
            .iter()
            .filter_map(|pc| {
                PeerIdentity::from_npub(&pc.npub)
                    .ok()
                    .map(|id| (*id.node_addr(), pc.clone()))
            })
            .collect();
        let linked: Vec<NodeAddr> = self.peers.keys().copied().collect();
        for peer in linked {
            self.offer_configured(&peer, configs.get(&peer)).await;
        }
    }

    /// `connect` named `address` for the linked peer `peer`, whose link is
    /// live: hold the address as a path candidate from the operator's
    /// request rather than dial it (FRC-1203). Every request is fresh, so
    /// it also offers again a pair given up on. For a peer not known to be
    /// capable the candidate opens capability probing and nothing more.
    /// Returns, for a capable peer, whether the pair was already held as a
    /// path; `None` for a peer not known to be capable, whose reply stays
    /// the one a node without multipath gives, and for an address that
    /// resolves to no pair, which is left to the dialler.
    pub(in crate::node) async fn connect_candidate(
        &mut self,
        peer: &NodeAddr,
        address: &PeerAddress,
    ) -> Option<bool> {
        if !names_endpoint(address) {
            return None;
        }
        let (transport, addr) = self.resolve_peer_address(address)?;
        let held = self.peers.get(peer)?;
        let capable = held.bundle().is_some_and(|b| b.capable());
        let path = !matches!(
            held.path_match(transport, &addr),
            fips_core::proto::path::Match::None
        );
        let input = Input::Candidate {
            transport,
            addr,
            source: Source::Request,
        };
        self.step_path(peer, input).await;
        capable.then_some(path)
    }

    /// The configuration's entry for `peer`, if it names the peer.
    fn config_of(&self, peer: &NodeAddr) -> Option<PeerConfig> {
        self.config()
            .peers()
            .iter()
            .find(|pc| PeerIdentity::from_npub(&pc.npub).is_ok_and(|id| id.node_addr() == peer))
            .cloned()
    }

    /// List `config`'s addresses for the linked peer `peer` as the
    /// configuration feed, and its cached advert's direct endpoints as the
    /// Nostr feed, stepping what changes into the peer's path machine.
    async fn offer_configured(&mut self, peer: &NodeAddr, config: Option<&PeerConfig>) {
        if !self.peers.contains_key(peer) {
            return;
        }
        let (configured, advertised) = match config {
            Some(config) => {
                let configured: Vec<PeerAddress> = config
                    .addresses_by_priority()
                    .into_iter()
                    .cloned()
                    .collect();
                let advertised = self
                    .runtime
                    .features
                    .nostr()
                    .cached_addresses(
                        config,
                        &configured,
                        &self.config().node.rendezvous.nostr,
                        Self::now_ms(),
                    )
                    .await;
                (self.pairs_of(&configured), self.pairs_of(&advertised))
            }
            None => (Vec::new(), Vec::new()),
        };
        let now = crate::time::mono_ms();
        for (feed, pairs) in [(Feed::Config, configured), (Feed::Nostr, advertised)] {
            let inputs = self.paths.listings.list(*peer, feed, &pairs, now);
            for input in inputs {
                self.step_path(peer, input).await;
            }
        }
    }

    /// The pairs `addresses` resolve to as the dialler resolves them, in
    /// order. Left out: an address that does not name one ([`names_endpoint`]),
    /// and one no transport here can carry. The second is left out without a
    /// line, since every linked peer's addresses are resolved again on each
    /// discovery tick.
    fn pairs_of(&self, addresses: &[PeerAddress]) -> Vec<(TransportId, TransportAddr)> {
        addresses
            .iter()
            .filter(|addr| names_endpoint(addr))
            .filter_map(|addr| self.pair_of(addr).ok())
            .collect()
    }
}

/// Whether `addr` can name a pair of a peer's link. Two kinds cannot: the
/// `nat` pseudo-address, which names a NAT traversal rather than an endpoint
/// (a node discards a traversal to a peer it is already linked with,
/// FRC-1601), and a UDP or TCP address that is a host name rather
/// than a socket address, which would name a pair the link never holds (its
/// paths hold the numeric address the peer is heard from) and so open a
/// second path to the same endpoint.
fn names_endpoint(addr: &PeerAddress) -> bool {
    let kind = addr.spec().kind;
    !(kind == "udp" || kind == "tcp") || addr.addr.parse::<SocketAddr>().is_ok()
}
