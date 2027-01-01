//! What the node holds of the IPv6 adapter: its handles, the node's ends of
//! the link to it, and what the node has published to it.
//!
//! The attach and the detach, in their order, are in
//! `../handlers/host_link.rs`; the start and stop of the adapter's device and
//! DNS responder are called from `../lifecycle/mod.rs`.

use fips_core::node::identities::KeyNews;
use fips_core::node::path_mtus::Publish;
use tokio::sync::mpsc;

use super::{Kept, or_idle};
use crate::ipv6tun::lifecycle::Handles;
use crate::ipv6tun::link::{Datagram, DatagramRx, FromMesh, HostLink, Learned, LearnedRx, PeerKey};
use crate::ipv6tun::outbound;
use crate::node::handlers::host_link::NodeMtuFeed;

/// The IPv6 adapter's handles and the node's side of the link to it.
pub(in crate::node) struct Adapter {
    /// TUN and DNS child state and handles: our address, the TUN state and
    /// the ICMPv6 rate limiter; the TUN device name, channels, reader and
    /// writer threads and (macOS/FreeBSD) shutdown pipe; and the DNS
    /// responder task, bound address and peer-alias sender.
    ipv6tun: Handles,

    /// The node's end of the link to the IPv6 adapter: `Some` from the
    /// attach in `start()` until teardown drops the packet channels.
    host_link: Option<HostLink>,

    /// The node's receiver of the adapter's datagrams: `Some` from the
    /// attach until the receive loop takes it, or teardown drops it.
    datagram_rx: Option<DatagramRx>,

    /// The node's receiver of the keys the adapter learned: `Some` from the
    /// attach until the receive loop takes it, or teardown drops it.
    learned_rx: Option<LearnedRx>,

    /// What this node has published to the IPv6 adapter of its node-wide
    /// payload limit, and the TCP MSS ceiling it last logged.
    ///
    /// It answers half of a question whose other half is the node's
    /// `path_mtus`: those supply the per-destination limit, this the
    /// local-egress one, and the adapter's clamp takes the smaller.
    mtu: NodeMtuFeed,
}

/// What [`Adapter::take`] hands the receive loop, each receiver idle where
/// there is none.
pub(in crate::node) struct Taken {
    /// The packets of a TUN the embedder owns; idle when it owns none.
    pub(in crate::node) app: Kept<Vec<u8>>,
    /// The adapter's datagrams; idle when no start attached the adapter.
    pub(in crate::node) datagrams: Kept<Datagram>,
    /// The keys the adapter's DNS responder learned; idle as the datagrams
    /// are.
    pub(in crate::node) learned: Kept<Learned>,
}

/// How a datagram fits the path to its destination.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::node) enum Fitted {
    /// As it is.
    Whole,
    /// As these pieces, in order.
    Pieces(Vec<Vec<u8>>),
    /// It does not, and the host is to be told the limit.
    TooBig,
}

impl From<KeyNews> for FromMesh {
    fn from(news: KeyNews) -> Self {
        match news {
            KeyNews::Known(peer) => Self::KnownKey { peer },
            KeyNews::Forgotten { key: peer, learned } => Self::ForgotKey { peer, learned },
        }
    }
}

impl From<Publish> for FromMesh {
    fn from(news: Publish) -> Self {
        let Publish {
            peer,
            payload_limit,
        } = news;
        Self::PathMtu {
            peer,
            payload_limit,
        }
    }
}

impl Adapter {
    /// The adapter whose handles are `ipv6tun`, not attached.
    pub(in crate::node) fn new(ipv6tun: Handles) -> Self {
        Self {
            ipv6tun,
            host_link: None,
            datagram_rx: None,
            learned_rx: None,
            // Seeded at the IPv6 minimum, which is what `transport_mtu()`
            // itself falls back to when nothing is bound. Refreshed before
            // the TUN threads start and on every change to the bound set.
            mtu: NodeMtuFeed::new(),
        }
    }

    /// The adapter's handles, to read.
    pub(in crate::node) fn ipv6tun(&self) -> &Handles {
        &self.ipv6tun
    }

    /// The adapter's handles, to start, stop or feed what they hold.
    pub(in crate::node) fn ipv6tun_mut(&mut self) -> &mut Handles {
        &mut self.ipv6tun
    }

    /// Hold the node's ends of the link an attach has made.
    pub(in crate::node) fn link(
        &mut self,
        host_link: HostLink,
        datagrams: DatagramRx,
        learned: LearnedRx,
    ) {
        self.host_link = Some(host_link);
        self.datagram_rx = Some(datagrams);
        self.learned_rx = Some(learned);
    }

    /// Drop the node's ends of the link, the sender first. It is the only one,
    /// so the adapter then sees the link end.
    pub(in crate::node) fn unlink(&mut self) {
        self.host_link = None;
        self.datagram_rx = None;
        self.learned_rx = None;
    }

    /// Take what the adapter sends the node, for a receive loop.
    pub(in crate::node) fn take(&mut self) -> Taken {
        Taken {
            app: or_idle(self.ipv6tun.app_packets(), || mpsc::channel(1)),
            datagrams: or_idle(self.datagram_rx.take(), || mpsc::channel(1)),
            learned: or_idle(self.learned_rx.take(), || mpsc::channel(1)),
        }
    }

    /// What the node has published of its node-wide limit, and what it has
    /// logged and warned of it.
    pub(in crate::node) fn mtu(&self) -> &NodeMtuFeed {
        &self.mtu
    }

    /// Send the adapter what an owner of the node has to tell it, in order.
    /// Nothing is sent while there is no link; an owner that was not told of
    /// an adapter then has nothing to tell.
    pub(in crate::node) fn tell<T: Into<FromMesh>>(&self, news: impl IntoIterator<Item = T>) {
        if let Some(host_link) = &self.host_link {
            for news in news {
                host_link.send(news.into());
            }
        }
    }

    /// Push the node-wide payload `limit` to the adapter if it differs from
    /// the last one published. With no link it is recorded for the next
    /// attach to carry.
    pub(in crate::node) fn publish(&self, limit: u16) {
        if self.mtu.publish(limit)
            && let Some(host_link) = &self.host_link
        {
            host_link.send(FromMesh::NodeMtu {
                payload_limit: limit,
            });
        }
    }

    /// How `payload`, a datagram of ours to `peer`, fits a path that carries
    /// payloads of at most `limit` bytes: whole, or as IPv6 fragments when
    /// `outbound::split` splits it. It stays with the caller, who holds it whole
    /// again if a piece cannot be sent.
    pub(in crate::node) fn fit(&self, peer: &PeerKey, payload: &[u8], limit: u16) -> Fitted {
        if payload.len() <= usize::from(limit) {
            return Fitted::Whole;
        }
        let from = self.ipv6tun.our_addr();
        outbound::split(payload, peer, from, limit, rand::random())
            .map_or(Fitted::TooBig, Fitted::Pieces)
    }

    /// Clamp a TCP SYN in `payload`, a datagram of ours to `peer` that was held,
    /// again: to the smaller of `ceiling` and the path to `peer`, whose payload
    /// limit is `path_limit` when one is known. Returns the MSS written, or
    /// `None` when the payload is not a SYN or already fits.
    pub(in crate::node) fn reclamp(
        &self,
        peer: &PeerKey,
        payload: &mut Vec<u8>,
        ceiling: u16,
        path_limit: Option<u16>,
    ) -> Option<u16> {
        outbound::reclamp(payload, peer, self.ipv6tun.our_addr(), ceiling, path_limit)
    }

    /// Whether the node holds its end of the link.
    #[cfg(test)]
    pub(in crate::node) fn linked(&self) -> bool {
        self.host_link.is_some()
    }

    /// The receiver of the keys the adapter learned, left where it is.
    #[cfg(test)]
    pub(in crate::node) fn learned_mut(&mut self) -> Option<&mut LearnedRx> {
        self.learned_rx.as_mut()
    }

    /// Hold `rx` as the receiver of the adapter's datagrams, for a test that
    /// keeps the sender.
    #[cfg(test)]
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(in crate::node) fn stage_datagrams(&mut self, rx: DatagramRx) {
        self.datagram_rx = Some(rx);
    }

    /// Hold `rx` as the receiver of the keys the adapter learned, for a test
    /// that keeps the sender.
    #[cfg(test)]
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(in crate::node) fn stage_learned(&mut self, rx: LearnedRx) {
        self.learned_rx = Some(rx);
    }
}

#[cfg(test)]
#[path = "tests/adapter.rs"]
mod tests;
