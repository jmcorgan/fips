//! The node's end of the link to the IPv6 adapter.
//!
//! The adapter attaches once per start, before its device opens, and the
//! node answers in line: who it is, the payload limit it last published, the
//! replay of every per-peer limit and every routable key the adapter asked
//! for, and the end of the replay. From then on the node pushes the
//! node-wide limit whenever it moves, each per-peer change as the path MTU
//! map makes it, and each key as the identity cache learns or forgets it.
//! The link ends at the teardown step that drops the packet channels.
//!
//! Up the link come the adapter's datagrams, each the host's packet with its
//! header compressed and the key of its destination, and the keys its DNS
//! responder handed to the host. The node sends a datagram as the TUN path
//! always has: checked against the node-wide limit, resolved through the
//! identity cache, checked against an established session's path MTU, then
//! sent, queued or refused. A refusal goes back to the adapter in line. A
//! datagram over either limit whose packet is at most 1280 bytes, on a path
//! under 1280, is not refused: it carries on whole and is sent as IPv6
//! fragments (`outbound::can_split` here, `outbound::split` where the
//! session sends it).

use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicU8, AtomicU16, Ordering};

use secp256k1::PublicKey;

use crate::config::{ConfigError, Grant, Principal};
use crate::ipv6tun::link::{self, Attach, Datagram, FromMesh, PeerKey, Refusal};
use crate::ipv6tun::mtu::mss_ceiling;
use crate::ipv6tun::outbound::can_split;
use crate::ipv6tun::tun::IPV6_MIN_MTU;
#[cfg(test)]
use crate::node::order::Mark;
use crate::node::path_mtu::payload_limit;
use crate::node::{Node, NodeError};
use fips_core::identity::NodeAddr;

/// Where the warning that the bound transports cannot carry a 1280-byte
/// IPv6 packet stands, judged each time the bound set changes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum ShortWatch {
    /// No TUN is up, so nothing is judged.
    Idle,
    /// A TUN is up and the transports carry the IPv6 minimum.
    Clear,
    /// A TUN is up and the transports fell short; the warning was given.
    Warned,
}

impl ShortWatch {
    /// The state after judging whether the transports are `short`, and
    /// whether to warn now: once each time they newly fall short while a
    /// TUN is up, not again on each change that leaves them short.
    pub(crate) fn judge(self, short: bool) -> (Self, bool) {
        match (self, short) {
            (Self::Idle, _) => (Self::Idle, false),
            (Self::Clear, true) => (Self::Warned, true),
            (Self::Warned, true) => (Self::Warned, false),
            (_, false) => (Self::Clear, false),
        }
    }

    /// The watch an `AtomicU8` holds; an unknown value reads as `Idle`.
    fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Clear,
            2 => Self::Warned,
            _ => Self::Idle,
        }
    }
}

/// What the node has published of its node-wide limit, the ceiling it last
/// logged at a transport change, and where the IPv6-minimum warning stands.
pub(crate) struct NodeMtuFeed {
    /// The payload limit last pushed, or the one `Attached` will carry.
    published: AtomicU16,
    /// The TCP MSS ceiling last logged at a transport change.
    logged: AtomicU16,
    /// A [`ShortWatch`].
    short: AtomicU8,
}

impl NodeMtuFeed {
    /// Both values at the IPv6 minimum, which is what `transport_mtu()`
    /// falls back to when nothing is bound.
    pub(crate) fn new() -> Self {
        Self {
            published: AtomicU16::new(payload_limit(IPV6_MIN_MTU)),
            logged: AtomicU16::new(mss_ceiling(IPV6_MIN_MTU)),
            short: AtomicU8::new(ShortWatch::Idle as u8),
        }
    }

    /// The payload limit last published.
    pub(crate) fn published(&self) -> u16 {
        self.published.load(Ordering::Relaxed)
    }

    /// Record `limit` as the payload limit published, and say whether it
    /// differs from the last one, which is when it has to be pushed.
    pub(crate) fn publish(&self, limit: u16) -> bool {
        // Read first: this runs per datagram, and the limit rarely moves.
        self.published() != limit && self.published.swap(limit, Ordering::Relaxed) != limit
    }

    /// Stop judging the IPv6 minimum until a TUN comes up again.
    pub(crate) fn idle_short(&self) {
        self.short.store(ShortWatch::Idle as u8, Ordering::Relaxed);
    }

    /// Start judging the IPv6 minimum afresh, as a TUN comes up.
    pub(crate) fn arm_short(&self) {
        self.short.store(ShortWatch::Clear as u8, Ordering::Relaxed);
    }

    /// Judge whether the transports are `short` of the IPv6 minimum, and
    /// say whether to warn now (see [`ShortWatch::judge`]).
    pub(crate) fn judge_short(&self, short: bool) -> bool {
        let (next, warn) = ShortWatch::from_u8(self.short.load(Ordering::Relaxed)).judge(short);
        self.short.store(next as u8, Ordering::Relaxed);
        warn
    }

    /// Swap in the TCP MSS ceiling `ceiling`, returning the one last logged.
    pub(crate) fn swap_logged(&self, ceiling: u16) -> u16 {
        self.logged.swap(ceiling, Ordering::Relaxed)
    }

    /// The TCP MSS ceiling last logged.
    #[cfg(test)]
    pub(crate) fn logged(&self) -> u16 {
        self.logged.load(Ordering::Relaxed)
    }
}

/// Whether the adapter's grant among `grants` covers the port `request`
/// asks for. The port is all a grant can withhold from the adapter: its
/// identity feed and learn request are kept whoever holds port 256.
fn granted(request: &Attach, grants: &[Grant]) -> Result<(), NodeError> {
    let Some(port) = request.port else {
        return Ok(());
    };
    let held = grants
        .iter()
        .any(|g| g.principal == Principal::Adapter && g.ports.contains(&port));
    if held {
        return Ok(());
    }
    Err(NodeError::Config(ConfigError::Validation(format!(
        "the IPv6 adapter needs port {port} for the TUN, but node.native_api.grants \
         gives it to another principal"
    ))))
}

impl Node {
    /// Attach the IPv6 adapter: take its request, answer it, and hand it its
    /// end of the link with the answer already queued.
    ///
    /// Runs inside `start()`, where the receive loop is not yet running, so
    /// the adapter has the whole reply before its device opens.
    pub(in crate::node) fn attach_host(&mut self) {
        mark!(Mark::Attach);
        let request = self.runtime.adapter.ipv6tun().attach_request();
        self.attach_with(request);
    }

    /// Refuse the adapter's attach if it would serve a port the grants in
    /// force do not give it: an app-owned TUN on a node whose configuration
    /// gives port 256 to a user, which validation cannot see because the
    /// embedder installs the TUN after the configuration is loaded.
    /// `start()` calls this before [`Node::attach_host`], so a refused
    /// adapter is never attached.
    pub(in crate::node) fn check_attach(&self) -> Result<(), NodeError> {
        mark!(Mark::CheckAttach);
        let request = self.runtime.adapter.ipv6tun().attach_request();
        granted(&request, &self.config().node.native_api.effective_grants())
    }

    /// Answer the attach `request`.
    fn attach_with(&mut self, request: Attach) {
        let Attach { port, feeds } = request;
        // `start()` checked the request against the grants before calling
        // the attach.
        debug_assert!(
            granted(&request, &self.config().node.native_api.effective_grants()).is_ok(),
            "the adapter attached to a port the grants do not give it"
        );
        debug_assert!(port.is_none_or(|p| p == link::IPV6_PORT));
        let buffers = &self.config().node.buffers;
        let (mesh_link, host_link, datagrams, learned) =
            link::pair(buffers.tun_channel, buffers.dns_channel);
        ordered!(
            Mark::Part("attached message"),
            host_link.send(FromMesh::Attached {
                node: PeerKey::from_xonly(&self.identity().pubkey()),
                payload_limit: self.runtime.adapter.mtu().published(),
            })
        );
        if feeds.path_mtu {
            ordered!(
                Mark::Part("path MTU feed"),
                self.path_mtu_lookup.attach(host_link.clone())
            );
        }
        if feeds.identity {
            // A session that holds its peer's key answers for the cache, so
            // the adapter is told of those keys too.
            let held: Vec<_> = self
                .sessions
                .iter()
                .filter_map(|(addr, entry)| entry.key().map(|key| (key, *addr)))
                .collect();
            ordered!(
                Mark::Part("identity feed"),
                self.identity_cache.attach(host_link.clone(), held)
            );
        }
        ordered!(
            Mark::Part("synced message"),
            host_link.send(FromMesh::Synced)
        );
        ordered!(
            Mark::Part("node's ends held"),
            self.runtime.adapter.link(host_link, datagrams, learned)
        );
        ordered!(
            Mark::Part("adapter attached"),
            self.runtime
                .adapter
                .ipv6tun_mut()
                .attached(mesh_link, feeds)
        );
    }

    /// End the link and wait for the adapter to apply what was still queued
    /// on it: its receiver closes once both senders go.
    pub(in crate::node) async fn detach_host(&mut self) {
        mark!(Mark::Detach {
            packets_gone: self.runtime.inlets.packets_gone(),
        });
        ordered!(
            Mark::Part("node's ends dropped"),
            self.runtime.adapter.unlink()
        );
        ordered!(
            Mark::Part("identity feed ended"),
            self.identity_cache.detach()
        );
        ordered!(
            Mark::Part("path MTU feed ended"),
            self.path_mtu_lookup.detach()
        );
        ordered!(
            Mark::Part("adapter detached"),
            self.runtime.adapter.ipv6tun_mut().detached().await
        );
    }

    /// Push the node-wide payload limit if it differs from the last one
    /// published, and return it.
    ///
    /// Called on every tick as well as at each transport change, so the
    /// adapter's copy is at most one tick behind even where no transport
    /// change was seen.
    pub(in crate::node) fn publish_mtu(&self) -> u16 {
        let limit = self.native_max_payload();
        self.runtime.adapter.publish(limit);
        limit
    }
}

/// The payload limit at which a session whose path MTU is `path_mtu`
/// refuses a payload of `len` bytes, or `None` if it carries it.
///
/// Only a path narrower than the node-wide `limit` refuses anything: the
/// node-wide check has already refused what is over that.
pub(in crate::node) fn path_refusal(len: usize, path_mtu: u16, limit: u16) -> Option<u16> {
    let path_limit = payload_limit(path_mtu);
    (path_limit < limit && len > usize::from(path_limit)).then_some(path_limit)
}

/// The largest payload a datagram may be sent as on an established session
/// whose path MTU is `path_mtu`, when the node's own limit is `limit`: the
/// path MTU as a payload limit when that is smaller, `limit` otherwise or
/// without a path MTU.
pub(in crate::node) fn sent_limit(limit: u16, path_mtu: Option<u16>) -> u16 {
    path_mtu.map_or(limit, |mtu| limit.min(payload_limit(mtu)))
}

/// What a host datagram's destination session is, read once for the checks
/// and the send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum Toward {
    /// An established session, with the path MTU its MMP has learned, if it
    /// runs MMP.
    Established {
        /// The session's current path MTU.
        path_mtu: Option<u16>,
    },
    /// A session still being set up.
    Opening {
        /// Whether this node initiated it.
        initiating: bool,
    },
    /// No session.
    Absent,
}

impl Node {
    /// Send, queue or refuse one of the adapter's datagrams, in the order
    /// the TUN path always has: the node-wide limit, the destination's
    /// identity, an established session's path MTU, then the session.
    ///
    /// The receive loop registers the keys the adapter's DNS responder
    /// reported before each datagram, so a key the host was handed before
    /// it sent the packet is already cached here.
    pub(in crate::node) async fn handle_datagram(&mut self, datagram: Datagram) {
        let Datagram { peer, payload } = datagram;

        // The node-wide limit, live. A push the adapter has not applied yet
        // leaves it judging by the last one. A datagram over it that can be
        // fragmented carries on whole: it is split only where it is sent, so
        // the checks and the held queue below see the original.
        let limit = self.publish_mtu();
        if payload.len() > usize::from(limit)
            && !can_split(&payload, &peer, self.mesh_addr(), limit)
        {
            self.refuse(Refusal::TooBig {
                peer,
                payload_limit: limit,
                payload,
            });
            return;
        }

        let Some((dest_addr, dest_pubkey)) = self.resolve_key(&peer) else {
            self.refuse(Refusal::NoRoute {
                peer,
                payloads: vec![payload],
            });
            return;
        };

        let toward = self.toward(&dest_addr);

        // The path MTU an established session has learned. The first
        // oversized packet is forwarded normally and triggers the
        // MtuExceeded signal; later ones are fragmented when they can be,
        // or refused here, which the adapter answers with Packet Too Big.
        // Only a path narrower than the node-wide limit refuses anything the
        // limit above let through.
        if let Toward::Established {
            path_mtu: Some(path_mtu),
        } = toward
            && let Some(path_limit) = path_refusal(payload.len(), path_mtu, limit)
            && !can_split(&payload, &peer, self.mesh_addr(), path_limit)
        {
            self.refuse(Refusal::TooBig {
                peer,
                payload_limit: path_limit,
                payload,
            });
            return;
        }

        self.send_outbound(dest_addr, dest_pubkey, peer, payload, limit, toward)
            .await;
    }

    /// What the session toward `dest_addr` is, for one host datagram.
    fn toward(&self, dest_addr: &NodeAddr) -> Toward {
        match self.sessions.get(dest_addr) {
            Some(entry) if entry.is_established() => Toward::Established {
                path_mtu: entry.mmp().map(|mmp| mmp.path_mtu.current_mtu()),
            },
            Some(entry) => Toward::Opening {
                initiating: entry.is_initiating(),
            },
            None => Toward::Absent,
        }
    }

    /// Our own mesh address, the one the attach gives the adapter and the
    /// source of every datagram it sends: the adapter refuses any other
    /// source before a datagram reaches the node.
    pub(in crate::node) fn mesh_addr(&self) -> Ipv6Addr {
        PeerKey::from_xonly(&self.identity().pubkey())
            .address()
            .to_ipv6()
    }

    /// The node address and cached key of the destination the adapter named
    /// `peer`, through the identity cache and the sessions that answer for
    /// it: exactly the lookup the TUN path made by the packet's address
    /// prefix, which is the prefix of the node address `peer`'s key hashes
    /// to.
    ///
    /// The feed already holds that node address for every key the adapter
    /// was told of, so the hash is computed here only for a key it was not.
    fn resolve_key(&mut self, peer: &PeerKey) -> Option<(NodeAddr, PublicKey)> {
        let addr = self
            .identity_cache
            .address(peer)
            .unwrap_or_else(|| peer.addr());
        let prefix = addr.prefix();
        self.lookup_by_fips_prefix(&prefix)
    }

    /// Tell the adapter to forget each key the node can no longer route to.
    /// Called on every tick.
    pub(in crate::node) fn sweep_identities(&mut self) {
        let sessions = &self.sessions;
        self.identity_cache.sweep(|addr, key| {
            sessions
                .get(addr)
                .and_then(|entry| entry.key())
                .map(|k| PeerKey::from_xonly(&k))
                == Some(*key)
        });
        #[cfg(debug_assertions)]
        for (addr, entry) in &self.sessions {
            if let Some(key) = entry.key() {
                debug_assert!(
                    self.identity_cache.told(&PeerKey::from_xonly(&key)),
                    "the session to {addr} holds a key the adapter was never told of"
                );
            }
        }
    }

    /// Forward one IPv6 packet from the host as the adapter would, for tests
    /// written against the TUN path: run the adapter's host half on it, then
    /// handle the datagram it produces in line. A node no start has attached
    /// is attached first with the identity feed, and the node-wide limit is
    /// published, as the next tick would, so a packet to a destination the
    /// adapter cannot name is judged by the limit the node carries now.
    #[cfg(test)]
    pub(in crate::node) async fn handle_tun_outbound(&mut self, ipv6_packet: Vec<u8>) {
        if !self.runtime.adapter.ipv6tun().is_attached() {
            self.attach_with(Attach {
                port: Some(link::IPV6_PORT),
                feeds: link::Feeds {
                    path_mtu: false,
                    identity: true,
                },
            });
        }
        self.publish_mtu();
        if let Some(datagram) = self.runtime.adapter.ipv6tun_mut().outbound(&ipv6_packet) {
            self.handle_datagram(datagram).await;
        }
    }
}
