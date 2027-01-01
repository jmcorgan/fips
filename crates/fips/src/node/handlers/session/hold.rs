//! The IPv6 adapter's datagrams: sent on an established session, held while
//! one opens or its route is looked up, and flushed or answered after.
//!
//! What is held, until when, what a flush sends next and what becomes of the rest
//! is decided by the core's `TunHold` (`fips_core::node::hold::tun`), and what
//! fits a path by the node's end of the adapter ([`Adapter::fit`]). The code here
//! gives them each event, carries out what comes of it, answers the host through
//! the adapter, and logs. A flush does not go through the node's work queue: each
//! of its packets, and what came of each send, goes to the hold and back by a
//! plain call, as a session's own data does.
//!
//! [`Adapter::fit`]: crate::node::runtime::Adapter::fit

use super::send::shim_body;
use crate::ipv6tun::link::{PeerKey, Refusal};
use crate::ipv6tun::mtu::mss_ceiling;
use crate::node::handlers::host_link::{Toward, sent_limit};
use crate::node::path_mtu::payload_limit;
use crate::node::runtime::Fitted;
use crate::node::{Node, NodeError};
use crate::time::{HostInstant, mono_now};
use fips_core::identity::NodeAddr;
use fips_core::node::hold::HoldLimits;
use fips_core::node::hold::tun::{After, Flush, Full, HeldTun, Left, Sought, Unopened, Unsent};
use secp256k1::PublicKey;
use std::ops::ControlFlow;

impl Node {
    /// Send one of the IPv6 adapter's datagrams to `dest_addr`, whose key is
    /// `dest_pubkey` as cached and `peer` as the adapter named it, or queue
    /// it while the destination's session is set up. `toward` is what the
    /// destination's session is and `limit` the node's own payload limit,
    /// both as the checks before the send read them.
    ///
    /// Sends through an established session, behind anything still held for
    /// the destination, and holds the datagram behind a lookup for the route
    /// when the send fails (see [`Self::hold_for_relookup`]). Queues behind a
    /// session still being set up, and otherwise initiates a session and
    /// queues. When the initiation fails it starts discovery and queues while a lookup is
    /// running or routing is still converging. Otherwise it answers the
    /// datagram as having no route, or, when the destination has a route and
    /// only the setup failed, drops it unanswered for a retransmit to retry.
    /// Refuses the datagram when a new session would exceed the session
    /// table.
    pub(in crate::node) async fn send_outbound(
        &mut self,
        dest_addr: NodeAddr,
        dest_pubkey: PublicKey,
        peer: PeerKey,
        payload: Vec<u8>,
        limit: u16,
        toward: Toward,
    ) {
        match toward {
            Toward::Established { path_mtu } => {
                // Datagrams held behind a lost route go first, so the host's
                // order holds. The queue exists, so the hold is not refused.
                if self.tun_hold.holds(&dest_addr) {
                    self.hold_tun(dest_addr, peer, payload, mono_now().into());
                    self.flush_pending_packets(&dest_addr).await;
                    return;
                }
                let limit = sent_limit(limit, path_mtu);
                if let Err(e) = self
                    .send_tun_packet(&dest_addr, &peer, &payload, limit)
                    .await
                {
                    debug!(dest = %self.peer_display_name(&dest_addr), error = %e, "Failed to send TUN packet via session");
                    let unsent = HeldTun {
                        peer,
                        payloads: [payload].into(),
                    };
                    self.hold_for_relookup(&dest_addr, unsent).await;
                }
                return;
            }
            Toward::Opening { initiating } => {
                // Session exists but not yet established — queue the packet.
                // A refusal from a full table stays a silent drop: the
                // session's own establishment or timeout settles the flow,
                // and a retransmit goes through once it is established.
                //
                // A session holding only the peer's setups was opened by
                // setups nobody has proven, possibly forged, so this node
                // starts its own attempt beside them at once.
                if !initiating {
                    self.initiate_behind_candidates(dest_addr, dest_pubkey)
                        .await;
                }
                self.hold_tun(dest_addr, peer, payload, mono_now().into());
                return;
            }
            Toward::Absent => {}
        }

        // No session, so this one would grow the table. Answer the local
        // application the way an unroutable destination is answered rather
        // than returning an error from `initiate_session`: the caller reads
        // an error as "no route" and responds with a discovery lookup and a
        // queued packet, which is outbound traffic on a node already at its
        // limit.
        if !self.admit_new_session(&dest_addr) {
            self.refuse(Refusal::TableFull { peer, payload });
            return;
        }

        // No session: initiate one and queue the packet.
        // If session initiation fails (no route), trigger discovery and
        // queue the packet for retry when discovery completes, unless no
        // lookup is running and routing has had time to converge: then
        // nothing would ever send it, so answer it now. A destination with a
        // route whose setup failed on the link is dropped unanswered instead,
        // for a retransmit to retry.
        if let Err(e) = self.initiate_session(dest_addr, dest_pubkey).await {
            debug!(dest = %self.peer_display_name(&dest_addr), error = %e, "Failed to initiate session, trying discovery");
            let lookup = self.maybe_initiate_lookup(&dest_addr).await.kind();
            let routed =
                self.peers.contains_key(&dest_addr) || self.find_next_hop(&dest_addr).is_some();
            let sought = Sought {
                lookup,
                has_peers: !self.peers.is_empty(),
                routed,
            };
            let limits = self.hold_limits();
            let now = mono_now().into();
            match self
                .tun_hold
                .unopened(dest_addr, peer, payload, sought, limits, now)
            {
                Unopened::Answer { released, payload } => {
                    let count = self.answer_held(released);
                    debug!(
                        dest = %self.peer_display_name(&dest_addr),
                        kind = ?lookup,
                        released = count,
                        reason = "no-lookup",
                        "No lookup pending for destination, answering no route"
                    );
                    self.refuse(Refusal::NoRoute {
                        peer,
                        payloads: vec![payload],
                    });
                }
                Unopened::Dropped => {
                    debug!(
                        dest = %self.peer_display_name(&dest_addr),
                        kind = ?lookup,
                        reason = "setup-failed",
                        "Session setup to a routed destination failed, dropping for a retransmit to retry"
                    );
                }
                Unopened::Held => {}
                // A refusal from a full table stays a silent drop: a lookup is
                // in flight or routing is converging, and a retransmit is held
                // once a slot frees.
                Unopened::Full(full) => self.log_hold_full(&dest_addr, full),
            }
            return;
        }
        // A refusal stays a silent drop, as behind a session being set up
        // above: this session's establishment or timeout settles the flow.
        let now = mono_now().into();
        self.hold_tun(dest_addr, peer, payload, now);
        // The destination may already have been held before this session
        // started; age it from the start.
        self.tun_hold.session_started(&dest_addr, now);
    }

    /// How much may be held for destinations whose session is not up.
    pub(in crate::node) fn hold_limits(&self) -> HoldLimits {
        let session = &self.config().node.session;
        HoldLimits {
            dests: session.pending_max_destinations,
            per_dest: session.pending_packets_per_dest,
        }
    }

    /// Hold `payload` for `dest_addr` until its session is established. It is
    /// dropped when the destination is new and the table is full.
    fn hold_tun(&mut self, dest_addr: NodeAddr, peer: PeerKey, payload: Vec<u8>, now: HostInstant) {
        let limits = self.hold_limits();
        if let Err(full) = self.tun_hold.hold(dest_addr, peer, payload, limits, now) {
            self.log_hold_full(&dest_addr, full);
        }
    }

    /// Log that the table was full for a datagram to `dest_addr`.
    fn log_hold_full(&self, dest_addr: &NodeAddr, full: Full) {
        debug!(
            dest = %self.peer_display_name(dest_addr),
            reason = "held-destination-table-full",
            "Held TUN packet refused"
        );
        if full.first {
            warn!(
                bound = self.hold_limits().dests,
                "Held-packet destination table full; packets to new destinations are refused"
            );
        }
    }

    /// Drop every TUN packet held for `dest`, answering each with ICMPv6
    /// Destination Unreachable, the answer a final lookup timeout gives.
    /// Returns how many were released, for the caller's log.
    pub(in crate::node) fn release_held_tun(&mut self, dest: &NodeAddr) -> usize {
        let held = self.tun_hold.release(dest);
        self.answer_held(held)
    }

    /// Answer each of the datagrams that were `held` with no route, as a final
    /// lookup timeout does. Returns how many there were.
    pub(in crate::node) fn answer_held(&mut self, held: Option<HeldTun>) -> usize {
        let Some(HeldTun { peer, payloads }) = held else {
            return 0;
        };
        let count = payloads.len();
        self.refuse(Refusal::NoRoute {
            peer,
            payloads: payloads.into(),
        });
        count
    }

    /// Answer the TUN packets held for `dest` that no session will settle, once
    /// its lookup has ended and started none. Returns how many were released.
    pub(super) fn release_orphans(&mut self, dest: &NodeAddr) -> usize {
        let session = self.sessions.contains_key(dest);
        let held = self.tun_hold.orphaned(dest, session);
        self.answer_held(held)
    }

    /// Hand the IPv6 adapter a datagram it sent, or datagrams held for one
    /// destination, that the node will not send, for it to answer the host.
    pub(in crate::node) fn refuse(&mut self, refusal: Refusal) {
        self.runtime.adapter.ipv6tun().answer(refusal);
    }

    /// Send the packets held for a destination whose session is established:
    /// when it has just reached Established, on a frame received on it, and
    /// behind a new packet from the host. A send that fails holds it and the
    /// rest behind a lookup for the route (see [`Self::hold_for_relookup`]).
    pub(in crate::node) async fn flush_pending_packets(&mut self, dest_addr: &NodeAddr) {
        self.flush_held(dest_addr, After::Up).await;
    }

    /// Send the packets held for `dest_addr` on its session, in order, as the
    /// hold decides ([`TunHold::flush`]). `after` says why they are sent now,
    /// and so what becomes of them if a send fails.
    ///
    /// [`TunHold::flush`]: fips_core::node::hold::tun::TunHold::flush
    pub(super) async fn flush_held(&mut self, dest_addr: &NodeAddr, after: After) {
        // Every frame a session receives comes here, most with nothing held.
        if !self.tun_hold.holds(dest_addr) {
            return;
        }
        let limit = self.dest_limit(dest_addr);
        let Some(flush) = self.tun_hold.flush(*dest_addr, limit, after) else {
            return;
        };
        let end = self.send_held(flush).await;
        match self.tun_hold.flushed(flush, end) {
            None => {}
            Some(Left::Seek(unsent)) => self.hold_for_relookup(dest_addr, unsent).await,
            Some(Left::Answer(unsent)) => {
                debug!(
                    dest = %self.peer_display_name(dest_addr),
                    released = unsent.payloads.len(),
                    reason = "send-failed-after-lookup",
                    "Held TUN packets still unsent after discovery, answering no route"
                );
                self.answer_held(Some(unsent));
            }
        }
    }

    /// Send what is held for the destination of `flush`, in order, each datagram as
    /// it fits the flush's limit, for as long as the hold says to go on. Returns a
    /// break if it stopped at a send that was refused, and what is left is then
    /// still held.
    ///
    /// A datagram is with the hold again before any of it is sent, so what is
    /// dropped at an await loses none, and the body it is sent in is its only
    /// copy.
    async fn send_held(&mut self, flush: Flush) -> ControlFlow<()> {
        let Flush { dest, limit, .. } = &flush;
        while let Some((peer, mut payload)) = self.tun_hold.first(dest) {
            if let Some(mss) = self.reclamp_held_syn(&peer, &mut payload) {
                debug!(dest = %self.peer_display_name(dest), max_mss = mss, "Clamped held TCP SYN again at release");
            }
            let fitted = self.fit_tun(dest, &peer, &payload, *limit);
            let whole = (fitted == Fitted::Whole).then(|| shim_body(&payload));
            self.tun_hold.ready(dest, payload);
            if let Some(body) = whole {
                let sent = self.send_body(dest, body).await;
                self.held_sent(dest, 0, sent)?;
                continue;
            }
            let Fitted::Pieces(pieces) = fitted else {
                // The host was answered for it.
                self.tun_hold.sent(dest, 0, true)?;
                continue;
            };
            let count = pieces.len();
            for (n, piece) in pieces.iter().enumerate() {
                let sent = self.send_shim(dest, piece).await;
                self.held_sent(dest, count - n - 1, sent)?;
            }
        }
        ControlFlow::Continue(())
    }

    /// Tell the hold how the send of a piece of the first datagram held for `dest`
    /// went, with `left` more pieces behind it, and return whether to go on.
    fn held_sent(
        &mut self,
        dest: &NodeAddr,
        left: usize,
        sent: Result<(), NodeError>,
    ) -> ControlFlow<()> {
        if let Err(error) = &sent {
            debug!(
                dest = %self.peer_display_name(dest),
                error = %error,
                unsent = self.tun_hold.count(dest).unwrap_or(0),
                "Failed to send queued TUN packet"
            );
        }
        self.tun_hold.sent(dest, left, sent.is_ok())
    }

    /// Hold `unsent`, datagrams whose send on `dest_addr`'s established
    /// session failed, behind the lookup that a lost route starts, as a
    /// datagram to a destination with no session is held behind discovery.
    ///
    /// The lookup's answer sends them on the session (see
    /// [`Self::retry_session_after_discovery`]), as does the next datagram
    /// from the host or frame from the peer that finds the route back; its
    /// timeout, or the held-packet age bound, answers them with no route.
    /// When the hold says that nothing would send them, they are answered now.
    async fn hold_for_relookup(&mut self, dest_addr: &NodeAddr, unsent: HeldTun) {
        let lookup = self.relookup_lost_route(dest_addr).await;
        let (has_peers, limits) = (!self.peers.is_empty(), self.hold_limits());
        let now = mono_now().into();
        match self
            .tun_hold
            .unsent(*dest_addr, unsent, lookup, has_peers, limits, now)
        {
            Unsent::Answer(unsent) => {
                debug!(
                    dest = %self.peer_display_name(dest_addr),
                    kind = ?lookup,
                    released = unsent.payloads.len(),
                    reason = "no-lookup",
                    "No lookup pending for a session's lost route, answering no route"
                );
                self.answer_held(Some(unsent));
            }
            Unsent::Held => {}
            Unsent::Full(unsent, full) => {
                self.log_hold_full(dest_addr, full);
                self.answer_held(Some(unsent));
            }
        }
    }

    /// The largest payload a datagram to `dest_addr`, from the host or a
    /// native API flow, may be sent as: the node's own payload limit, or the
    /// session's path MTU as a payload limit when that is smaller.
    pub(in crate::node) fn dest_limit(&self, dest_addr: &NodeAddr) -> u16 {
        let path_mtu = self
            .sessions
            .get(dest_addr)
            .and_then(|entry| entry.mmp())
            .map(|mmp| mmp.path_mtu.current_mtu());
        sent_limit(self.native_max_payload(), path_mtu)
    }

    /// Send a host's datagram on an established session as it fits `limit`
    /// ([`Self::fit_tun`]). Fragments are sent in order and the first failure
    /// stops the rest, so there is one result per original datagram; a
    /// destination left with part of a packet drops it at its reassembly timeout.
    async fn send_tun_packet(
        &mut self,
        dest_addr: &NodeAddr,
        peer: &PeerKey,
        payload: &[u8],
        limit: u16,
    ) -> Result<(), NodeError> {
        match self.fit_tun(dest_addr, peer, payload, limit) {
            Fitted::Whole => self.send_shim(dest_addr, payload).await?,
            Fitted::Pieces(fragments) => {
                for fragment in &fragments {
                    self.send_shim(dest_addr, fragment).await?;
                }
            }
            Fitted::TooBig => {}
        }
        Ok(())
    }

    /// How a host's datagram goes on an established session within `limit`:
    /// whole, as IPv6 fragments, or not at all. In that case the host is
    /// answered with Packet Too Big at `limit`, as the IPv6 adapter's datagrams
    /// over an established session's path are refused before they reach a
    /// session.
    fn fit_tun(
        &mut self,
        dest_addr: &NodeAddr,
        peer: &PeerKey,
        payload: &[u8],
        limit: u16,
    ) -> Fitted {
        let fitted = self.runtime.adapter.fit(peer, payload, limit);
        match &fitted {
            Fitted::Whole => {}
            Fitted::Pieces(fragments) => trace!(
                dest = %self.peer_display_name(dest_addr),
                len = payload.len(),
                limit,
                fragments = fragments.len(),
                "Fragmenting TUN packet for a path under the IPv6 minimum"
            ),
            Fitted::TooBig => {
                debug!(
                    dest = %self.peer_display_name(dest_addr),
                    len = payload.len(),
                    limit,
                    "TUN packet over the path and not splittable, answering Packet Too Big"
                );
                self.refuse(Refusal::TooBig {
                    peer: *peer,
                    payload_limit: limit,
                    payload: payload.to_vec(),
                });
            }
        }
        fitted
    }

    /// Clamp a held TCP SYN again with the path MTU known at release.
    ///
    /// The TUN reader clamps a SYN when it reads it, which for a new
    /// destination is before discovery has returned the path MTU, so the SYN
    /// carries the IPv6-minimum ceiling even when the path is narrower. The
    /// SYN is then held until discovery and the session handshake finish, by
    /// which time discovery's value is in `path_mtus`, which this reads
    /// rather than the adapter's copy. The clamp only lowers, so applying it
    /// again cannot loosen it. Returns the MSS written, or `None` when the
    /// payload is not a SYN or already fits.
    pub(in crate::node) fn reclamp_held_syn(
        &self,
        peer: &PeerKey,
        payload: &mut Vec<u8>,
    ) -> Option<u16> {
        let ceiling = mss_ceiling(self.transport_mtu());
        let path_limit = self
            .path_mtus
            .get(&peer.address())
            .map(|entry| payload_limit(entry.mtu));
        self.runtime
            .adapter
            .reclamp(peer, payload, ceiling, path_limit)
    }
}
