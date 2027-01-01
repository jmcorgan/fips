//! The IPv6 adapter's datagrams: sent on an established session, held while
//! one opens or its route is looked up, and flushed or answered after.

use crate::ipv6tun::link::{PeerKey, Refusal};
use crate::ipv6tun::mtu::mss_ceiling;
use crate::ipv6tun::outbound;
use crate::node::handlers::host_link::{Toward, sent_limit};
use crate::node::path_mtu::payload_limit;
use crate::node::reject::{RejectReason, SessionReject};
use crate::node::{Node, NodeError};
use crate::proto::probe::LookupOutcomeKind;
use fips_core::identity::NodeAddr;
use secp256k1::PublicKey;

/// How long after the node goes from no peers to at least one that a TUN
/// packet to a destination no lookup is running for (no tree peer's filter
/// reaches it, or its backoff window is open; see `held_fate`) is still held
/// rather than answered with ICMPv6 no-route.
///
/// A node's filters reach it only once its links complete their handshakes
/// (resends at 1, 2, 4, 8 and 16 s within the 30 s `handshake_timeout_secs`),
/// and each hop then forwards a changed filter after a 500 ms debounce
/// (`node.bloom.update_debounce_ms`), so 30 s after the first link comes up
/// covers the rest of the first links and a few hops of propagation behind
/// them. The value has no measured basis. The cost: inside the hold a sender
/// behind a gateway can fill the held-destination table, which the age bound
/// then releases.
const BLOOM_CONVERGENCE_HOLD: std::time::Duration = std::time::Duration::from_secs(30);

/// Whether routing information may still be arriving: the node has no peers,
/// or gained its first one less than [`BLOOM_CONVERGENCE_HOLD`] ago.
///
/// Sans-IO: the caller reports the peer table and the time.
#[derive(Default)]
pub(in crate::node) struct RoutingHold {
    /// When the node was first seen with peers after having none.
    peers_since: Option<std::time::Instant>,
}

impl RoutingHold {
    /// Note whether the node has peers at `now`. Going from none to some
    /// starts the hold; having none clears the start, so the next peer
    /// re-arms it.
    pub(in crate::node) fn observe(&mut self, has_peers: bool, now: std::time::Instant) {
        if !has_peers {
            self.peers_since = None;
        } else if self.peers_since.is_none() {
            self.peers_since = Some(now);
        }
    }

    /// Whether the hold applies at `now`.
    pub(in crate::node) fn active(&self, now: std::time::Instant) -> bool {
        match self.peers_since {
            None => true,
            Some(since) => now.saturating_duration_since(since) < BLOOM_CONVERGENCE_HOLD,
        }
    }

    /// Move the start of the hold back by `by`, so a test can stand outside
    /// it without waiting.
    #[cfg(test)]
    pub(in crate::node) fn backdate(&mut self, by: std::time::Duration) {
        if let Some(since) = self.peers_since.as_mut() {
            *since = since
                .checked_sub(by)
                .expect("host uptime exceeds the backdate");
        }
    }
}

/// What to do with a TUN packet whose destination has no session, given what
/// the lookup gate decided.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum HeldFate {
    /// Hold it: a lookup is pending, or routing may still be converging.
    Hold,
    /// Answer it with ICMPv6 no-route: nothing is working to reach it.
    Answer,
    /// Drop it unanswered: the destination is a direct peer or has a next
    /// hop, so the session setup failed on the link rather than for want of
    /// a route, and a retransmit retries it.
    Discard,
}

/// Decide a held packet's fate from the lookup outcome.
///
/// `Sent` and `Deduplicated` mean a lookup is pending and its timeout
/// releases the packets. The others mean no lookup is running: they are held
/// only while the routing hold applies, since the filter or tree that would
/// reach the target may still be arriving. `Suppressed` is held inside the
/// hold because, with backoff enabled, the first packet's bloom miss records
/// a failure and its retransmit is then suppressed.
///
/// `routed` says the destination is a direct peer or has a next hop, so the
/// session setup failed on its send, not for want of a route. A tree-only
/// lookup cannot vouch for a non-tree neighbour or a destination reached by
/// tree coordinates, so outside the hold such a packet is dropped rather
/// than answered: the failure may pass, and the next retransmit retries.
fn held_fate(kind: LookupOutcomeKind, in_hold: bool, routed: bool) -> HeldFate {
    match kind {
        LookupOutcomeKind::Sent | LookupOutcomeKind::Deduplicated => HeldFate::Hold,
        LookupOutcomeKind::BloomMiss
        | LookupOutcomeKind::ZeroFanout
        | LookupOutcomeKind::Suppressed => {
            if in_hold {
                HeldFate::Hold
            } else if routed {
                HeldFate::Discard
            } else {
                HeldFate::Answer
            }
        }
    }
}

/// When a held destination's age started, read by the held-packet backstop.
#[derive(Copy, Clone, Debug)]
pub(in crate::node) struct HeldStamp {
    /// When the destination was first held, or when the latest lookup or
    /// session that can settle it started.
    pub(in crate::node) since: std::time::Instant,
    /// Whether a lookup has already restarted the age since the destination
    /// was first held. A packet riding a pending lookup restarts it only when
    /// this is unset, so a stream of such packets cannot keep the destination
    /// young while that lookup is stalled.
    pub(in crate::node) lookup_stamped: bool,
}

impl HeldStamp {
    /// A stamp for a destination first held at `now`.
    pub(in crate::node) fn new(now: std::time::Instant) -> Self {
        Self {
            since: now,
            lookup_stamped: false,
        }
    }

    /// Restart the age at `now` because `cause` started work that can settle
    /// the destination.
    ///
    /// Riding a pending lookup restarts it only once per held destination:
    /// the lookup started before the packet, so a later packet riding it adds
    /// no new work, and restarting on each one would let a stream of packets
    /// hold the destination for as long as the lookup is stalled.
    fn restart(&mut self, cause: Restamp, now: std::time::Instant) {
        match cause {
            Restamp::LookupRidden if self.lookup_stamped => {}
            Restamp::LookupSent | Restamp::LookupRidden => {
                self.since = now;
                self.lookup_stamped = true;
            }
            Restamp::SessionStarted => self.since = now,
        }
    }
}

/// What started the work that restarts a held destination's age.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum Restamp {
    /// This node sent a lookup for the destination.
    LookupSent,
    /// The packet rode a lookup already pending for the destination.
    LookupRidden,
    /// A session to the destination was started.
    SessionStarted,
}

/// The IPv6 adapter's datagrams held for one destination while its session
/// is set up, with the key the adapter sent them to: a refusal names it, and
/// the destination's node address does not lead back to it.
#[derive(Debug)]
pub(in crate::node) struct HeldTun {
    /// The destination's key.
    pub(in crate::node) peer: PeerKey,
    /// The compressed datagrams, oldest first.
    pub(in crate::node) payloads: std::collections::VecDeque<Vec<u8>>,
}

impl HeldTun {
    /// An empty queue for `peer`.
    pub(in crate::node) fn new(peer: PeerKey) -> Self {
        Self {
            peer,
            payloads: std::collections::VecDeque::new(),
        }
    }

    /// The number of datagrams held.
    pub(in crate::node) fn len(&self) -> usize {
        self.payloads.len()
    }

    /// Whether nothing is held.
    #[allow(dead_code)]
    pub(in crate::node) fn is_empty(&self) -> bool {
        self.payloads.is_empty()
    }

    /// The refusal that answers every datagram held.
    pub(super) fn no_route(self) -> Refusal {
        Refusal::NoRoute {
            peer: self.peer,
            payloads: self.payloads.into(),
        }
    }
}

/// Whether [`Node::queue_pending_packet`] held the packet.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[must_use = "a refused packet was dropped; a caller that leaves it dropped says why"]
pub(in crate::node) enum Held {
    /// Queued behind the destination's other packets.
    Queued,
    /// Dropped: the held-destination table is full and the destination is new.
    Refused,
}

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
                if self.pending_tun_packets.contains_key(&dest_addr) {
                    let _ = self.queue_pending_packet(dest_addr, peer, payload);
                    self.flush_pending_packets(&dest_addr).await;
                    return;
                }
                let limit = sent_limit(limit, path_mtu);
                if let Err(e) = self
                    .send_tun_packet(&dest_addr, &peer, &payload, limit)
                    .await
                {
                    debug!(dest = %self.peer_display_name(&dest_addr), error = %e, "Failed to send TUN packet via session");
                    let mut unsent = HeldTun::new(peer);
                    unsent.payloads.push_back(payload);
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
                let _ = self.queue_pending_packet(dest_addr, peer, payload);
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
            let kind = self.maybe_initiate_lookup(&dest_addr).await.kind();
            let in_hold = self.routing_hold_active(crate::time::mono_now());
            let routed =
                self.peers.contains_key(&dest_addr) || self.find_next_hop(&dest_addr).is_some();
            match held_fate(kind, in_hold, routed) {
                HeldFate::Answer => {
                    let released = self.release_held_tun(&dest_addr);
                    debug!(
                        dest = %self.peer_display_name(&dest_addr),
                        kind = ?kind,
                        released,
                        reason = "no-lookup",
                        "No lookup pending for destination, answering no route"
                    );
                    self.refuse(Refusal::NoRoute {
                        peer,
                        payloads: vec![payload],
                    });
                    return;
                }
                HeldFate::Discard => {
                    debug!(
                        dest = %self.peer_display_name(&dest_addr),
                        kind = ?kind,
                        reason = "setup-failed",
                        "Session setup to a routed destination failed, dropping for a retransmit to retry"
                    );
                }
                HeldFate::Hold => {
                    // A refusal from a full table stays a silent drop: a
                    // lookup is in flight or routing is converging, and a
                    // retransmit is held once a slot frees.
                    let _ = self.queue_pending_packet(dest_addr, peer, payload);
                    // Age the destination from the lookup that can settle
                    // it, not from a packet held earlier inside the hold.
                    match kind {
                        LookupOutcomeKind::Sent => {
                            self.restamp_held(&dest_addr, Restamp::LookupSent);
                        }
                        LookupOutcomeKind::Deduplicated => {
                            self.restamp_held(&dest_addr, Restamp::LookupRidden);
                        }
                        _ => {}
                    }
                }
            }
            return;
        }
        // A refusal stays a silent drop, as behind a session being set up
        // above: this session's establishment or timeout settles the flow.
        let _ = self.queue_pending_packet(dest_addr, peer, payload);
        // The destination may already have been held before this session
        // started; age it from the start.
        self.restamp_held(&dest_addr, Restamp::SessionStarted);
    }

    /// Whether the routing hold applies at `now`, after noting the current
    /// peer table. The caller passes the time so one decision uses one clock
    /// reading.
    pub(in crate::node) fn routing_hold_active(&mut self, now: std::time::Instant) -> bool {
        self.routing_hold.observe(!self.peers.is_empty(), now);
        self.routing_hold.active(now)
    }

    /// Drop every TUN packet held for `dest`, answering each with ICMPv6
    /// Destination Unreachable, the answer a final lookup timeout gives.
    /// Returns how many were released, for the caller's log.
    pub(in crate::node) fn release_held_tun(&mut self, dest: &NodeAddr) -> usize {
        self.pending_tun_since.remove(dest);
        let Some(held) = self.pending_tun_packets.remove(dest) else {
            return 0;
        };
        let released = held.len();
        self.refuse(held.no_route());
        released
    }

    /// Answer the lookup timeout for `dest`'s held datagrams, as a final
    /// lookup timeout gives: no route for each.
    pub(in crate::node) fn answer_held(&mut self, held: HeldTun) {
        self.refuse(held.no_route());
    }

    /// Release `dest`'s held TUN packets as [`Self::release_held_tun`] does,
    /// unless a session entry for it exists in any state: that session's
    /// establishment or timeout settles them. Returns how many were released.
    pub(super) fn release_orphans(&mut self, dest: &NodeAddr) -> usize {
        if self.sessions.contains_key(dest) {
            0
        } else {
            self.release_held_tun(dest)
        }
    }

    /// Restart the age of `dest`'s held packets, if it has any, because
    /// `cause` started work that can settle them (see [`HeldStamp::restart`]).
    /// A destination with no queue gets no stamp, so a refused packet adds
    /// none.
    pub(super) fn restamp_held(&mut self, dest: &NodeAddr, cause: Restamp) {
        if !self.pending_tun_packets.contains_key(dest) {
            return;
        }
        let now = crate::time::mono_now();
        self.pending_tun_since
            .entry(*dest)
            .or_insert_with(|| HeldStamp::new(now))
            .restart(cause, now);
    }

    /// Hand the IPv6 adapter a datagram it sent, or datagrams held for one
    /// destination, that the node will not send, for it to answer the host.
    pub(in crate::node) fn refuse(&mut self, refusal: Refusal) {
        self.runtime.adapter.ipv6tun().answer(refusal);
    }

    /// Queue a packet while waiting for session establishment.
    ///
    /// Refuses, dropping the packet, when the destination is new and
    /// `node.session.pending_max_destinations` destinations already have
    /// packets held.
    fn queue_pending_packet(
        &mut self,
        dest_addr: NodeAddr,
        peer: PeerKey,
        packet: Vec<u8>,
    ) -> Held {
        let is_new = !self.pending_tun_packets.contains_key(&dest_addr);
        if !self.held_table_admits(&dest_addr) {
            return Held::Refused;
        }

        if is_new {
            self.pending_tun_since
                .insert(dest_addr, HeldStamp::new(crate::time::mono_now()));
        }
        let per_dest = self.config().node.session.pending_packets_per_dest;
        let queue = self
            .pending_tun_packets
            .entry(dest_addr)
            .or_insert_with(|| HeldTun::new(peer));
        crate::proto::fsp::push_bounded_pending(&mut queue.payloads, packet, per_dest);
        Held::Queued
    }

    /// Send the packets held for a destination whose session is established:
    /// when it has just reached Established, on a frame received on it, and
    /// behind a new packet from the host. A send that fails holds it and the
    /// rest behind a lookup for the route (see [`Self::hold_for_relookup`]).
    pub(in crate::node) async fn flush_pending_packets(&mut self, dest_addr: &NodeAddr) {
        if let Some(unsent) = self.send_held(dest_addr).await {
            self.hold_for_relookup(dest_addr, unsent).await;
        }
    }

    /// Send the packets held for `dest_addr` on its session, in order, and
    /// return those left unsent when a send fails, the failed one first.
    /// The held queue is removed either way, and with it the destination's
    /// age once everything was sent.
    pub(super) async fn send_held(&mut self, dest_addr: &NodeAddr) -> Option<HeldTun> {
        let mut held = self.pending_tun_packets.remove(dest_addr)?;
        let limit = self.dest_limit(dest_addr);
        while let Some(mut payload) = held.payloads.pop_front() {
            if let Some(mss) = self.reclamp_held_syn(&held.peer, &mut payload) {
                debug!(dest = %self.peer_display_name(dest_addr), max_mss = mss, "Clamped held TCP SYN again at release");
            }
            if let Err(e) = self
                .send_tun_packet(dest_addr, &held.peer, &payload, limit)
                .await
            {
                debug!(
                    dest = %self.peer_display_name(dest_addr),
                    error = %e,
                    unsent = held.len() + 1,
                    "Failed to send queued TUN packet"
                );
                held.payloads.push_front(payload);
                return Some(held);
            }
        }
        self.pending_tun_since.remove(dest_addr);
        None
    }

    /// Hold `unsent`, datagrams whose send on `dest_addr`'s established
    /// session failed, behind the lookup that a lost route starts, as a
    /// datagram to a destination with no session is held behind discovery.
    ///
    /// The lookup's answer sends them on the session (see
    /// [`Self::retry_session_after_discovery`]), as does the next datagram
    /// from the host or frame from the peer that finds the route back; its
    /// timeout, or the held-packet age bound, answers them with no route.
    /// When no lookup will run and routing has converged, nothing would send
    /// them, so they are answered now, as [`held_fate`] decides for a
    /// destination with no session. A send that failed with a next hop in
    /// place was not for want of a route: the datagrams are held for the
    /// next send that succeeds, or the age bound.
    async fn hold_for_relookup(&mut self, dest_addr: &NodeAddr, unsent: HeldTun) {
        let kind = self.relookup_lost_route(dest_addr).await;
        let in_hold = self.routing_hold_active(crate::time::mono_now());
        let fate = kind.map_or(HeldFate::Hold, |kind| held_fate(kind, in_hold, false));
        if fate == HeldFate::Answer {
            debug!(
                dest = %self.peer_display_name(dest_addr),
                kind = ?kind,
                released = unsent.len(),
                reason = "no-lookup",
                "No lookup pending for a session's lost route, answering no route"
            );
            self.refuse(unsent.no_route());
            return;
        }
        if !self.hold_again(*dest_addr, unsent) {
            return;
        }
        match kind {
            Some(LookupOutcomeKind::Sent) => self.restamp_held(dest_addr, Restamp::LookupSent),
            Some(LookupOutcomeKind::Deduplicated) => {
                self.restamp_held(dest_addr, Restamp::LookupRidden);
            }
            _ => {}
        }
    }

    /// Whether `dest_addr`'s packets may be held: it already has a queue, or
    /// fewer than `node.session.pending_max_destinations` destinations do.
    /// A refusal is logged and counted.
    fn held_table_admits(&mut self, dest_addr: &NodeAddr) -> bool {
        let max_dests = self.config().node.session.pending_max_destinations;
        if self.pending_tun_packets.contains_key(dest_addr)
            || self.pending_tun_packets.len() < max_dests
        {
            return true;
        }
        debug!(
            dest = %self.peer_display_name(dest_addr),
            reason = "held-destination-table-full",
            "Held TUN packet refused"
        );
        self.stats_mut().record_reject(RejectReason::Session(
            SessionReject::PendingDestinationsFull,
        ));
        if self.pending_tun_bound_log.refused(1) {
            warn!(
                bound = max_dests,
                "Held-packet destination table full; packets to new destinations are refused"
            );
        }
        false
    }

    /// Put `unsent` back at the head of `dest_addr`'s held queue, oldest
    /// first, keeping the destination's age when it has one. Bounded as
    /// [`Self::queue_pending_packet`] bounds the queue, dropping the oldest
    /// over `pending_packets_per_dest`. Returns `false`, having answered them
    /// with no route, when [`Self::held_table_admits`] refuses the
    /// destination.
    fn hold_again(&mut self, dest_addr: NodeAddr, unsent: HeldTun) -> bool {
        if !self.held_table_admits(&dest_addr) {
            self.refuse(unsent.no_route());
            return false;
        }
        self.pending_tun_since
            .entry(dest_addr)
            .or_insert_with(|| HeldStamp::new(crate::time::mono_now()));
        let per_dest = self.config().node.session.pending_packets_per_dest;
        let HeldTun { peer, payloads } = unsent;
        let queue = self
            .pending_tun_packets
            .entry(dest_addr)
            .or_insert_with(|| HeldTun::new(peer));
        for payload in payloads.into_iter().rev() {
            queue.payloads.push_front(payload);
        }
        while queue.payloads.len() > per_dest {
            queue.payloads.pop_front();
        }
        true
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

    /// Send a host's datagram on an established session: whole when it fits
    /// `limit`, as IPv6 fragments when it is over and `outbound::split`
    /// splits it, and otherwise not at all: the host is answered with Packet
    /// Too Big at `limit`, as the IPv6 adapter's datagrams over an
    /// established session's path are refused before they reach a session.
    /// Fragments are sent in order and the first failure stops the rest, so
    /// there is one result per original datagram; a destination left with
    /// part of a packet drops it at its reassembly timeout.
    async fn send_tun_packet(
        &mut self,
        dest_addr: &NodeAddr,
        peer: &PeerKey,
        payload: &[u8],
        limit: u16,
    ) -> Result<(), NodeError> {
        if payload.len() <= usize::from(limit) {
            return self.send_shim(dest_addr, payload).await;
        }
        let Some(fragments) =
            outbound::split(payload, peer, self.mesh_addr(), limit, rand::random())
        else {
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
            return Ok(());
        };
        trace!(
            dest = %self.peer_display_name(dest_addr),
            len = payload.len(),
            limit,
            fragments = fragments.len(),
            "Fragmenting TUN packet for a path under the IPv6 minimum"
        );
        for fragment in &fragments {
            self.send_shim(dest_addr, fragment).await?;
        }
        Ok(())
    }

    /// Clamp a held TCP SYN again with the path MTU known at release.
    ///
    /// The TUN reader clamps a SYN when it reads it, which for a new
    /// destination is before discovery has returned the path MTU, so the SYN
    /// carries the IPv6-minimum ceiling even when the path is narrower. The
    /// SYN is then held until discovery and the session handshake finish, by
    /// which time discovery's value is in `path_mtu_lookup`, which this reads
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
            .path_mtu_lookup
            .get(&peer.address())
            .map(|entry| payload_limit(entry.mtu));
        outbound::reclamp(payload, peer, self.mesh_addr(), ceiling, path_limit)
    }
}

#[cfg(test)]
#[path = "tests/hold.rs"]
mod tests;
