//! SessionDatagram forwarding handler.
//!
//! Handles incoming SessionDatagram (0x00) link messages: decodes the
//! envelope, performs coordinate cache warming from plaintext session-layer
//! headers, pre-resolves the next hop for forwardable transit datagrams, and
//! drives the routing core's outcome — local delivery when the datagram is
//! addressed to this node, the transit hop-limit drop, the forward, or the
//! error signal generated on routing failure.

use crate::node::reject::ForwardingReject;
use crate::node::{Node, NodeError, NodeRoutingView};
use crate::proto::fsp::wire::{
    FSP_COMMON_PREFIX_SIZE, FSP_HEADER_SIZE, FSP_PHASE_ESTABLISHED, FSP_PHASE_MSG1, FSP_PHASE_MSG2,
    FspCommonPrefix, FspEncryptedHeader, parse_encrypted_coords,
};
use crate::proto::fsp::{SessionAck, SessionSetup};
use crate::proto::link::{SessionDatagram, SessionDatagramRef};
use crate::proto::routing::{DropReason, LimitVerdict, NextHop, RouteAction, RouteOutcome};
use crate::proto::stp::TreeCoordinate;
use fips_core::cache::Funding;
use fips_core::identity::NodeAddr;
use std::time::{Duration, Instant};
use tracing::{debug, warn};

impl Node {
    /// Handle an incoming SessionDatagram from a peer.
    ///
    /// Called by `dispatch_link_message` for msg_type 0x00. The payload
    /// has already had its msg_type byte stripped by dispatch.
    pub(in crate::node) async fn handle_session_datagram(
        &mut self,
        from: &NodeAddr,
        payload: &[u8],
        incoming_ce: bool,
    ) {
        self.metrics().forwarding.record_received(payload.len());

        let datagram_ref = match SessionDatagramRef::decode(payload) {
            Ok(dg) => dg,
            Err(e) => {
                self.metrics()
                    .forwarding
                    .record_reject_bytes(ForwardingReject::DecodeError, payload.len());
                debug!(error = %e, "Malformed SessionDatagram");
                return;
            }
        };

        let my_addr = *self.node_addr();

        // Coordinate cache warming from plaintext session-layer headers. Runs
        // ahead of both the delivery and the TTL decisions the core makes: the
        // coords a peer put on the wire are equally valid whichever way those
        // go, and the only arrivals this newly warms from are those with an
        // exhausted TTL, whose every insert is already achievable at TTL 1.
        // At the destination it writes nothing under this node's address and
        // leaves an established message's coordinates to the session layer,
        // which writes them once the message authenticates.
        self.try_warm_coord_cache_ref(from, &datagram_ref, payload.len());

        // Pre-resolve the next hop only for datagrams the core can actually
        // forward: not locally destined, and passing `can_forward`, which is
        // the core's own hop-limit rule. This keeps `find_next_hop`'s
        // coord-cache LRU-touch side effect scoped to genuine forwards, as it
        // was when the TTL test ran inline ahead of it. Warming above has
        // already run, so the resolution observes freshly cached coords.
        let next_hop = if datagram_ref.dest_addr != my_addr && datagram_ref.can_forward() {
            self.resolve_next_hop(&datagram_ref.dest_addr)
        } else {
            None
        };

        // Read local congestion once and reuse it for both the CE decision
        // (via the view) and the congestion metric/log below, keeping
        // `detect_congestion` the single source of truth.
        let congested = next_hop
            .as_ref()
            .map(|nh| self.detect_congestion(&nh.addr))
            .unwrap_or(false);

        // Borrow the routing tables disjointly from `&mut self.routing` for
        // the pure decision, then release both before driving the outcome.
        let outcome = {
            let view = NodeRoutingView {
                coord_cache: &self.coord_cache,
                peers: &self.peers,
                tree_state: &self.tree_state,
                congested,
            };
            self.routing
                .route(&datagram_ref, &my_addr, incoming_ce, next_hop, &view)
        };

        match outcome {
            RouteOutcome::Drop {
                reason: DropReason::TtlExhausted,
            } => {
                self.metrics()
                    .forwarding
                    .record_reject_bytes(ForwardingReject::TtlExhausted, payload.len());
                debug!(
                    src = %datagram_ref.src_addr,
                    dest = %datagram_ref.dest_addr,
                    ttl = datagram_ref.ttl,
                    "SessionDatagram TTL exhausted, dropping"
                );
            }
            RouteOutcome::DeliverLocal => {
                // Local delivery: dispatch to session layer handlers without
                // materializing an owned SessionDatagram payload Vec.
                self.metrics().forwarding.record_delivered(payload.len());
                self.handle_session_payload(
                    &datagram_ref.src_addr,
                    from,
                    datagram_ref.payload,
                    datagram_ref.path_mtu,
                    incoming_ce,
                )
                .await;
            }
            RouteOutcome::NoRoute => {
                self.metrics()
                    .forwarding
                    .record_reject_bytes(ForwardingReject::NoRoute, payload.len());
                let original = datagram_ref.into_owned();
                debug!(
                    src = %self.peer_display_name(&original.src_addr),
                    dest = %self.peer_display_name(&original.dest_addr),
                    bytes = payload.len(),
                    "Dropping transit SessionDatagram: no route to destination"
                );
                if is_routing_signal(datagram_ref.payload) {
                    self.drop_undeliverable_signal();
                } else {
                    self.send_routing_error(from, &original).await;
                }
            }
            RouteOutcome::Forward {
                next_hop,
                bytes,
                outgoing_ce,
            } => {
                let dest = datagram_ref.dest_addr;

                // ECN CE relay: congestion was detected locally above; emit the
                // metric and rate-limited log at the transit chokepoint.
                if congested {
                    self.metrics().congestion.congestion_detected.inc();
                    // Raw clock on purpose: this paces only a log line, so a test clock
                    // hook cannot change an outcome.
                    let now = Instant::now();
                    let should_log = self
                        .last_congestion_log
                        .map(|t| now.duration_since(t) >= Duration::from_secs(5))
                        .unwrap_or(true);
                    if should_log {
                        self.last_congestion_log = Some(now);
                        debug!(next_hop = %next_hop, "Congestion detected, CE flag set on forwarded packet");
                    }
                }

                match self
                    .send_encrypted_link_message_with_ce(&next_hop, &bytes, outgoing_ce)
                    .await
                {
                    Err(NodeError::MtuExceeded { mtu, .. }) => {
                        self.metrics()
                            .forwarding
                            .record_reject_bytes(ForwardingReject::MtuExceeded, payload.len());
                        if is_routing_signal(datagram_ref.payload) {
                            self.drop_undeliverable_signal();
                        } else {
                            self.send_mtu_exceeded_error(from, dest, datagram_ref.src_addr, mtu)
                                .await;
                        }
                    }
                    Err(e) => {
                        self.metrics()
                            .forwarding
                            .record_reject_bytes(ForwardingReject::SendError, payload.len());
                        debug!(
                            next_hop = %next_hop,
                            dest = %dest,
                            error = %e,
                            "Failed to forward SessionDatagram"
                        );
                    }
                    Ok(()) => {
                        self.metrics().forwarding.record_forwarded(bytes.len());
                        // Classify this transit forward by route class (partition
                        // of forwarded_packets). Done here, at the data-plane
                        // chokepoint, so the error-signal routing callers of
                        // find_next_hop are excluded.
                        let class = self.classify_forward(&dest, &next_hop);
                        self.metrics().forwarding.record_route_class(class);
                        if outgoing_ce {
                            self.metrics().congestion.ce_forwarded.inc();
                        }
                    }
                }
            }
        }
    }

    /// Resolve the next hop toward `dest` into its address plus the outgoing
    /// link's MTU, the smaller size its active path is proven to carry where
    /// there is one (`Node::next_mtu`). Returns `None` when there is no route.
    ///
    /// The MTU defaults to `u16::MAX` (a no-op min-fold) when the peer's
    /// transport is not resolvable, matching the pre-refactor inline behavior
    /// where the MTU `if let` chain simply did not fire.
    fn resolve_next_hop(&mut self, dest: &NodeAddr) -> Option<NextHop> {
        let addr = *self.find_next_hop(dest)?.node_addr();
        let link_mtu = self.next_mtu(&addr).unwrap_or(u16::MAX);
        Some(NextHop { addr, link_mtu })
    }

    /// Warm one coordinate-cache entry from a plaintext session header, paid
    /// for by `from`, the authenticated link peer the frame arrived over.
    ///
    /// The key and the value both come off the wire unauthenticated. The
    /// foreign-root refusal applies to every hint write and lives in
    /// `Node::insert_coord_hint`; this adds the check only the warm path makes.
    ///
    /// **Per-peer budget: decides placement, never routing.** At a transit the
    /// cache write is the route, so a write the link peer cannot pay for is
    /// still made, in the cache's probation segment, where it evicts nothing a
    /// paid write placed. The budget is spent only by what the cache reports
    /// the write added, so a refused write costs nothing. Buckets of link
    /// peers that have left the peer table are swept here, ahead of the read.
    ///
    /// **Key mismatch: counted only.** A coordinate whose first element is not
    /// the address it is filed under is wrong, but refusing it here would also
    /// refuse a write honest nodes make: a sender whose own cache missed, and
    /// who has no announcement from the destination as a direct peer, puts
    /// its *own* coordinates in `SessionSetup.dest_coords` (the executor's
    /// `send_rekey_message`). What that costs a transit node on first contact is
    /// not established, so this counts and does not refuse. It is **not** a
    /// security check either way — an attacker satisfies it by naming the
    /// victim as its own child, which is the forgery worth making.
    ///
    /// **This node's own address: never written.** No node files a coordinate
    /// under its own address. Such a write is still counted as it would have
    /// been, as a foreign-root refusal or a key mismatch, since the
    /// destination is where a sender's misfiled coordinate shows.
    fn warm_coord(
        &mut self,
        from: &NodeAddr,
        key: NodeAddr,
        coords: TreeCoordinate,
        route_now: crate::time::HostInstant,
    ) {
        let mismatch = *coords.node_addr() != key;
        if key == *self.node_addr() {
            if coords.root_id() != self.tree_state.my_coords().root_id() {
                self.metrics().forwarding.record_warm_foreign_root();
            } else if mismatch {
                self.metrics().forwarding.record_warm_key_mismatch();
            }
            return;
        }
        let now = crate::time::mono_now();
        let peers = &self.peers;
        self.coord_hint_budget
            .sweep_departed(now, |peer| peers.contains_key(peer));
        let funding = Funding::Upto(self.coord_hint_budget.available(from, now));
        let Some(placed) = self.insert_coord_hint(key, coords, route_now, funding) else {
            debug!(
                peer = %self.peer_display_name(from),
                addr = %key,
                reason = "foreign-root",
                "Coordinate hint refused"
            );
            return;
        };
        if mismatch {
            self.metrics().forwarding.record_warm_key_mismatch();
        }
        if placed.added_weight > 0 {
            self.coord_hint_budget.spend(from, placed.added_weight, now);
        }
        if placed.unfunded {
            debug!(
                peer = %self.peer_display_name(from),
                addr = %key,
                reason = "over-hint-budget",
                segment = ?placed.segment,
                "Coordinate hint not paid for"
            );
        }
    }

    /// Attempt to warm the coordinate cache from session-layer payload headers.
    ///
    /// Transit routers parse the 4-byte FSP common prefix to identify message
    /// type, then extract plaintext coordinate fields from:
    /// - SessionSetup (phase 0x1): src_coords + dest_coords
    /// - SessionAck (phase 0x2): src_coords
    /// - Encrypted with CP flag (phase 0x0): cleartext coords between header and ciphertext
    ///
    /// Decode failures are logged and silently ignored — they don't block
    /// forwarding.
    ///
    /// At the destination, the coordinates of an established message are not
    /// written here: the message has not yet been authenticated, and the
    /// session layer writes its source coordinates once it has. Nothing is
    /// written under this node's own address (see `warm_coord`).
    ///
    /// `outer_len` is the length of the msg_type-stripped `SessionDatagram`
    /// buffer this view was decoded from. It is carried in rather than
    /// reconstructed from the header size so the malformed-frame byte counter
    /// measures the same population as its siblings — which are charged the
    /// outer slice — instead of the inner FSP payload.
    fn try_warm_coord_cache_ref(
        &mut self,
        from: &NodeAddr,
        datagram: &SessionDatagramRef<'_>,
        outer_len: usize,
    ) {
        let prefix = match FspCommonPrefix::parse(datagram.payload) {
            Some(p) => p,
            None => return,
        };

        let inner = &datagram.payload[FSP_COMMON_PREFIX_SIZE..];

        let route_now = Self::route_now();

        match prefix.phase {
            FSP_PHASE_MSG1 => match SessionSetup::decode(inner) {
                Ok(setup) => {
                    self.warm_coord(from, datagram.src_addr, setup.src_coords, route_now);
                    self.warm_coord(from, datagram.dest_addr, setup.dest_coords, route_now);
                    debug!(
                        src = %datagram.src_addr,
                        dest = %datagram.dest_addr,
                        "Cached coords from SessionSetup"
                    );
                }
                Err(e) => {
                    debug!(error = %e, "Failed to decode SessionSetup for cache warming");
                }
            },
            FSP_PHASE_MSG2 => match SessionAck::decode(inner) {
                Ok(ack) => {
                    self.warm_coord(from, datagram.src_addr, ack.src_coords, route_now);
                    self.warm_coord(from, datagram.dest_addr, ack.dest_coords, route_now);
                    debug!(
                        src = %datagram.src_addr,
                        dest = %datagram.dest_addr,
                        "Cached coords from SessionAck"
                    );
                }
                Err(e) => {
                    debug!(error = %e, "Failed to decode SessionAck for cache warming");
                }
            },
            FSP_PHASE_ESTABLISHED if prefix.has_coords() => {
                // CP flag set: coords in cleartext between header and ciphertext.
                // Parse coords from the cleartext section after the 12-byte header.
                // Re-parse with the encrypted-header parser — the same guard the
                // local-delivery path uses — so the slice below is bounded by
                // FSP_ENCRYPTED_MIN_SIZE and not by the 4-byte prefix check.
                if FspEncryptedHeader::parse(datagram.payload).is_none() {
                    // Counter is the always-on surface; the debug fields are the
                    // drill-down that separates a short frame from a bad version
                    // or a U-flagged one. The level stays at debug: any peer past
                    // the handshake can drive this at line rate.
                    self.metrics().forwarding.record_warm_malformed(outer_len);
                    debug!(
                        len = datagram.payload.len(),
                        outer_len,
                        version = prefix.version,
                        flags = prefix.flags,
                        "Not a well-formed encrypted FSP message; not warming coords"
                    );
                    return;
                }
                // The destination writes from this block only once the
                // message authenticates (`handle_encrypted_session_msg`).
                if datagram.dest_addr == *self.node_addr() {
                    return;
                }
                let coord_data = &datagram.payload[FSP_HEADER_SIZE..];
                match parse_encrypted_coords(coord_data) {
                    Ok((src_coords, dest_coords, _bytes_consumed)) => {
                        if let Some(coords) = src_coords {
                            self.warm_coord(from, datagram.src_addr, coords, route_now);
                        }
                        if let Some(coords) = dest_coords {
                            self.warm_coord(from, datagram.dest_addr, coords, route_now);
                        }
                        debug!(
                            src = %datagram.src_addr,
                            dest = %datagram.dest_addr,
                            "Cached coords from encrypted message"
                        );
                    }
                    Err(e) => {
                        debug!(error = %e, "Failed to parse coords for cache warming");
                    }
                }
            }
            _ => {
                // Phase 0x0 without CP, error signals, unknown: no coords to cache
            }
        }
    }

    /// Spend one peer-budget token, after a gate further down has admitted.
    ///
    /// The budget is keyed on the authenticated link peer the frame arrived
    /// over, which is the one value at the emission point a sender cannot
    /// mint: every field of the datagram itself is chosen by whoever sent it,
    /// so a per-destination or per-source gate is escaped by varying the field
    /// it keys on.
    ///
    /// Peek and commit are separate because the per-destination interval gate
    /// lives inside `routing::synth_routing_error` and runs after this.
    /// Charging a suppressed signal would let a single unroutable destination
    /// behind a high-fanout peer spend that peer's whole budget on emissions
    /// nothing sends, silencing every other destination behind it.
    fn commit_error_emission(&mut self, from: &NodeAddr) {
        self.peer_error_budget.commit(from, crate::time::mono_now());
    }

    /// Count what the core's per-destination gate decided about one candidate
    /// error signal.
    ///
    /// The three verdicts are counted apart because they mean different
    /// things to an operator: `Suppress` is the interval doing its job during
    /// an outage, while `AdmitAtCapacity` says the destination map is full and
    /// the interval is no longer suppressing anything for this destination, so
    /// only the per-peer budget is still bounding emission.
    fn record_error_verdict(&mut self, verdict: LimitVerdict) {
        match verdict {
            LimitVerdict::Suppress => self.metrics().errors.emit_over_dest_interval.inc(),
            LimitVerdict::AdmitAtCapacity => self.metrics().errors.emit_limiter_at_capacity.inc(),
            LimitVerdict::Admit => {}
        }
    }

    /// Count a transit routing signal this node could not forward, and send
    /// nothing about it: a node never sends a routing signal about a routing
    /// signal (FRC-1501 Section 4.6.1). Answering one would send a signal
    /// naming the original source to the node that emitted the first one,
    /// which almost never holds a session with that source and drops it.
    fn drop_undeliverable_signal(&mut self) {
        self.metrics().errors.signal_undeliverable.inc();
        debug!("Dropping undeliverable transit routing signal without a signal of its own");
    }

    /// Generate and send a routing error signal back to the datagram's source.
    ///
    /// If we have cached coords for the destination, send PathBroken (we know
    /// where it is but can't reach it). Otherwise send CoordsRequired (we
    /// don't know where it is).
    ///
    /// If we can't route the error back to the source either, drop silently.
    /// No cascading errors.
    /// `from` is the authenticated link peer the original datagram arrived
    /// from, and is what the emission is charged against. It is the one value
    /// at this point a sender cannot mint: every field of the datagram itself
    /// is chosen by whoever sent it.
    async fn send_routing_error(&mut self, from: &NodeAddr, original: &SessionDatagram) {
        // Peeked, not spent. The destination gate inside the core may still
        // suppress this signal, and charging a suppressed emission would let a
        // single unroutable destination behind a high-fanout peer burn that
        // peer's whole budget on signals nothing sends.
        if !self
            .peer_error_budget
            .has_token(from, crate::time::mono_now())
        {
            self.metrics().errors.emit_over_peer_budget.inc();
            return;
        }

        let my_addr = *self.node_addr();
        let route_now = Self::route_now();
        let default_ttl = self.config().node.session.default_ttl;

        // Pure decision: rate-limit gate + PathBroken/CoordsRequired choice +
        // error-PDU encode. Borrow the routing tables disjointly from
        // `&mut self.routing`, then release them before the reverse-hop lookup.
        let action = {
            let view = NodeRoutingView {
                coord_cache: &self.coord_cache,
                peers: &self.peers,
                tree_state: &self.tree_state,
                congested: false,
            };
            self.routing.synth_routing_error(
                &original.dest_addr,
                &original.src_addr,
                &my_addr,
                &view,
                route_now,
                default_ttl,
            )
        };
        self.record_error_verdict(action.verdict);
        let RouteAction::SendError { toward, bytes } = match action.action {
            Some(action) => action,
            // Rate limited: drop silently. No cascading errors.
            None => return,
        };

        // Both gates have admitted, so the token peeked above is now spent.
        // Charged here rather than at the peek so a destination the core
        // suppressed costs the link peer nothing; see
        // `commit_error_emission`. A later failure to resolve the reverse hop
        // still leaves the token spent, which is deliberate: the work the
        // budget bounds is the synthesis this node was induced to perform,
        // not whether a hop happened to exist for it.
        self.commit_error_emission(from);

        // Resolve the reverse link hop only now, after the gate passed, so
        // `find_next_hop`'s coord-cache touch keeps its pre-refactor scope.
        let next_hop_addr = match self.find_next_hop(&toward) {
            Some(peer) => *peer.node_addr(),
            None => {
                debug!(
                    src = %original.src_addr,
                    dest = %original.dest_addr,
                    "Cannot route error signal back to source, dropping"
                );
                return;
            }
        };

        if let Err(e) = self
            .send_encrypted_link_message(&next_hop_addr, &bytes)
            .await
        {
            debug!(
                next_hop = %next_hop_addr,
                error = %e,
                "Failed to send routing error signal"
            );
        } else {
            debug!(
                original_dest = %original.dest_addr,
                error_dest = %original.src_addr,
                "Sent routing error signal"
            );
        }
    }

    /// Generate and send an MtuExceeded error signal back to the datagram's source.
    ///
    /// Called when `send_encrypted_link_message()` fails with
    /// `NodeError::MtuExceeded` during forwarding. The signal tells the
    /// source the bottleneck MTU so it can immediately reduce its path MTU.
    ///
    /// `dest` is the failed datagram's destination (rate-limit key); `toward`
    /// is its source, where the signal is routed back.
    ///
    /// `from` is the authenticated link peer the original datagram arrived
    /// from, and is what the emission is charged against. MtuExceeded shares
    /// the link peer's budget with the routing errors rather than holding its
    /// own: a separate bucket would insulate path-MTU discovery from
    /// routing-error pressure, at the cost of a second knob and of letting one
    /// peer induce twice the total emission.
    async fn send_mtu_exceeded_error(
        &mut self,
        from: &NodeAddr,
        dest: NodeAddr,
        toward: NodeAddr,
        bottleneck_mtu: u16,
    ) {
        // Peeked, not spent, for the same reason as in `send_routing_error`:
        // the per-destination gate inside the core runs below and may still
        // suppress this signal.
        if !self
            .peer_error_budget
            .has_token(from, crate::time::mono_now())
        {
            self.metrics().errors.emit_over_peer_budget.inc();
            return;
        }

        let my_addr = *self.node_addr();
        let route_now = Self::route_now();
        let default_ttl = self.config().node.session.default_ttl;

        // Pure decision: rate-limit gate + MtuExceeded PDU + encode.
        let action = self.routing.synth_mtu_exceeded(
            &dest,
            &toward,
            &my_addr,
            bottleneck_mtu,
            route_now,
            default_ttl,
        );
        self.record_error_verdict(action.verdict);
        let RouteAction::SendError { toward, bytes } = match action.action {
            Some(action) => action,
            // Rate limited: drop silently. No cascading errors.
            None => return,
        };

        // Both gates have admitted; spend the token peeked above.
        self.commit_error_emission(from);

        // Resolve the reverse link hop only now, after the gate passed, so
        // `find_next_hop`'s coord-cache touch keeps its pre-refactor scope.
        let next_hop_addr = match self.find_next_hop(&toward) {
            Some(peer) => *peer.node_addr(),
            None => {
                debug!(
                    src = %toward,
                    dest = %dest,
                    "Cannot route MtuExceeded signal back to source, dropping"
                );
                return;
            }
        };

        if let Err(e) = self
            .send_encrypted_link_message(&next_hop_addr, &bytes)
            .await
        {
            debug!(
                next_hop = %next_hop_addr,
                error = %e,
                "Failed to send MtuExceeded error signal"
            );
        } else {
            debug!(
                original_dest = %dest,
                error_dest = %toward,
                bottleneck_mtu,
                "Sent MtuExceeded error signal"
            );
        }
    }

    /// Detect congestion for CE marking on forwarded datagrams.
    ///
    /// Checks two signal sources:
    /// 1. Outgoing link MMP metrics (loss rate, ETX) against configured thresholds
    /// 2. Local transport congestion (kernel drops on any transport)
    ///
    /// Returns `true` if any signal indicates congestion.
    pub(in crate::node) fn detect_congestion(&self, next_hop: &NodeAddr) -> bool {
        if !self.config().node.ecn.enabled {
            return false;
        }
        // Outgoing link MMP metrics
        if let Some(peer) = self.peers.get(next_hop)
            && let Some(mmp) = peer.mmp()
        {
            let metrics = &mmp.metrics;
            if metrics.loss_rate() >= self.config().node.ecn.loss_threshold
                || metrics.etx >= self.config().node.ecn.etx_threshold
            {
                return true;
            }
        }
        // Local transport congestion (kernel drops)
        self.transport_drops.values().any(|s| s.dropping)
    }

    /// Sample transport congestion indicators.
    ///
    /// Called from the tick handler (1s interval). For each transport,
    /// queries the cumulative kernel drop counter and sets the `dropping`
    /// flag if new drops occurred since the previous sample.
    pub(in crate::node) fn sample_transport_congestion(&mut self) {
        let mut new_drop_events = Vec::new();
        for (&tid, transport) in &self.transports {
            let congestion = transport.congestion();
            let state = self.transport_drops.entry(tid).or_default();
            if let Some(current) = congestion.recv_drops {
                let new_drops = current > state.prev_drops;
                if new_drops && !state.dropping {
                    new_drop_events.push(tid);
                }
                state.dropping = new_drops;
                state.prev_drops = current;
            }
        }
        for tid in new_drop_events {
            self.metrics().congestion.kernel_drop_events.inc();
            warn!(
                transport_id = tid.as_u32(),
                "Kernel recv drops first observed on transport"
            );
        }
    }
}

/// Whether a SessionDatagram payload is a routing signal: an FSP
/// established-phase message with the U (unencrypted) flag set, which is how
/// CoordsRequired, PathBroken and MtuExceeded travel.
fn is_routing_signal(payload: &[u8]) -> bool {
    FspCommonPrefix::parse(payload)
        .is_some_and(|p| p.phase == FSP_PHASE_ESTABLISHED && p.is_unencrypted())
}
