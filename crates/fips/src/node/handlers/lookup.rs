//! The node's side of its lookups.
//!
//! `Lookups` in the core (`fips_core::proto::lookup`) decides: whether a lookup
//! starts, whom a LookupRequest or a LookupResponse goes to, and what an answer
//! changes. The handlers here give it each event with a view of the node, run
//! what it asks for through the work queue, and carry each effect out. Every
//! line it logs has its text here.

use crate::Identity;
use crate::identity::OsEntropy;
use crate::ipv6tun::link::PeerKey;
use crate::node::effects::{LookupEffect, LookupStep, NodeEffect};
use crate::node::metrics::MetricsRegistry;
use crate::node::runtime::Transports;
use crate::node::settle::PeerMap;
use crate::node::work::run;
use crate::node::{Node, NodeError, diag, identities, path_mtu};
use crate::proto::bloom::{BloomState, Standing};
use crate::proto::fsp::should_apply_path_mtu;
use crate::proto::lookup::{
    LookupNote, LookupParams, LookupSend, LookupView, Lookups, MAX_BACKOFF_ENTRIES,
    MAX_FORWARD_ENTRIES,
};
use crate::proto::mmp::MIN_ACTIONABLE_PATH_MTU;
use crate::proto::probe::LookupOutcomeKind;
use crate::proto::stp::{TreeCoordinate, TreeState};
use crate::time::HostInstant;
use fips_core::identity::{NodeAddr, NodePrefix};
use secp256k1::PublicKey;
use secp256k1::schnorr::Signature;
use tracing::{debug, info, trace, warn};

/// What [`Node::maybe_initiate_lookup`] did, for callers that act on the
/// lookup rather than merely triggering it.
pub(in crate::node) struct LookupInitiateOutcome {
    kind: LookupOutcomeKind,
    /// Peers the LookupRequest actually reached; `None` when the gate declined
    /// and no request was built.
    sent: Option<usize>,
}

impl LookupInitiateOutcome {
    pub(in crate::node) fn kind(&self) -> LookupOutcomeKind {
        self.kind
    }

    pub(in crate::node) fn fanout(&self) -> Option<usize> {
        self.sent
    }
}

/// The view the lookups decide by. It borrows the parts of the node it reads,
/// not the whole node, so the lookups can be changed beside it.
pub(in crate::node) struct View<'a> {
    peers: &'a PeerMap,
    tree_state: &'a TreeState,
    bloom_state: &'a BloomState,
    transports: &'a Transports,
    identity: &'a Identity,
}

impl LookupView for View<'_> {
    /// A child that is known to be elsewhere is a peer outside the tree.
    fn is_tree_peer(&self, addr: &NodeAddr) -> bool {
        crate::node::is_tree_peer_of(self.tree_state, self.identity.node_addr(), addr)
            && self.bloom_state.child_standing(addr) != Some(Standing::Elsewhere)
    }

    fn peers_reaching(&self, target: &NodeAddr) -> impl Iterator<Item = NodeAddr> {
        self.peers
            .iter()
            .filter(|(_, peer)| peer.may_reach(target))
            .map(|(addr, _)| *addr)
    }

    fn addr(&self) -> NodeAddr {
        *self.identity.node_addr()
    }

    fn coords(&self) -> &TreeCoordinate {
        self.tree_state.my_coords()
    }

    fn peer_count(&self) -> usize {
        self.peers.len()
    }

    fn next_mtu(&self, peer: &NodeAddr) -> Option<u16> {
        path_mtu::next_mtu(self.peers, self.transports, peer)
    }

    fn sign(&self, data: &[u8]) -> Signature {
        self.identity.sign(data)
    }
}

impl Node {
    /// Handle an incoming LookupRequest from the peer `from`.
    pub(in crate::node) async fn handle_lookup_request(&mut self, from: &NodeAddr, payload: &[u8]) {
        let now = Self::route_now();
        let (lookups, view, counts, params, _) = self.lookup_parts();
        let effects = lookups.request(from, payload, &params, &view, counts, now);
        self.run_lookup(effects).await;
    }

    /// Handle an incoming LookupResponse from the peer `from`.
    pub(in crate::node) async fn handle_lookup_response(
        &mut self,
        from: &NodeAddr,
        payload: &[u8],
    ) {
        let now = Self::route_now();
        let (lookups, view, counts, _, key) = self.lookup_parts();
        let effects = lookups.response(from, payload, &view, counts, key, now);
        self.run_lookup(effects).await;
    }

    /// The lookups, and what they are given: the view, the counters, the
    /// settings, and the key of a node by its address's prefix
    /// ([`Self::lookup_by_fips_prefix`]).
    fn lookup_parts(
        &mut self,
    ) -> (
        &mut Lookups<HostInstant>,
        View<'_>,
        &MetricsRegistry,
        LookupParams<'_>,
        impl FnOnce(&NodePrefix) -> Option<PublicKey>,
    ) {
        let config = &self.context.config.node;
        let view = View {
            peers: &self.peers,
            tree_state: &self.tree_state,
            bloom_state: &self.bloom_state,
            transports: &self.runtime.transports,
            identity: &self.context.identity,
        };
        let params = LookupParams {
            ttl: config.lookup.ttl,
            min_mtu: 0,
            recent_expiry_ms: config.lookup.recent_expiry_secs * 1000,
            ladder: &config.lookup.attempt_timeouts_secs,
        };
        let (keys, sessions) = (&mut self.identity_cache, &self.sessions);
        let adapter = &self.runtime.adapter;
        let key = |prefix: &NodePrefix| {
            let max = config.cache.identity_size;
            let found = identities::resolve(keys, sessions, adapter, prefix, max);
            found.map(|(_, key)| key)
        };
        (&mut self.lookups, view, &self.metrics, params, key)
    }

    /// The view the lookups decide by, for a test to ask.
    #[cfg(test)]
    pub(in crate::node) fn lookup_view(&mut self) -> View<'_> {
        self.lookup_parts().1
    }

    /// Carry out what the lookups asked for at an event.
    async fn run_lookup(&mut self, effects: Vec<LookupEffect>) {
        run(self, effects.into_iter().map(NodeEffect::Lookup).collect()).await;
    }

    /// Carry out one effect of the lookups.
    pub(in crate::node) async fn carry_lookup(&mut self, effect: LookupEffect) {
        match effect {
            LookupEffect::Step(_) => {}
            LookupEffect::Send { to, bytes, what } => {
                if let Err(e) = self.send_encrypted_link_message(&to, &bytes).await {
                    self.log_unsent_lookup(&to, what, &e);
                }
            }
            LookupEffect::Unreachable { target, failures } => {
                self.release_unreachable(&target, failures);
            }
            LookupEffect::CacheCoords {
                target,
                coords,
                path_mtu,
                now,
            } => {
                // Reports about the path this verified value replaces are not
                // evidence against it.
                self.broken_quorum.clear(&target);
                let cache = &mut self.coord_cache;
                match path_mtu {
                    Some(mtu) => cache.insert_verified_with_path_mtu(target, coords, now, mtu),
                    None => cache.insert_verified(target, coords, now),
                }
            }
            LookupEffect::WritePathMtu {
                target,
                key,
                path_mtu,
                now,
            } => self.write_answered_mtu(&target, key, path_mtu, now),
            LookupEffect::ResetWarmup(target) => self.reset_warmup(&target),
            LookupEffect::RetryHeld(target) => self.retry_held(target).await,
            LookupEffect::Note(note) => self.log_lookup(note),
        }
    }

    /// Have the lookups go on with `step`, the peers and the time as they are
    /// now.
    pub(in crate::node) fn step_lookup(&mut self, step: LookupStep) -> Vec<NodeEffect> {
        let now = Self::route_now();
        let (lookups, view, counts, params, _) = self.lookup_parts();
        let effects = lookups.step::<OsEntropy>(step, &params, &view, counts, now);
        effects.into_iter().map(NodeEffect::Lookup).collect()
    }

    /// Mirror the path MTU an answered lookup gave into the
    /// Ipv6Address-keyed map, which publishes it to the IPv6 adapter's TCP MSS
    /// clamp. A tighter value already there stays.
    fn write_answered_mtu(
        &mut self,
        target: &NodeAddr,
        key: PeerKey,
        path_mtu: u16,
        now: HostInstant,
    ) {
        let fips_addr = fips_core::identity::Ipv6Address::from_node_addr(target);
        match self.path_mtu_lookup.get(&fips_addr).copied() {
            Some(existing) if !should_apply_path_mtu(Some(existing.mtu), path_mtu) => {
                // Keep the tighter learned value; never loosen the clamp. A
                // reactive MtuExceeded or PathMtuNotification tighten takes
                // precedence over a looser discovery estimate (cross-carrier
                // keep-tighter).
                //
                // This arm deliberately leaves `learned` alone. A later
                // answered lookup that reports the value already stored takes
                // this arm, so the entry still expires at first-write plus the
                // TTL rather than being pushed out again by every answer of the
                // same value. (A replayed response never gets here: the pending
                // lookup is gone once the first answer is accepted, so the copy
                // is dropped as unsolicited.) Refreshing the stamp here would
                // read as a tidy-up and would silently restore indefinite
                // pinning.
                debug!(
                    target = %self.peer_display_name(target),
                    fips_addr = %fips_addr,
                    path_mtu = path_mtu,
                    existing = existing.mtu,
                    "LookupResponse: keeping tighter existing path_mtu_lookup value"
                );
            }
            other => {
                // The one carrier with no release path, so this is the one
                // write that carries a deadline.
                self.path_mtu_lookup.insert(
                    fips_addr,
                    key,
                    path_mtu::PathMtuEntry::learned(path_mtu, now),
                );
                debug!(
                    target = %self.peer_display_name(target),
                    fips_addr = %fips_addr,
                    path_mtu = path_mtu,
                    prior = ?other,
                    map_len = self.path_mtu_lookup.len(),
                    "Wrote path_mtu_lookup from discovery LookupResponse"
                );
            }
        }
    }

    /// Send the coordinates again with the next frames of the session to
    /// `target`, if one is established.
    fn reset_warmup(&mut self, target: &NodeAddr) {
        let n = self.config().node.session.coords_warmup_packets;
        if let Some(entry) = self.sessions.get_mut(target)
            && entry.is_established()
        {
            entry.set_coords_warmup_remaining(n);
            debug!(
                dest = %self.peer_display_name(target),
                warmup_packets = n,
                "Reset coords warmup after discovery for existing session"
            );
        }
    }

    /// Retry session initiation if TUN packets or native datagrams are held
    /// for `target`. The coordinate cache now has its coordinates, so
    /// `find_next_hop` should succeed. Native datagrams are held in their own
    /// queue, and nothing else re-initiates for them.
    async fn retry_held(&mut self, target: NodeAddr) {
        let packets = self.pending_tun_packets.get(&target).map(|q| q.len());
        let native = self.pending_native.get(&target).map(|q| q.len());
        if packets.is_some() || native.is_some() {
            debug!(
                dest = %self.peer_display_name(&target),
                queued_packets = packets.unwrap_or(0),
                queued_native = native.unwrap_or(0),
                "Retrying queued packets after discovery"
            );
            self.retry_session_after_discovery(target).await;
        }
    }

    /// Log a send of the lookups that failed with `error`.
    fn log_unsent_lookup(&self, to: &NodeAddr, what: LookupSend, error: &NodeError) {
        let name = || self.peer_display_name(to);
        match what {
            LookupSend::Request => {
                debug!(peer = %name(), error = %error, "Failed to send LookupRequest to peer");
            }
            LookupSend::Forward => {
                debug!(peer = %name(), error = %error, "Failed to forward LookupRequest to peer");
            }
            LookupSend::Answer => {
                debug!(next_hop = %name(), error = %error, "Failed to send LookupResponse");
            }
            LookupSend::Relay => {
                debug!(next_hop = %name(), error = %error, "Failed to forward LookupResponse");
            }
        }
    }

    /// Name what `note` is about and log its line.
    fn log_lookup(&self, note: LookupNote) {
        let name = |addr: &NodeAddr| self.peer_display_name(addr);
        match note {
            LookupNote::Pending(target) => debug!(
                target_node = %name(&target),
                "Discovery lookup deduplicated, already pending"
            ),
            LookupNote::HeldBack(target, failures) => debug!(
                target_node = %name(&target),
                failures = failures,
                "Discovery lookup suppressed by backoff"
            ),
            LookupNote::Unclaimed(target) => debug!(
                target_node = %name(&target),
                "Discovery skipped, target not in any peer bloom filter"
            ),
            LookupNote::Started {
                request_id,
                target,
                ttl,
                asked,
                peers,
            } => debug!(
                request_id = request_id,
                target = %name(&target),
                ttl = ttl,
                peer_count = asked,
                total_peers = peers,
                "Discovery lookup initiated"
            ),
            LookupNote::NobodyAsked(target) => debug!(
                target_node = %name(&target),
                "Discovery failed, no tree peers with bloom match"
            ),
            LookupNote::Retried(target, attempt) => debug!(
                target_node = %name(&target),
                attempt = attempt,
                "Discovery retry sent"
            ),
            LookupNote::BadRequest(from, error) => {
                debug!(from = %name(&from), error = %error, "Malformed LookupRequest");
            }
            LookupNote::Evicted(evicted, from) => debug!(
                request_id = evicted.request_id,
                evicted_from = %name(&evicted.peer),
                admitting = %name(&from),
                share = evicted.share,
                evicted_age_ms = %diag::OrNone(evicted.age_ms),
                evicted_forwarded = %diag::OrNone(evicted.answered),
                "Lookup dedup cache full, evicting the oldest entry to make room"
            ),
            LookupNote::Repeated(seen) => debug!(
                request_id = seen.request_id,
                from = %name(&seen.from),
                "Duplicate LookupRequest, dropping"
            ),
            LookupNote::OwnReturned(seen) => debug!(
                request_id = seen.request_id,
                from = %name(&seen.from),
                target = %name(&seen.target),
                "LookupRequest we originated came back to us, dropping"
            ),
            LookupNote::BudgetSpent(seen) => debug!(
                request_id = seen.request_id,
                from = %name(&seen.from),
                "Lookup signing budget spent for this peer, not answering"
            ),
            LookupNote::ForUs { request_id, origin } => debug!(
                request_id = request_id,
                origin = %name(&origin),
                "We are the lookup target, generating response"
            ),
            LookupNote::Answering {
                request_id,
                origin,
                next_hop,
                path_mtu,
            } => debug!(
                request_id = request_id,
                origin = %name(&origin),
                next_hop = %name(&next_hop),
                path_mtu = path_mtu,
                "Sending LookupResponse"
            ),
            LookupNote::OutOfHops(seen) => debug!(
                request_id = seen.request_id,
                target = %name(&seen.target),
                "LookupRequest TTL exhausted"
            ),
            LookupNote::TooSoon(seen) => debug!(
                request_id = seen.request_id,
                from = %name(&seen.from),
                target = %name(&seen.target),
                reason = "rate-limited",
                "Forward rate limited, suppressing LookupRequest"
            ),
            LookupNote::NobodyToPassTo(seen) => trace!(
                request_id = seen.request_id,
                "No eligible peers to forward LookupRequest"
            ),
            LookupNote::PassedOn {
                seen,
                origin,
                ttl,
                to,
                fallback,
            } => {
                let line = if fallback {
                    "Forwarding LookupRequest via non-tree fallback"
                } else {
                    "Forwarding LookupRequest"
                };
                debug!(
                    request_id = seen.request_id,
                    target = %name(&seen.target),
                    ttl = ttl,
                    peer_count = to.len(),
                    from = %name(&seen.from),
                    origin = %name(&origin),
                    to = %diag::Names(to.iter().map(name).collect()),
                    to_sender = to.contains(&seen.from),
                    "{line}"
                );
            }
            LookupNote::BadResponse(from, error) => {
                debug!(from = %name(&from), error = %error, "Malformed LookupResponse");
            }
            LookupNote::AlreadyRelayed(seen) => debug!(
                request_id = seen.request_id,
                from = %name(&seen.from),
                target = %name(&seen.target),
                reason = "already-relayed",
                "LookupResponse already relayed for this request, dropping"
            ),
            LookupNote::NotAnAnswer(seen, why) => debug!(
                request_id = seen.request_id,
                from = %name(&seen.from),
                target = %name(&seen.target),
                reason = why.token(),
                "LookupResponse not eligible for relay, dropping"
            ),
            LookupNote::Relayed {
                seen,
                next_hop,
                path_mtu,
            } => debug!(
                request_id = seen.request_id,
                target = %name(&seen.target),
                next_hop = %name(&next_hop),
                path_mtu = path_mtu,
                "Reverse-path forwarding LookupResponse"
            ),
            LookupNote::Unsolicited(seen, evicted) => debug!(
                request_id = seen.request_id,
                target = %name(&seen.target),
                evicted_recently = evicted,
                "LookupResponse does not match an outstanding request, dropping"
            ),
            LookupNote::KeyUnknown(seen) => debug!(
                request_id = seen.request_id,
                from = %name(&seen.from),
                target = %name(&seen.target),
                reason = "identity-miss",
                "identity_cache miss for lookup target, cannot verify proof"
            ),
            LookupNote::BadProof(seen) => debug!(
                request_id = seen.request_id,
                from = %name(&seen.from),
                target = %name(&seen.target),
                reason = "proof-failed",
                "LookupResponse proof verification failed, discarding"
            ),
            LookupNote::Found {
                seen,
                depth,
                path_mtu,
            } => info!(
                request_id = seen.request_id,
                target = %name(&seen.target),
                depth = depth,
                path_mtu = path_mtu,
                "Discovery succeeded, proof verified, route cached"
            ),
            LookupNote::MtuBelowFloor(seen, path_mtu) => warn!(
                request_id = seen.request_id,
                target = %name(&seen.target),
                path_mtu = path_mtu,
                floor = MIN_ACTIONABLE_PATH_MTU,
                "LookupResponse carries a path MTU below the actionable floor; \
                 caching coordinates without it"
            ),
            LookupNote::ForwardsFull => warn!(
                bound = MAX_FORWARD_ENTRIES,
                "Lookup forward limiter at its bound; the peer holding the most entries loses its oldest"
            ),
            LookupNote::FailuresFull => warn!(
                bound = MAX_BACKOFF_ENTRIES,
                "Lookup failure table at its bound; evicting the entries nearest expiry"
            ),
            LookupNote::FailuresOver(evicted) => info!(
                evicted,
                "Lookup failure table below its bound again; entries evicted while it was full"
            ),
            LookupNote::ForwardsOver(evicted) => info!(
                evicted,
                "Lookup forward limiter below its bound again; entries evicted while it was full"
            ),
        }
    }

    /// Answer the packets held for `target`, whose lookup ended unanswered,
    /// with ICMPv6 destination unreachable.
    fn release_unreachable(&mut self, target: &NodeAddr, failures: Option<u32>) {
        let queued = self.pending_tun_packets.remove(target);
        let pkt_count = queued.as_ref().map_or(0, |p| p.len());
        // A local application is told only when packets were held, so that is
        // the case worth `info!`; a timeout with nothing queued is one an
        // outside sender can drive per name it keeps pending.
        if pkt_count > 0 {
            info!(
                target_node = %self.peer_display_name(target),
                queued_packets = pkt_count,
                failures = failures,
                "Discovery lookup timed out, destination unreachable"
            );
        } else {
            debug!(
                target_node = %self.peer_display_name(target),
                queued_packets = pkt_count,
                failures = failures,
                "Discovery lookup timed out, destination unreachable"
            );
        }
        if let Some(held) = queued {
            self.answer_held(held);
        }
    }

    /// Send one request for `target` whatever is pending or failed, and
    /// return how many peers were asked.
    #[cfg(test)]
    pub(in crate::node) async fn initiate_lookup(&mut self, target: &NodeAddr, ttl: u8) -> usize {
        let now = Self::route_now();
        let (lookups, view, counts, params, _) = self.lookup_parts();
        let params = LookupParams { ttl, ..params };
        let (asked, effects) =
            lookups.attempt_unchecked::<OsEntropy>(target, &params, &view, counts, now);
        self.run_lookup(effects).await;
        asked
    }

    /// Look `dest` up, if one is not already pending for it, it is not held
    /// back after a failure (off by default) and some peer's filter has it.
    ///
    /// This sends the first attempt's LookupRequest. Later attempts, each with
    /// a fresh request id, are sent by [`Self::check_pending_lookups`] as
    /// `node.lookup.attempt_timeouts_secs` runs out for the one before.
    pub(in crate::node) async fn maybe_initiate_lookup(
        &mut self,
        dest: &NodeAddr,
    ) -> LookupInitiateOutcome {
        let now = Self::route_now();
        let (lookups, view, counts, params, _) = self.lookup_parts();
        match lookups.start::<OsEntropy>(dest, &params, &view, counts, now) {
            Ok((kind, asked, effects)) => {
                self.run_lookup(effects).await;
                let sent = Some(asked);
                LookupInitiateOutcome { kind, sent }
            }
            // Not through the queue: a packet can be refused this way each
            // time it is sent, and there is nothing to wait for.
            Err((kind, note)) => {
                self.log_lookup(note);
                LookupInitiateOutcome { kind, sent: None }
            }
        }
    }

    /// Check pending lookups for next-attempt or final timeout.
    ///
    /// Called periodically from the tick handler. A lookup goes through
    /// `node.lookup.attempt_timeouts_secs` (default `[3, 3, 3, 6]`): each
    /// entry is the deadline for one attempt. When it elapses:
    /// - If more entries remain: send the next attempt with a fresh
    ///   `request_id`.
    /// - Otherwise: declare the destination unreachable, drop queued packets,
    ///   and emit ICMPv6 destination-unreachable for each.
    pub(in crate::node) async fn check_pending_lookups(&mut self, now: HostInstant) {
        let (lookups, view, counts, params, _) = self.lookup_parts();
        let effects = lookups.tick::<OsEntropy>(&params, &view, counts, now);
        self.run_lookup(effects).await;
    }

    /// Reset discovery backoff on topology changes.
    pub(in crate::node) fn reset_lookup_backoff(&mut self) {
        let cleared = self.lookups.topology_changed();
        if cleared > 0 {
            debug!(
                entries = cleared,
                "Resetting discovery backoff on topology change"
            );
        }
    }

    /// Remove expired entries from the recent-request dedup cache.
    ///
    /// The ordinary request path purges lazily, as a request comes; this is
    /// the explicit entry point for callers that need the purge without an
    /// arriving request. Cache and per-peer index are purged together, or the
    /// eviction policy reads a stale index.
    ///
    /// Only the dedup regression tests call it: the production path's purge
    /// happens inside `Lookups::request`.
    #[cfg(test)]
    pub(in crate::node) fn purge_expired_requests(&mut self, now: HostInstant) {
        let expiry_ms = self.config().node.lookup.recent_expiry_secs * 1000;
        self.lookups.recent_mut().purge(now, expiry_ms);
    }

    /// Lower `response`'s path MTU to what the link to `next_hop` carries, as
    /// an answer sent or passed on that way has it lowered.
    #[cfg(test)]
    pub(in crate::node) fn apply_outgoing_link_mtu_to_response(
        &mut self,
        response: &mut crate::proto::lookup::LookupResponse,
        next_hop: &NodeAddr,
    ) {
        let (_, view, ..) = self.lookup_parts();
        crate::proto::lookup::fold_mtu(response, next_hop, &view);
    }
}
