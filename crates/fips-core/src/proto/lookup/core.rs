//! The node's lookups: the ones it started, the ones it passes on or answers
//! for others, and the limits on both.
//!
//! [`Lookups`] holds this state and alone changes it, and only decides. A
//! method takes an event, the settings, the time, a read-only view of the rest
//! of the node ([`LookupView`]) and the counters it adds to ([`Counts`]), and
//! returns what is to be done, in order, as [`LookupEffect`]s. It reads no
//! clock, sends nothing and logs nothing: a line leaves it as a
//! [`LookupNote`]. In fips-mesh, `node/handlers/lookup.rs` builds the view, has
//! the work queue carry the effects out, and names and logs the notes.

use alloc::collections::BTreeMap;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use super::effect::{
    Ineligibility, LookupCount, LookupEffect, LookupNote, LookupParams, LookupRefusal,
    LookupReject, LookupSend, LookupStep, LookupView, Seen,
};
use super::limits::{
    LookupBackoff, LookupForwardRateLimiter, LookupSignRateLimiter, MAX_BACKOFF_ENTRIES,
    MAX_FORWARD_ENTRIES,
};
use super::state::{PendingLookup, RecentRequests};
use super::wire::{LookupRequest, LookupResponse};
use crate::entropy::EntropySource;
use crate::identity::{NodeAddr, NodePrefix, PeerIdentity, PeerKey};
use crate::proto::mmp::MIN_ACTIONABLE_PATH_MTU;
use crate::proto::probe::LookupOutcomeKind;
use crate::time::Instant;
use crate::utils::bound_log::BoundLog;
use crate::utils::counts::Counts;
use core::time::Duration;
use secp256k1::PublicKey;

/// The state of the node's lookups, on instants of type `I`.
pub struct Lookups<I> {
    /// The requests lately taken from others (dedup and reverse-path
    /// forwarding).
    recent: RecentRequests<I>,
    /// The lookups in flight, by target, each with its retry state. Prevents
    /// duplicate flood queries.
    pending: BTreeMap<NodeAddr, PendingLookup<I>>,
    /// Back-off after failed lookups (originator-side).
    backoff: LookupBackoff<I>,
    /// Rate limiter for the requests passed on (transit-side).
    forward_limiter: LookupForwardRateLimiter<I>,
    /// Signing budget for lookups we answer about ourselves (target-side),
    /// keyed on the link peer the request arrived over.
    sign_limiter: LookupSignRateLimiter<I>,
    /// Log latch for the lookup failure table at `MAX_BACKOFF_ENTRIES`.
    backoff_bound_log: BoundLog<I>,
    /// Log latch for the lookup forward limiter at `MAX_FORWARD_ENTRIES`.
    forward_bound_log: BoundLog<I>,
}

impl<I: Instant> Lookups<I> {
    /// No lookup, with the given back-off and forward limiter, which the host
    /// sets up by its configuration.
    pub fn new(backoff: LookupBackoff<I>, forward_limiter: LookupForwardRateLimiter<I>) -> Self {
        Self {
            recent: RecentRequests::new(),
            pending: BTreeMap::new(),
            backoff,
            forward_limiter,
            sign_limiter: LookupSignRateLimiter::new(),
            backoff_bound_log: BoundLog::default(),
            forward_bound_log: BoundLog::default(),
        }
    }

    /// Whether a lookup for `target` is in flight.
    pub fn is_pending(&self, target: &NodeAddr) -> bool {
        self.pending.contains_key(target)
    }

    /// The lookups in flight, by target.
    pub fn pending(&self) -> impl ExactSizeIterator<Item = (&NodeAddr, &PendingLookup<I>)> {
        self.pending.iter()
    }

    /// How many requests taken from others are remembered.
    pub fn recent_count(&self) -> usize {
        self.recent.requests.len()
    }

    /// Look `target` up, unless its lookup is pending, its last one failed too
    /// recently, or no peer may reach it: that is refused with what it comes
    /// to and its line, at no allocation, since a packet with no route can ask
    /// each time. A lookup that starts gives what it comes to as well, with
    /// the number of peers asked and what to do. With nobody to ask it has
    /// failed at once.
    pub fn start<E: EntropySource>(
        &mut self,
        target: &NodeAddr,
        params: &LookupParams<'_>,
        view: &impl LookupView,
        counts: &impl Counts<LookupCount>,
        now: I,
    ) -> Result<(LookupOutcomeKind, usize, Vec<LookupEffect<I>>), LookupRefusal> {
        if self.is_pending(target) {
            counts.count(LookupCount::LookupDeduplicated);
            let note = LookupNote::Pending(*target);
            return Err((LookupOutcomeKind::Deduplicated, note));
        }
        if self.backoff.is_suppressed(target, now) {
            counts.count(LookupCount::LookupSuppressed);
            let note = LookupNote::HeldBack(*target, self.backoff.failure_count(target));
            return Err((LookupOutcomeKind::Suppressed, note));
        }
        if view.peers_reaching(target).next().is_none() {
            self.backoff.record_failure(target, now);
            counts.count(LookupCount::LookupUnclaimed);
            return Err((LookupOutcomeKind::BloomMiss, LookupNote::Unclaimed(*target)));
        }
        let (asked, mut effects) = self.attempt::<E>(target, params, view, counts, now);
        if asked > 0 {
            return Ok((LookupOutcomeKind::Sent, asked, effects));
        }
        if !node_fault!(UnaskedLookupKept) {
            self.pending.remove(target);
            self.backoff.record_failure(target, now);
        }
        effects.push(LookupEffect::Note(LookupNote::NobodyAsked(*target)));
        Ok((LookupOutcomeKind::ZeroFanout, 0, effects))
    }

    /// Make one request for `target`, record its id as this node's, and send
    /// it to the tree peers that may reach the target as they are now, are
    /// Full and have a link of at least the request's `min_mtu`. Also
    /// gives the number of peers asked, whether or not a send then fails. With
    /// nobody to ask it still draws and records an id, for its line.
    ///
    /// Unlike [`Self::forward`], this does NOT fall back to the peers outside
    /// the tree that may reach the target. That asymmetry is a known
    /// origination gap: closing it means adding the fallback here, which
    /// changes behavior.
    fn attempt<E: EntropySource>(
        &mut self,
        target: &NodeAddr,
        params: &LookupParams<'_>,
        view: &impl LookupView,
        counts: &impl Counts<LookupCount>,
        now: I,
    ) -> (usize, Vec<LookupEffect<I>>) {
        counts.count(LookupCount::LookupInitiated);
        let mut id = [0; 8];
        E::fill(&mut id);
        let request_id = u64::from_le_bytes(id);

        // Recorded here and not by the callers, so that the id of every
        // request that goes out is known when its answer comes.
        self.pending
            .entry(*target)
            .or_insert_with(|| PendingLookup::new(now))
            .record(request_id);

        let to: Vec<_> = takers(target, params.min_mtu, view)
            .filter(|peer| view.is_tree_peer(peer))
            .collect();
        let mut effects = vec![LookupEffect::Note(LookupNote::Started {
            request_id,
            target: *target,
            ttl: params.ttl,
            asked: to.len(),
            peers: view.peer_count(),
        })];
        if !to.is_empty() {
            let (ttl, min_mtu) = (params.ttl, params.min_mtu);
            let request = LookupRequest::new(request_id, *target, view.addr(), ttl, min_mtu);
            effects.extend(sends(&request, &to, LookupSend::Request));
        }
        (to.len(), effects)
    }

    /// See which lookups have waited as long as the ladder lets their attempt
    /// wait at `now`: the retries that are due, then the lookups that have had
    /// their last attempt, then the sweep of the tables. All are steps, so
    /// that a retry goes to the peers as the retry before it left them.
    pub fn tick<E: EntropySource>(
        &mut self,
        params: &LookupParams<'_>,
        view: &impl LookupView,
        counts: &impl Counts<LookupCount>,
        now: I,
    ) -> Vec<LookupEffect<I>> {
        self.backoff.prune(now);
        // The config floor keeps a node's ladder within 255 entries; saturating
        // keeps this function correct for any slice it is handed.
        let max_attempts = u8::try_from(params.ladder.len()).unwrap_or(u8::MAX);
        let mut steps = Vec::new();
        let mut unanswered = Vec::new();
        for (&target, entry) in &mut self.pending {
            let rung = usize::from(entry.attempt).saturating_sub(1);
            let secs = params.ladder.get(rung).copied().unwrap_or(0);
            let wait = Duration::from_millis(secs.saturating_mul(1000));
            if now.saturating_duration_since(entry.last_sent) < wait {
                continue;
            }
            if entry.attempt >= max_attempts {
                unanswered.push(target);
            } else {
                entry.attempt += 1;
                entry.last_sent = now;
                let attempt = entry.attempt;
                steps.push(LookupStep::Retry { target, attempt });
            }
        }

        let mut effects = Vec::new();
        // The mutation lane's break: every retry is planned before any is sent.
        if node_fault!(RetriesPlannedFirst) {
            for step in steps.drain(..) {
                effects.extend(self.step::<E>(step, params, view, counts, now));
            }
            effects.sort_by_key(|effect| matches!(effect, LookupEffect::Send { .. }));
        }
        for target in unanswered {
            self.pending.remove(&target);
            self.backoff.record_failure(&target, now);
            let counted = self.backoff.is_enabled();
            let failures = counted.then(|| self.backoff.failure_count(&target));
            steps.push(LookupStep::GiveUp { target, failures });
        }
        steps.push(LookupStep::Sweep { now });
        effects.extend(steps.into_iter().map(LookupEffect::Step));
        effects
    }

    /// Go on with `step`, which the queue has reached at `now`.
    pub fn step<E: EntropySource>(
        &mut self,
        step: LookupStep<I>,
        params: &LookupParams<'_>,
        view: &impl LookupView,
        counts: &impl Counts<LookupCount>,
        now: I,
    ) -> Vec<LookupEffect<I>> {
        match step {
            LookupStep::Retry { target, attempt } => {
                let (asked, mut effects) = self.attempt::<E>(&target, params, view, counts, now);
                if asked > 0 {
                    effects.push(LookupEffect::Note(LookupNote::Retried(target, attempt)));
                }
                effects
            }
            LookupStep::GiveUp { target, failures } => {
                counts.count(LookupCount::LookupTimedOut);
                vec![LookupEffect::Unreachable { target, failures }]
            }
            LookupStep::Sweep { now: started } => self.sweep(started, now),
        }
    }

    /// Step the two log latches, the tables as the rest of the tick that
    /// `started` then left them.
    fn sweep(&mut self, started: I, now: I) -> Vec<LookupEffect<I>> {
        let mut notes = Vec::new();
        let evicted = self.backoff.take_evicted();
        if self.backoff_bound_log.refused(evicted) {
            notes.push(LookupNote::FailuresFull);
        }
        let at_bound = self.backoff.entry_count() >= MAX_BACKOFF_ENTRIES;
        let over = self.backoff_bound_log.tick(at_bound, now);
        notes.extend(over.map(LookupNote::FailuresOver));

        // Entries of peers that have gone quiet are only cleared by the
        // limiter's prune, so it runs here as well as on arrivals, or a flood
        // that stops would hold the latch.
        self.forward_limiter.prune(started);
        let at_bound = self.forward_limiter.entry_count() >= MAX_FORWARD_ENTRIES;
        let over = self.forward_bound_log.tick(at_bound, now);
        notes.extend(over.map(LookupNote::ForwardsOver));
        notes.into_iter().map(LookupEffect::Note).collect()
    }

    /// Whether `request_id` is one this node issued for a lookup for `target`
    /// that is still in flight.
    fn is_ours(&self, request_id: u64, target: &NodeAddr) -> bool {
        self.pending
            .get(target)
            .is_some_and(|pending| pending.matches(request_id))
    }

    /// Take a LookupRequest that came from the peer `from`: refuse it, answer
    /// it if it is for this node, or pass it on. One that is not refused as a
    /// repeat is recorded, for the reverse path of its answer.
    ///
    /// A full dedup cache evicts rather than refuses. Refusing put the
    /// capacity check ahead of the check for whether the request names this
    /// node, so one link peer emitting fresh `request_id`s could stop the node
    /// answering lookups for itself and stop it carrying anyone else's for as
    /// long as it kept the cache full: a denial of exactly the service the
    /// cache exists to protect. `RecentRequests::make_room` charges the
    /// eviction to the peer that filled the cache.
    ///
    /// The loosening this accepts: an evicted `request_id` arriving again
    /// inside the dedup window is forwarded a second time rather than
    /// recognised as a duplicate, and a response still in flight for it has
    /// lost its reverse path. The forward limiter and the request TTL already
    /// bound what that second forward can cost, and the alternative, refusing
    /// the arrival, is the availability defect above.
    pub fn request(
        &mut self,
        from: &NodeAddr,
        payload: &[u8],
        params: &LookupParams<'_>,
        view: &impl LookupView,
        counts: &impl Counts<LookupCount>,
        now: I,
    ) -> Vec<LookupEffect<I>> {
        counts.count(LookupCount::RequestReceived);
        let mut request = match LookupRequest::decode(payload) {
            Ok(request) => request,
            Err(e) => {
                let note = LookupNote::BadRequest(*from, e.to_string());
                return vec![refuse(counts, LookupReject::ReqDecodeError, note)];
            }
        };
        let seen = Seen {
            request_id: request.request_id,
            from: *from,
            target: request.target,
        };
        self.recent.purge(now, params.recent_expiry_ms);
        // The test is on the id alone, so one flood reaching this node through
        // two neighbours lands here just as a request sent twice does.
        if self.recent.requests.contains_key(&seen.request_id) {
            let note = LookupNote::Repeated(seen);
            return vec![refuse(counts, LookupReject::ReqDuplicate, note)];
        }
        // A request this node originated, flooded to every bloom-matching tree
        // peer and circulated back to us by one of them. The only identity test
        // below is whether the target is this node, and for a lookup we
        // originated the target is someone else, so without this the copy would
        // be filed as an ordinary transit entry keyed on our own `request_id`
        // and forwarded a second time. Dropping it as the duplicate it is keeps
        // our own id out of the transit record: the answer is accepted by the
        // originator-first check in `response`, and a response arriving after
        // the lookup completes finds no transit record to be relayed by. Our
        // flood already reached the peers that could carry the request.
        //
        // `request.origin` looks like the cheaper identity test and cannot be
        // used. It is unsigned and set by whoever sends the frame, so a peer
        // could put this node's address on any request and make it refuse to
        // transit that request. An id has to have been issued here to match,
        // which is what makes this test safe to drop on.
        //
        // The test reaches only as far as `PendingLookup::ids`, which keeps the
        // last `MAX_RECORDED_IDS` that a target's ladder issued. A ladder
        // configured with more rungs than that loses its earliest ids, and a
        // returning copy of one of those attempts is recorded as transit again.
        // The bound is inherited from the originator test in `response` rather
        // than introduced here, and a reply to such an attempt was already
        // being dropped as unsolicited.
        //
        // Counted apart from ReqDuplicate by cause: this is our own fan-out
        // returning, that is a request id we already recorded, seen again.
        // Neither counter says which peer delivered the copy; the line is the
        // only per-peer record.
        if self.is_ours(seen.request_id, &seen.target) {
            let note = LookupNote::OwnReturned(seen);
            return vec![refuse(counts, LookupReject::ReqOwnLoopback, note)];
        }

        let mut effects = Vec::new();
        if let Some(evicted) = self.recent.make_room(from, view.peer_count(), now) {
            counts.count(LookupCount::RequestEvicted);
            effects.push(LookupEffect::Note(LookupNote::Evicted(evicted, *from)));
        }
        self.recent.record(seen, now);
        if seen.target == view.addr() {
            // Answering costs a fresh Schnorr signature every time: the proof
            // is bound to the requester's request_id, so it cannot be cached
            // or served twice. Meter that per link peer, or a neighbour
            // generating request_ids sets this node's signing rate. The dedup
            // entry just recorded stays regardless, so a refused request
            // still occupies its id and a retry, which carries a fresh id, is
            // unaffected.
            if self.sign_limiter.should_sign(from, now) {
                counts.count(LookupCount::RequestForUs);
                effects.extend(answer(&request, from, view));
            } else {
                let note = LookupNote::BudgetSpent(seen);
                effects.push(refuse(counts, LookupReject::ReqSignRateLimited, note));
            }
        } else if request.forward() {
            self.forward(request, seen, view, counts, now, &mut effects);
        } else {
            let note = LookupNote::OutOfHops(seen);
            effects.push(refuse(counts, LookupReject::ReqTtlExhausted, note));
        }
        effects
    }

    /// Pass `request`, which is `seen` and has had this hop taken off, on to
    /// the tree peers that may reach its target, or if there is none to the
    /// other peers that may, but never back to where it came from. Only Full
    /// peers whose link carries the request's `min_mtu` are asked. The peers it
    /// goes to are recorded, since only those may answer it. A request that
    /// goes to nobody takes no entry of the forward limiter. A Leaf passes none
    /// on: the request is counted, and nothing is done or said.
    fn forward(
        &mut self,
        request: LookupRequest,
        seen: Seen,
        view: &impl LookupView,
        counts: &impl Counts<LookupCount>,
        now: I,
        effects: &mut Vec<LookupEffect<I>>,
    ) {
        if view.is_leaf() {
            counts.count(LookupCount::RequestForwarded);
            return;
        }
        let mut to: Vec<_> = takers(&seen.target, request.min_mtu, view).collect();
        // Choose between the tree and the fallback before removing the sender. A
        // request whose only matching tree peer is its sender has already been
        // carried by the tree; handing it to the fallback would replace one echo
        // with a send to every non-tree peer whose stored filter matches.
        let fallback = !to.iter().any(|peer| view.is_tree_peer(peer));
        if !fallback {
            to.retain(|peer| view.is_tree_peer(peer));
        }
        // The sender already holds this request id, so a copy sent back to it is
        // always a duplicate there.
        to.retain(|peer| *peer != seen.from);
        if to.is_empty() {
            counts.count(LookupCount::RequestForwarded);
            counts.count(LookupCount::RequestNoPeer);
            effects.push(LookupEffect::Note(LookupNote::NobodyToPassTo(seen)));
            return;
        }

        let admitted = self
            .forward_limiter
            .should_forward(&seen.from, &seen.target, now);
        // A full limiter evicts rather than failing open; one line for the
        // flood that fills it, then counted until it drains.
        let evicted = self.forward_limiter.take_evicted();
        if self.forward_bound_log.refused(evicted) {
            effects.push(LookupEffect::Note(LookupNote::ForwardsFull));
        }
        if !admitted {
            counts.count(LookupCount::RequestTooSoon);
            effects.push(LookupEffect::Note(LookupNote::TooSoon(seen)));
            return;
        }
        if let Some(recent) = self.recent.requests.get_mut(&seen.request_id) {
            recent.forwarded_to = to.clone();
        }
        counts.count(LookupCount::RequestForwarded);
        if fallback {
            counts.count(LookupCount::RequestFallback);
        }
        let sends = sends(&request, &to, LookupSend::Forward);
        effects.push(LookupEffect::Note(LookupNote::PassedOn {
            seen,
            origin: request.origin,
            ttl: request.ttl,
            to,
            fallback,
        }));
        effects.extend(sends);
    }

    /// Take a LookupResponse that came from the peer `from`: pass it back to
    /// where its request came from, or if this node asked, check it and give
    /// what it changes. `key` finds the key of the node with an address's
    /// prefix, which marks it as used, so it is asked only for an answer to a
    /// request of this node's, before its proof is checked and whether or not
    /// that holds.
    ///
    /// A transit cannot verify the proof, so it relays every distinct eligible
    /// response rather than only the first: relaying only the first let any
    /// peer that answered first with a forgery stop the genuine answer at every
    /// hop above it. Eligibility is fixed when the request is forwarded, which
    /// keeps out peers it was not sent to, the peer it came from, and any peer
    /// whose filter claimed the target only afterwards. An eligible sender can
    /// still have each distinct forgery relayed, up to its link rate for the
    /// life of the entry, and the origin pays a verify for each.
    pub fn response(
        &mut self,
        from: &NodeAddr,
        payload: &[u8],
        view: &impl LookupView,
        counts: &impl Counts<LookupCount>,
        key: impl FnOnce(&NodePrefix) -> Option<PublicKey>,
        now: I,
    ) -> Vec<LookupEffect<I>> {
        counts.count(LookupCount::ResponseReceived);
        let response = match LookupResponse::decode(payload) {
            Ok(response) => response,
            Err(e) => {
                let note = LookupNote::BadResponse(*from, e.to_string());
                return vec![refuse(counts, LookupReject::RespDecodeError, note)];
            }
        };
        let seen = Seen {
            request_id: response.request_id,
            from: *from,
            target: response.target,
        };
        // Originator-ness is decided first, ahead of the transit dedup record.
        // The response names a target this node has a lookup outstanding for and
        // carries an id that lookup issued, so it answers us whatever else the
        // dedup cache happens to hold for that id. Testing the record first
        // instead made this arm unreachable whenever a copy of our own flooded
        // request found its way back to us and was filed as transit: the reply
        // was relayed away rather than accepted, the pending lookup was never
        // satisfied, and discovery failed while the answers were arriving.
        //
        // The id is fresh 64-bit randomness drawn per attempt and the target
        // signs over it, so a harvested response is bound to the request it
        // answered and cannot be redirected or replayed: an id we never issued
        // still cannot match, and preferring this arm takes nothing away from
        // what the unsolicited one protects. Replies to earlier attempts of a
        // still-outstanding lookup match too, which is the common case on a link
        // whose round trip exceeds the first rung of the retry ladder.
        if self.is_ours(seen.request_id, &seen.target) {
            return self.accept(response, seen, counts, key, now);
        }
        let Some(recent) = self.recent.requests.get_mut(&seen.request_id) else {
            // Nothing outstanding matches this, so acting on it would let one
            // harvested signed response be replayed at will: each injection
            // cleared the pending lookup, recorded a reachability success,
            // refreshed the cached coordinates for a further full TTL, and
            // flushed queued packets onto a route at a moment the sender
            // chose. Dropped here, before the key is looked up and before the
            // verify, so an unsolicited response costs next to nothing. This
            // counter has a nonzero floor in healthy operation: a request is
            // flooded to every qualifying tree peer, so duplicate replies land
            // here once the first has been accepted.
            let note = LookupNote::Unsolicited(seen, self.recent.was_evicted(seen.request_id));
            return vec![refuse(counts, LookupReject::RespUnsolicited, note)];
        };
        // A request this node transited, but the response names another target
        // or came from a peer the request was not sent to. Dropping it without
        // a place in the relay memory leaves the request open for the genuine
        // one.
        let why = if recent.target != seen.target {
            Some(Ineligibility::OtherTarget)
        } else if !recent.forwarded_to.contains(from) {
            Some(Ineligibility::NotSentTo)
        } else {
            None
        };
        if let Some(why) = why {
            return vec![LookupEffect::Note(LookupNote::NotAnAnswer(seen, why))];
        }
        // Dropping a copy is what ends a response routing loop.
        if !recent.note_relayed(response.proof_digest()) {
            return vec![LookupEffect::Note(LookupNote::AlreadyRelayed(seen))];
        }
        counts.count(LookupCount::ResponseForwarded);
        relay(response, seen, recent.from_peer, view)
    }

    /// Check `response`, which is `seen` and has the id of a request of this
    /// node's, against its target's key, and give what a genuine one changes.
    ///
    /// Transits relay every distinct response from a peer the request went to,
    /// forgeries included, so a peer on the path can have one refused here for
    /// each frame it sends: those lines are at debug, and counted.
    fn accept(
        &mut self,
        response: LookupResponse,
        seen: Seen,
        counts: &impl Counts<LookupCount>,
        key: impl FnOnce(&NodePrefix) -> Option<PublicKey>,
        now: I,
    ) -> Vec<LookupEffect<I>> {
        let Seen { target, .. } = seen;
        let Some(key) = key(&target.prefix()) else {
            let note = LookupNote::KeyUnknown(seen);
            return vec![refuse(counts, LookupReject::RespIdentityMiss, note)];
        };
        let (xonly, _parity) = key.x_only_public_key();
        let proof = LookupResponse::proof_bytes(seen.request_id, &target, &response.target_coords);
        if !PeerIdentity::from_pubkey(xonly).verify(&proof, &response.proof) {
            let note = LookupNote::BadProof(seen);
            return vec![refuse(counts, LookupReject::RespProofFailed, note)];
        }
        counts.count(LookupCount::ResponseAccepted);
        self.backoff.record_success(&target);
        self.pending.remove(&target);

        let path_mtu = response.path_mtu;
        let mut effects = vec![LookupEffect::Note(LookupNote::Found {
            seen,
            depth: response.target_coords.depth(),
            path_mtu,
        })];
        // The annotation is unsigned and accumulates hop by hop, so any
        // forwarder on the reverse path can lower it. A value below the
        // actionable floor cannot describe a usable path, so treat it as
        // absent: cache the coordinates, which are what the proof covers, and
        // store no path MTU from this response at all.
        let usable = (path_mtu >= MIN_ACTIONABLE_PATH_MTU).then_some(path_mtu);
        if usable.is_none() {
            counts.count(LookupCount::ResponseMtuBelowFloor);
            let note = LookupNote::MtuBelowFloor(seen, path_mtu);
            effects.push(LookupEffect::Note(note));
        }
        effects.push(LookupEffect::CacheCoords {
            target,
            coords: response.target_coords,
            path_mtu: usable,
            now,
        });
        effects.extend(usable.map(|path_mtu| LookupEffect::WritePathMtu {
            target,
            key: PeerKey::from_xonly(&xonly),
            path_mtu,
            now,
        }));
        effects.push(LookupEffect::ResetWarmup(target));
        effects.push(LookupEffect::RetryHeld(target));
        effects
    }

    /// The topology changed: forget which targets failed, since they may be
    /// reachable now. Returns how many were forgotten.
    pub fn topology_changed(&mut self) -> usize {
        let forgotten = self.backoff.entry_count();
        self.backoff.reset_all();
        forgotten
    }
}

/// The peers that may reach `target` and can be asked for it: those that are
/// Full and have a link of at least `min_mtu`.
fn takers<V: LookupView>(
    target: &NodeAddr,
    min_mtu: u16,
    view: &V,
) -> impl Iterator<Item = NodeAddr> {
    view.peers_reaching(target)
        .filter(move |peer| view.is_full(peer) && view.meets_mtu(peer, min_mtu))
}

/// Count a request or response as refused for `why`, and say so.
fn refuse<I>(
    counts: &impl Counts<LookupCount>,
    why: LookupReject,
    note: LookupNote,
) -> LookupEffect<I> {
    counts.count(LookupCount::Refused(why));
    LookupEffect::Note(note)
}

/// Send `request` to each of `to`, encoded once.
fn sends<I>(request: &LookupRequest, to: &[NodeAddr], what: LookupSend) -> Vec<LookupEffect<I>> {
    let bytes: Arc<[u8]> = request.encode().into();
    let send = |to: &NodeAddr| LookupEffect::Send {
        to: *to,
        bytes: bytes.clone(),
        what,
    };
    to.iter().map(send).collect()
}

/// The answer to `request`, which is for this node. It goes back along the
/// reverse path only: to `from`, the peer the request came from, which has
/// just been recorded for it. There is no tree-route fallback.
fn answer<I>(
    request: &LookupRequest,
    from: &NodeAddr,
    view: &impl LookupView,
) -> [LookupEffect<I>; 3] {
    let (request_id, origin, next_hop) = (request.request_id, request.origin, *from);
    let coords = view.coords().clone();
    let proof = view.sign(&LookupResponse::proof_bytes(
        request_id,
        &request.target,
        &coords,
    ));
    let mut response = LookupResponse::new(request_id, request.target, coords, proof);
    // Fold our outgoing-link MTU in so the target-edge link appears in the
    // bottleneck calculation. Without this, the response leaves the target
    // with path_mtu = u16::MAX and only intermediate transits min-fold; the
    // target's first reverse-path hop is missed.
    fold_mtu(&mut response, from, view);
    [
        LookupEffect::Note(LookupNote::ForUs { request_id, origin }),
        LookupEffect::Note(LookupNote::Answering {
            request_id,
            origin,
            next_hop,
            path_mtu: response.path_mtu,
        }),
        LookupEffect::Send {
            to: next_hop,
            bytes: response.encode().into(),
            what: LookupSend::Answer,
        },
    ]
}

/// Pass `response`, which is `seen`, back to `to`, the peer its request came
/// from.
fn relay<I>(
    mut response: LookupResponse,
    seen: Seen,
    to: NodeAddr,
    view: &impl LookupView,
) -> Vec<LookupEffect<I>> {
    fold_mtu(&mut response, &to, view);
    vec![
        LookupEffect::Note(LookupNote::Relayed {
            seen,
            next_hop: to,
            path_mtu: response.path_mtu,
        }),
        LookupEffect::Send {
            to,
            bytes: response.encode().into(),
            what: LookupSend::Relay,
        },
    ]
}

/// Lower `response`'s path MTU to what this node's own link to `to`, where it
/// goes next, carries.
pub fn fold_mtu(response: &mut LookupResponse, to: &NodeAddr, view: &impl LookupView) {
    if let Some(link_mtu) = view.next_mtu(to) {
        response.path_mtu = response.path_mtu.min(link_mtu);
    }
}

/// The tables, for a test that reads or changes one, and a request with none of
/// the checks before it.
#[cfg(any(test, feature = "test-hooks"))]
impl<I: Instant> Lookups<I> {
    /// Make one request for `target` whatever is pending, failed or claimed,
    /// which [`Self::start`] would refuse. Gives what `attempt` does.
    pub fn attempt_unchecked<E: EntropySource>(
        &mut self,
        target: &NodeAddr,
        params: &LookupParams<'_>,
        view: &impl LookupView,
        counts: &impl Counts<LookupCount>,
        now: I,
    ) -> (usize, Vec<LookupEffect<I>>) {
        self.attempt::<E>(target, params, view, counts, now)
    }

    pub fn recent(&self) -> &RecentRequests<I> {
        &self.recent
    }

    pub fn recent_mut(&mut self) -> &mut RecentRequests<I> {
        &mut self.recent
    }

    pub fn in_flight(&self) -> &BTreeMap<NodeAddr, PendingLookup<I>> {
        &self.pending
    }

    pub fn in_flight_mut(&mut self) -> &mut BTreeMap<NodeAddr, PendingLookup<I>> {
        &mut self.pending
    }

    pub fn backoff(&self) -> &LookupBackoff<I> {
        &self.backoff
    }

    pub fn backoff_mut(&mut self) -> &mut LookupBackoff<I> {
        &mut self.backoff
    }

    pub fn forward_limiter(&self) -> &LookupForwardRateLimiter<I> {
        &self.forward_limiter
    }

    pub fn forward_limiter_mut(&mut self) -> &mut LookupForwardRateLimiter<I> {
        &mut self.forward_limiter
    }

    /// Replace the signing budget with one of `burst` at `rate` a second.
    pub fn set_sign_budget(&mut self, burst: f64, rate: f64) {
        self.sign_limiter = LookupSignRateLimiter::with_params(burst, rate);
    }
}

#[cfg(test)]
#[path = "tests/core_dedup_eviction.rs"]
mod dedup_eviction_tests;
