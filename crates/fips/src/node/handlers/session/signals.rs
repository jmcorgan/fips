//! The plaintext routing signals: CoordsRequired, PathBroken and MtuExceeded,
//! and which of them are believed.

use crate::node::Node;
use crate::node::reject::{RejectReason, SessionReject};
use crate::node::session::SessionEntry;
use crate::proto::fsp::FspAction;
use crate::proto::fsp::quorum::QuorumVerdict;
use crate::proto::probe::LookupOutcomeKind;
use crate::proto::routing::{CoordsRequired, MtuExceeded, PathBroken};
use fips_core::identity::NodeAddr;

/// Minimum interval between path-MTU releases driven by `PathBroken` for one
/// destination.
///
/// `PathBroken` is unauthenticated, so a release is a remote party's claim
/// that the path a tightened MTU described is gone. Without an interval the
/// claim can be repeated at line rate, discarding a genuinely learned
/// bottleneck as fast as it is relearned. Raising it defers a legitimate
/// release after a second real break, which costs throughput on the new path
/// but never a blackhole, since the deferred value is the tighter one.
pub(in crate::node) const PATH_MTU_RELEASE_MIN_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(1000);

/// Outcome of the routing-signal admission test.
///
/// `Unbound` and `Forged` are both refusals, kept apart because they mean
/// different things to an operator. `Unbound` is consistent with a benign
/// race — a signal arriving just after a local session teardown. `Forged`
/// is not consistent with any honest emitter, so it is the sharper
/// indicator and is counted separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignalVerdict {
    /// The named destination is an address this node bound itself.
    Admit,
    /// The src/dest pairing is structurally impossible for a legitimate
    /// emitter.
    Forged,
    /// No qualifying session entry exists for the named destination.
    Unbound,
}

impl SignalVerdict {
    /// Short stable label for the `verdict` log field.
    fn label(self) -> &'static str {
        match self {
            Self::Admit => "admit",
            Self::Forged => "forged",
            Self::Unbound => "unbound",
        }
    }
}

impl Node {
    /// Whether a routing signal naming `dest`, arriving in a datagram
    /// claiming source `src`, may be acted on, and if not, which kind of
    /// refusal it is.
    ///
    /// `src` is the SessionDatagram's `src_addr`: a plain wire field,
    /// authenticated only hop-by-hop by FMP Noise and never end to end. It
    /// is therefore logged, not trusted. What is enforced here is that this
    /// node has bound `dest` itself, either by initiating toward it or by
    /// completing Noise XK, which binds the address to the peer's static
    /// key (see the address-mismatch check in `handle_session_msg3`). A
    /// responder entry that is still awaiting msg3 does NOT qualify: it is
    /// keyed on an address the sender merely claimed, so admitting it would
    /// let one forged SessionSetup unlock a signal about any address.
    ///
    /// The first two clauses reject nothing legitimate, and so return
    /// `Forged` rather than `Unbound`. A datagram whose destination is this
    /// node takes the deliver-local branch before any forwarding, so no node
    /// ever emits a signal naming us as `dest`; and the emitter is by
    /// construction a transit node for the datagram it is reporting on, so
    /// it is never itself that datagram's destination.
    ///
    /// This narrows who can be targeted; it does not authenticate the
    /// sender, which nothing short of a wire format change can do.
    fn signal_verdict(&self, src: &NodeAddr, dest: &NodeAddr) -> SignalVerdict {
        if dest == self.node_addr() || src == dest {
            return SignalVerdict::Forged;
        }
        if self
            .sessions
            .get(dest)
            .is_some_and(|e| e.is_established() || e.is_initiator())
        {
            SignalVerdict::Admit
        } else {
            SignalVerdict::Unbound
        }
    }

    /// Handle a CoordsRequired error signal from a transit router.
    ///
    /// The router couldn't route our packet because it lacks cached
    /// coordinates for the destination. Send a standalone CoordsWarmup
    /// immediately (rate-limited), trigger discovery, and reset the
    /// warmup counter for subsequent data packets.
    ///
    /// `src_addr` is the datagram's claimed source and is not
    /// end-to-end authenticated; see `signal_verdict`.
    pub(in crate::node) async fn handle_coords_required(
        &mut self,
        src_addr: &NodeAddr,
        inner: &[u8],
    ) {
        self.metrics().errors.coords_required.inc();

        let msg = match CoordsRequired::decode(inner) {
            Ok(m) => m,
            Err(e) => {
                debug!(error = %e, "Malformed CoordsRequired");
                return;
            }
        };

        // The premise: this signal carries no end-to-end authentication, so
        // the body's `dest_addr` is attacker-chosen. Everything below acts on
        // it — warmup send, discovery, warmup-counter reset — so the gate has
        // to run before any of that, and ahead of the rate limiter, whose
        // state would otherwise be keyed on an attacker-chosen address.
        let verdict = self.signal_verdict(src_addr, &msg.dest_addr);
        if verdict != SignalVerdict::Admit {
            debug!(src = %src_addr, dest = %msg.dest_addr, reporter = %msg.reporter,
                signal = "CoordsRequired", verdict = verdict.label(),
                "Routing signal names an address this node has not bound; dropping");
            self.metrics().errors.unbound.coords.inc();
            if verdict == SignalVerdict::Forged {
                self.metrics().errors.unbound.forged.inc();
            }
            self.stats_mut()
                .record_reject(RejectReason::Session(SessionReject::UnknownSession));
            return;
        }

        debug!(
            dest = %msg.dest_addr,
            reporter = %msg.reporter,
            "CoordsRequired: transit router needs coordinates"
        );

        // Send standalone CoordsWarmup immediately (rate-limited)
        if self
            .coords_response_rate_limiter
            .should_send(&msg.dest_addr, Self::route_now())
        {
            if let Some(entry) = self.sessions.get(&msg.dest_addr)
                && entry.is_established()
                && let Err(e) = self.send_coords_warmup(&msg.dest_addr).await
            {
                debug!(dest = %msg.dest_addr, error = %e,
                    "Failed to send CoordsWarmup in response to CoordsRequired");
            }
        } else {
            trace!(dest = %msg.dest_addr,
                "CoordsRequired response rate-limited, skipping standalone CoordsWarmup");
        }

        // Only trigger discovery if we have the target's identity cached —
        // otherwise we can't verify the LookupResponse proof.
        let has_cached_identity = self.has_cached_identity(&msg.dest_addr);
        let actions = self
            .fsp
            .plan_coords_required_lookup(msg.dest_addr, has_cached_identity);
        if actions.is_empty() {
            debug!(dest = %msg.dest_addr,
                "Skipping discovery after CoordsRequired: no cached identity for target");
        }
        for action in actions {
            if let FspAction::InitiateLookup { dest } = action {
                self.maybe_initiate_lookup(&dest).await;
            }
        }

        // Reset coords warmup counter so the next N packets also include
        // COORDS_PRESENT, re-warming transit caches along the path.
        let n = self.config().node.session.coords_warmup_packets;
        if let Some(entry) = self.sessions.get_mut(&msg.dest_addr) {
            entry.set_coords_warmup_remaining(n);
            debug!(
                dest = %msg.dest_addr,
                warmup_packets = n,
                "Reset coords warmup counter after CoordsRequired"
            );
        }
    }

    /// Handle a PathBroken error signal from a transit router.
    ///
    /// The router has coordinates but still can't route to the destination.
    /// Send a standalone CoordsWarmup immediately (rate-limited), re-validate
    /// the destination's coordinates by lookup, release its path MTU, and
    /// reset the warmup counter.
    ///
    /// Cached coordinates that are only a hint are removed. Coordinates a
    /// lookup verified are kept while the lookup re-validates them, and are
    /// demoted to a hint only once reports arriving over distinct links reach
    /// the quorum: the signal is unauthenticated, and deleting a verified
    /// entry on one report is what let the next forged warm replace it.
    ///
    /// `src_addr` is the datagram's claimed source and is not
    /// end-to-end authenticated; see `signal_verdict`. `link_peer` is the
    /// authenticated peer the datagram arrived over. It is the report's vote
    /// in the quorum, because the body's reporter is whatever the sender
    /// wrote, and it is compared with the forward path to count mismatches;
    /// it never refuses the signal.
    pub(in crate::node) async fn handle_path_broken(
        &mut self,
        src_addr: &NodeAddr,
        link_peer: &NodeAddr,
        inner: &[u8],
    ) {
        self.metrics().errors.path_broken.inc();

        let msg = match PathBroken::decode(inner) {
            Ok(m) => m,
            Err(e) => {
                debug!(error = %e, "Malformed PathBroken");
                return;
            }
        };

        // The premise: this signal carries no end-to-end authentication, so
        // the body's `dest_addr` is attacker-chosen. The coord-cache action,
        // the lookup and the path-MTU release below all act on whatever
        // address the body names unless the gate refuses it here, in the
        // shell, which is the only layer that knows who sent the datagram.
        let verdict = self.signal_verdict(src_addr, &msg.dest_addr);
        if verdict != SignalVerdict::Admit {
            debug!(src = %src_addr, dest = %msg.dest_addr, reporter = %msg.reporter,
                signal = "PathBroken", verdict = verdict.label(),
                "Routing signal names an address this node has not bound; dropping");
            self.metrics().errors.unbound.broken.inc();
            if verdict == SignalVerdict::Forged {
                self.metrics().errors.unbound.forged.inc();
            }
            self.stats_mut()
                .record_reject(RejectReason::Session(SessionReject::UnknownSession));
            return;
        }

        debug!(
            dest = %msg.dest_addr,
            reporter = %msg.reporter,
            "PathBroken: transit router reports routing failure"
        );
        self.count_path_broken_mismatches(link_peer, &msg);

        // Send standalone CoordsWarmup immediately (rate-limited)
        if self
            .coords_response_rate_limiter
            .should_send(&msg.dest_addr, Self::route_now())
        {
            if let Some(entry) = self.sessions.get(&msg.dest_addr)
                && entry.is_established()
                && let Err(e) = self.send_coords_warmup(&msg.dest_addr).await
            {
                debug!(dest = %msg.dest_addr, error = %e,
                    "Failed to send CoordsWarmup in response to PathBroken");
            }
        } else {
            trace!(dest = %msg.dest_addr,
                "PathBroken response rate-limited, skipping standalone CoordsWarmup");
        }

        // Only a live verified entry has anything for the quorum to protect,
        // so only a report against one is recorded; that also bounds the
        // quorum's keys by the destinations this node has looked up. The vote
        // is the link the report arrived over, so a sender on one link counts
        // once however many reporters it names.
        let now = Self::route_now();
        let verified = self
            .coord_cache
            .get_entry(&msg.dest_addr)
            .is_some_and(|e| e.is_verified(now));
        let quorum = if verified {
            self.broken_quorum.record(msg.dest_addr, *link_peer, now)
        } else {
            QuorumVerdict::Below { distinct: 0 }
        };
        let actions = self.fsp.plan_path_broken(msg.dest_addr, verified, quorum);
        for action in actions {
            match action {
                FspAction::InvalidateCoords { addr } => {
                    self.coord_cache.remove(&addr);
                }
                FspAction::DemoteCoords { addr } => {
                    self.coord_cache.demote(&addr);
                    self.metrics().errors.broken_demoted.inc();
                    debug!(dest = %addr,
                        "PathBroken quorum reached; demoted verified coordinates to a hint");
                }
                FspAction::InitiateLookup { dest } => {
                    self.cache_session_identity(&dest);
                    self.maybe_initiate_lookup(&dest).await;
                }
                _ => {}
            }
        }
        if let QuorumVerdict::Below { distinct } = quorum
            && verified
        {
            self.metrics().errors.broken_below_quorum.inc();
            debug!(dest = %msg.dest_addr, distinct,
                "PathBroken below quorum; keeping verified coordinates pending the lookup");
        }

        // The path this destination's stored MTU described is gone, so release
        // it rather than carrying it onto whatever path replaces it. Rate
        // limited per destination on its own budget: PathBroken is
        // unauthenticated, and an unlimited release discards a genuinely
        // learned bottleneck as fast as it is relearned. The budget is not
        // shared with any other signal, so nothing else can spend it.
        //
        // A cache entry kept above still carries the MTU the lookup stored
        // with it, which describes the same path; clear it with the map so
        // the two do not disagree.
        if self
            .path_mtu_release_limiter
            .should_send(&msg.dest_addr, Self::route_now())
        {
            self.path_mtu_lookup_release(&msg.dest_addr);
            self.coord_cache.clear_path_mtu(&msg.dest_addr);
        } else {
            trace!(dest = %msg.dest_addr,
                "PathBroken path MTU release rate-limited, keeping the stored value");
        }

        // Reset coords warmup counter so the next N packets include
        // COORDS_PRESENT, re-warming transit caches along the new path.
        let n = self.config().node.session.coords_warmup_packets;
        if let Some(entry) = self.sessions.get_mut(&msg.dest_addr) {
            entry.set_coords_warmup_remaining(n);
            debug!(
                dest = %msg.dest_addr,
                warmup_packets = n,
                "Reset coords warmup counter after PathBroken"
            );
        }
    }

    /// Cache the identity of `dest` from its session entry if the identity
    /// cache has none.
    ///
    /// A lookup's answer is verified against the target's cached key, so a
    /// lookup for a destination whose identity has been evicted runs to its
    /// timeout and drops the packets queued for it as unreachable. A session
    /// whose handshake completed holds the key it authenticated; one still
    /// being set up has proven no key, and nothing it holds is cached.
    fn cache_session_identity(&mut self, dest: &NodeAddr) {
        if self.has_cached_identity(dest) {
            return;
        }
        if let Some(key) = self.sessions.get(dest).and_then(SessionEntry::peer_key) {
            self.register_identity(*dest, key.public_key(secp256k1::Parity::Even));
        }
    }

    /// Look `dest` up again after a send on its established session found no
    /// next hop.
    ///
    /// An end-to-end session outlives its route. A link change anywhere on
    /// the way (a wifi roam, a BLE drop, a re-plugged cable, the tree
    /// re-parenting) flushes the coordinates this node routes `dest` by,
    /// while both ends keep the session established. Lookups are otherwise
    /// started only for destinations without a session, so every send on it
    /// failed with "no route" until the idle timeout removed the session.
    ///
    /// The lookup is deduplicated, so a stream of failing sends starts one,
    /// and its answer restores the coordinates for the session already in
    /// place. The identity is cached from the session first: the answer is
    /// verified against it, and on a long-lived session it may have been
    /// evicted.
    ///
    /// Returns what the lookup gate decided, or `None` when `dest` still has
    /// a next hop and no lookup was asked for.
    pub(in crate::node) async fn relookup_lost_route(
        &mut self,
        dest: &NodeAddr,
    ) -> Option<LookupOutcomeKind> {
        if self.find_next_hop(dest).is_some() {
            return None;
        }
        self.cache_session_identity(dest);
        Some(self.maybe_initiate_lookup(dest).await.kind())
    }

    /// Count, without acting on, the two ways an admitted PathBroken can
    /// disagree with this node's own view of the path.
    ///
    /// Advisory only: both checks read state an attacker can influence and
    /// both have a non-zero healthy floor, so they size the problem rather
    /// than refuse anything.
    ///
    /// - Link: the signal arrived over a link other than the one this node
    ///   would forward to the destination on. A genuine report can also do
    ///   this when the reverse path differs from the forward one.
    /// - Reporter: the reporter is this node or the destination, or its known
    ///   coordinates are not strictly closer to the destination than this
    ///   node's. Forwarding makes strict progress under each forwarder's own
    ///   view of the destination, and a PathBroken arises exactly where that
    ///   view may differ from this node's, so a genuine report can count here
    ///   too. A reporter's coordinates are rarely known unless it is a direct
    ///   peer, so this mostly reads as unknown and is not counted.
    fn count_path_broken_mismatches(&self, link_peer: &NodeAddr, msg: &PathBroken) {
        let now = Self::route_now();
        let dest = &msg.dest_addr;
        let reporter = &msg.reporter;

        if let (Some(hop), _) = self.preview_next_hop(dest, now)
            && hop.node_addr != *link_peer
        {
            self.metrics().errors.broken_link_mismatch.inc();
            debug!(dest = %dest, link_peer = %link_peer, next_hop = %hop.node_addr,
                "PathBroken arrived off the forward link");
        }

        let implausible = if reporter == self.node_addr() || reporter == dest {
            true
        } else {
            let dest_coords = self.coord_cache.get(dest, now);
            let reporter_coords = self
                .tree_state
                .peer_coords(reporter)
                .or_else(|| self.coord_cache.get(reporter, now));
            match (dest_coords, reporter_coords) {
                (Some(d), Some(r)) => {
                    r.distance_to(d) >= self.tree_state.my_coords().distance_to(d)
                }
                _ => false,
            }
        };
        if implausible {
            self.metrics().errors.broken_reporter_mismatch.inc();
            debug!(dest = %dest, reporter = %reporter,
                "PathBroken reporter is not closer to the destination than this node");
        }
    }

    /// Handle an MtuExceeded error signal from a transit router.
    ///
    /// A transit router couldn't forward our packet because it exceeded the
    /// next-hop transport MTU. Apply the reported bottleneck MTU to our
    /// PathMtuState for the affected session, causing an immediate decrease.
    ///
    /// `src_addr` is the datagram's claimed source and is not
    /// end-to-end authenticated; see `signal_verdict`.
    pub(in crate::node) async fn handle_mtu_exceeded(&mut self, src_addr: &NodeAddr, inner: &[u8]) {
        self.metrics().errors.mtu_exceeded.inc();

        let msg = match MtuExceeded::decode(inner) {
            Ok(m) => m,
            Err(e) => {
                debug!(error = %e, "Malformed MtuExceeded");
                return;
            }
        };

        // The premise: this signal carries no end-to-end authentication, so
        // the body's `dest_addr` is attacker-chosen, and the `path_mtu_lookup`
        // write further down needs no session, no peer relationship and no
        // prior state to reach. This gate is about WHICH address may be
        // written; the floor guard below is about WHAT value may be written.
        // They are independent refusals — a bound destination can still carry
        // an unusable value — so neither subsumes the other and each keeps its
        // own counter.
        let verdict = self.signal_verdict(src_addr, &msg.dest_addr);
        if verdict != SignalVerdict::Admit {
            debug!(src = %src_addr, dest = %msg.dest_addr, reporter = %msg.reporter,
                signal = "MtuExceeded", verdict = verdict.label(),
                "Routing signal names an address this node has not bound; dropping");
            self.metrics().errors.unbound.mtu.inc();
            if verdict == SignalVerdict::Forged {
                self.metrics().errors.unbound.forged.inc();
            }
            self.stats_mut()
                .record_reject(RejectReason::Session(SessionReject::UnknownSession));
            return;
        }

        let peer_name = self.peer_display_name(&msg.dest_addr);
        debug!(
            dest = %peer_name,
            reporter = %msg.reporter,
            bottleneck_mtu = msg.mtu,
            "MtuExceeded: transit router reports oversized packet"
        );

        // Both effects below — the session's own path MTU and the
        // Ipv6Address-keyed lookup the TUN MSS clamp reads — are refused from
        // here, so one return covers both. The guards sit ahead of the apply
        // rather than between the two effects, which is what makes the floor
        // govern `current_mtu` and not only the lookup table.

        // Refuse a bottleneck too small to describe a usable path; a stored
        // value that low drives the SYN-time MSS clamp into single digits or
        // zero. The reactive carrier is unauthenticated, so it has its own
        // floor constant, currently equal to the actionable one.
        if msg.mtu < crate::proto::mmp::MIN_REACTIVE_PATH_MTU {
            warn!(
                dest = %peer_name,
                reporter = %msg.reporter,
                bottleneck_mtu = msg.mtu,
                floor = crate::proto::mmp::MIN_REACTIVE_PATH_MTU,
                "MtuExceeded reports a path MTU below the actionable floor; ignoring"
            );
            self.metrics().errors.mtu_exceeded_below_floor.inc();
            return;
        }

        // Corroboration. The admission gate narrows which destination may be
        // named; it cannot authenticate the reporter, so a legal value is a
        // legal value from anyone and the floor alone only sets the outcome of
        // a forgery rather than preventing it. An honest report exists only
        // because a frame this node emitted did not fit some hop, so require
        // that this node has actually sent something larger than the value
        // being claimed since the last accepted decrease. Honest path-MTU
        // discovery satisfies this by construction; a forgery has to wait for
        // us to emit a frame bigger than the value it wants to claim, which
        // bounds every accepted claim from below by our own traffic.
        let sent_wire_len = self
            .sessions
            .get(&msg.dest_addr)
            .map(|e| e.max_sent_wire_len())
            .unwrap_or(0);
        if msg.mtu >= sent_wire_len {
            debug!(
                dest = %peer_name,
                reporter = %msg.reporter,
                bottleneck_mtu = msg.mtu,
                max_sent_wire_len = sent_wire_len,
                "MtuExceeded reports a bottleneck no smaller than anything this node has sent; ignoring"
            );
            self.metrics().errors.mtu_exceeded_uncorroborated.inc();
            return;
        }

        // Apply to PathMtuState via apply_reactive_decrease(): a report can
        // only lower the estimate. One at or above it changes nothing, so it
        // must neither touch the increase ladder the destination's own
        // notifications drive nor spend the evidence the next honest decrease
        // will need.
        let mut spend = true;
        if let Some(entry) = self.sessions.get_mut(&msg.dest_addr)
            && let Some(mmp) = entry.mmp_mut()
        {
            let old_mtu = mmp.path_mtu.current_mtu();
            if msg.mtu >= old_mtu {
                debug!(
                    dest = %peer_name,
                    reporter = %msg.reporter,
                    bottleneck_mtu = msg.mtu,
                    current_mtu = old_mtu,
                    "MtuExceeded at or above the current path MTU estimate; not applied"
                );
                spend = false;
            } else if mmp.path_mtu.apply_reactive_decrease(msg.mtu) {
                let new_mtu = mmp.path_mtu.current_mtu();
                info!(
                    dest = %peer_name,
                    old_mtu,
                    new_mtu,
                    reporter = %msg.reporter,
                    "Path MTU decreased via reactive MtuExceeded signal"
                );
            }
        }

        // Spent: the evidence vouched for this decrease and does not vouch for
        // the next one. An initiating session has no `mmp` and so reaches this
        // with the apply above skipped; the reset belongs to the acceptance,
        // not to the apply.
        if spend && let Some(entry) = self.sessions.get_mut(&msg.dest_addr) {
            entry.clear_sent_wire_len();
        }

        // Mirror the bottleneck into the Ipv6Address-keyed lookup, which
        // publishes it to the IPv6 adapter's TCP MSS clamp. Discovery's reverse-
        // path response can carry a value too generous for the actual
        // forward path; the reactive signal from a forwarder that actually
        // dropped a packet is authoritative for "what fits". Keep the
        // tighter of existing-or-new — never loosen the clamp.
        //
        // The admission gate above, not this block, is what restricts which
        // addresses can be written here.
        let fips_addr = fips_core::identity::Ipv6Address::from_node_addr(&msg.dest_addr);
        // The admission gate requires a session this node opened or one a
        // completion proved, so the destination's key is known either way.
        let peer_key = self
            .sessions
            .get(&msg.dest_addr)
            .and_then(|e| e.key())
            .map(|k| crate::ipv6tun::link::PeerKey::from_xonly(&k));
        // Read existing, decide, and apply the write in one step on the
        // receive loop, so the keep-tighter update stays atomic.
        let prior = self.path_mtu_lookup.get(&fips_addr).copied();
        let actions = self
            .fsp
            .plan_path_mtu_tighten(fips_addr, prior.map(|e| e.mtu), msg.mtu);
        if actions.is_empty() {
            debug!(
                dest = %peer_name,
                fips_addr = %fips_addr,
                bottleneck_mtu = msg.mtu,
                existing = prior.map(|e| e.mtu).unwrap_or(msg.mtu),
                "Reactive MtuExceeded: keeping tighter existing path_mtu_lookup value"
            );
        }
        for action in actions {
            if let FspAction::TightenPathMtuLookup { fips_addr, mtu } = action {
                // Held, not expiring. The admission gate above requires
                // a session for the named destination, and that
                // session's teardown releases this entry. Nothing
                // re-sends the signal once traffic is sized to fit, so a
                // deadline would drop a genuine persistent bottleneck
                // and start the next flow at the conservative ceiling.
                let held = crate::node::path_mtu::PathMtuEntry::held(mtu);
                debug_assert!(peer_key.is_some(), "a session path MTU with no peer key");
                match peer_key {
                    Some(key) => self.path_mtu_lookup.insert(fips_addr, key, held),
                    None => self.path_mtu_lookup.insert_unkeyed(fips_addr, held),
                };
                debug!(
                    dest = %peer_name,
                    fips_addr = %fips_addr,
                    bottleneck_mtu = msg.mtu,
                    prior = ?prior,
                    map_len = self.path_mtu_lookup.len(),
                    "Reactive MtuExceeded: tightened path_mtu_lookup"
                );
            }
        }
    }
}
