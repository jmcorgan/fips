//! Thin async driver for the peering reconciler.
//!
//! These `impl Node` methods are the I/O edge of the sans-IO
//! [`super::reconcile::PeeringReconciler`]: they snapshot the live dataplane
//! maps into the reconciler's plain-data inputs, invoke the pure core, and
//! perform the dial / advert-refetch I/O each [`PeeringAction`] names. They also
//! host the three gate-guarded reflex wrappers every peer-loss call site routes
//! through, so drain suppression and the connected-guard live in one place.
//!
//! The `Policy` / `Observed` / `Budget` builders these methods consume live in
//! [`crate::node::lifecycle`] next to the surviving budget helpers and limit
//! constants they wrap.

use std::collections::HashSet;

use crate::node::{Node, NodeError};
use crate::nostr::NostrRendezvous;
use crate::peer::ActivePeer;
use fips_core::identity::NodeAddr;
use fips_core::identity::PeerIdentity;
use fips_core::time::Clock;
use fips_core::transport::LinkId;
use tracing::{debug, warn};

use super::reconcile::{DiscoveryPools, Gate, PeeringAction};
use super::retry::{PeeringClock, PeeringInstant};

impl Node {
    /// Now on the peering retry schedule's clock, [`PeeringClock`].
    pub(in crate::node) fn peering_now() -> PeeringInstant {
        PeeringClock::default().now()
    }

    /// Reflex: a dial toward a peer failed and left nothing of itself
    /// registered: its leg or pending connect was already removed, or the
    /// dial started none.
    ///
    /// See [`Self::note_dial_failure`] for what is counted.
    pub(in crate::node) fn note_handshake_timeout(
        &mut self,
        node_addr: NodeAddr,
        now: PeeringInstant,
    ) {
        self.note_dial_failure(node_addr, None, now);
    }

    /// Reflex: the outbound handshake leg on `link` toward `node_addr` timed
    /// out or failed and is about to be torn down; its handshake entry is
    /// still registered.
    ///
    /// See [`Self::note_dial_failure`] for what is counted.
    pub(in crate::node) fn note_leg_timeout(
        &mut self,
        node_addr: NodeAddr,
        link: LinkId,
        now: PeeringInstant,
    ) {
        self.note_dial_failure(node_addr, Some(link), now);
    }

    /// Feed one failed dial round of `node_addr` to the reconciler's
    /// `on_handshake_timeout` reflex.
    ///
    /// A dial round dials up to `MAX_PARALLEL_PATH_CANDIDATES_PER_PEER` (4)
    /// of a peer's addresses together, and each leg that fails reports here,
    /// so a failure is counted only when it ends the round: when no other
    /// outbound leg or pending connect toward the peer is still in flight.
    /// `ending` is the failed leg's own link while it is still registered, so
    /// it does not hold its own round open. The retry count and backoff
    /// therefore advance once per round, however many addresses the peer has.
    ///
    /// The pure core cannot observe the peers map, so the driver drops the
    /// event here when the peer is already connected, then feeds the
    /// gate-guarded reconciler reflex with the gate derived from the live
    /// published state.
    fn note_dial_failure(
        &mut self,
        node_addr: NodeAddr,
        ending: Option<LinkId>,
        now: PeeringInstant,
    ) {
        if self.peers.contains_key(&node_addr) {
            return;
        }
        let ended = !self.dial_round_open(&node_addr, ending);
        act!(crate::node::order::Act::DialFailed { ended });
        if !ended {
            return;
        }
        let policy =
            self.build_peering_policy(self.config().auto_connect_peers().cloned().collect());
        let gate = Gate::from_state(self.supervisor.state());
        let _ = self
            .peering
            .reconciler
            .on_handshake_timeout(node_addr, now, &policy, gate);
    }

    /// Whether a dial toward `peer` other than `ending` is still in flight:
    /// an outbound handshake leg expecting the peer, or a transport connect
    /// pending for it.
    fn dial_round_open(&self, peer: &NodeAddr, ending: Option<LinkId>) -> bool {
        let leg_open = self.connections().any(|(link, entry)| {
            Some(*link) != ending
                && entry.conn_is_outbound()
                && entry
                    .conn_expected_identity()
                    .is_some_and(|id| id.node_addr() == peer)
        });
        leg_open
            || self.peering.pending_connects.iter().any(|pending| {
                Some(pending.link_id) != ending && pending.peer_identity.node_addr() == peer
            })
    }

    /// Reflex: a link went dead / a peer was lost.
    ///
    /// No connected-guard — the peer is already gone by the time a link-dead /
    /// disconnect event fires. The gate is derived from the live published
    /// state so a drain self-suppresses the reconnect.
    pub(in crate::node) fn note_link_dead(&mut self, node_addr: NodeAddr, now: PeeringInstant) {
        let policy =
            self.build_peering_policy(self.config().auto_connect_peers().cloned().collect());
        let gate = Gate::from_state(self.supervisor.state());
        let _ = self
            .peering
            .reconciler
            .on_link_dead(node_addr, now, &policy, gate);
    }

    /// Reflex: `node_addr` was barred after a redial loop. A configured
    /// auto-connect peer's reconnect is kept, held back until the bar ends.
    pub(in crate::node) fn note_barred(&mut self, node_addr: NodeAddr, now: PeeringInstant) {
        let policy =
            self.build_peering_policy(self.config().auto_connect_peers().cloned().collect());
        let gate = Gate::from_state(self.supervisor.state());
        let _ = self
            .peering
            .reconciler
            .on_barred(node_addr, now, &policy, gate);
    }

    /// Process pending retries whose time has arrived (replaces the old
    /// `Node::process_pending_retries` body).
    ///
    /// The pure retry-dial phase owns the decision — drop expired entries, refuse
    /// to grow when admission binds, dial the first `retry_per_tick` due entries
    /// (bumping their `retry_after` past the handshake window). This driver
    /// performs the advert-refetch + dial I/O each emitted `Connect` names, and
    /// on an immediate dial error feeds the `on_handshake_timeout` reflex so the
    /// optimistic re-fire suppression is overwritten by proper backoff. During a
    /// drain the gate is `Suspended`, so the reconcile clears the schedule and
    /// emits nothing.
    pub(in crate::node) async fn process_pending_retries(&mut self, now: PeeringInstant) {
        if self.peering.reconciler.retry_pending.is_empty() {
            return;
        }

        // Retry-dial cadence slot: empty config floor and empty discovery
        // pools, so only the retry-dial phase acts.
        let policy = self.build_peering_policy(Vec::new());
        let observed = self.observe_peering();
        let budget = self.build_peering_budget();
        let gate = Gate::from_state(self.supervisor.state());
        let actions = self.peering.reconciler.reconcile(
            &policy,
            &observed,
            &budget,
            &DiscoveryPools::default(),
            now,
            Self::now_ms(),
            gate,
        );

        for action in actions {
            let PeeringAction::Connect(candidate) = action else {
                continue;
            };
            let Some(identity) = candidate.identity else {
                continue;
            };
            let node_addr = *identity.node_addr();
            let Some((peer_config, source)) = self
                .peering
                .reconciler
                .retry_pending
                .get(&node_addr)
                .map(|state| (state.peer_config.clone(), state.source))
            else {
                continue;
            };

            // Kick off a refresh of the peer's overlay advert. The cache is
            // read-only on hit, so a retry without a refetch dials the same
            // cached endpoint — and the most common reason a peer landed in the
            // retry schedule is that endpoint just stopped working (NAT rebind,
            // port change, peer restart).
            //
            // Fire-and-forget, NOT awaited: this runs inline on the 1s rx-loop
            // tick, and the fetch carries a 2s relay timeout that would stall
            // the tick — and every other rx-loop arm with it — by up to 2s per
            // due peer. So the dial below uses whatever advert is cached now
            // and the refreshed one lands for the *next* retry of this peer.
            // Retries are backoff-paced, so that defers the benefit by one
            // backoff interval rather than losing it. The dial of a
            // `via_nostr` peer starts this refresh itself, and a new advert is
            // then dialed as soon as it lands.
            if !peer_config.via_nostr
                && let Some(bootstrap) = self.runtime.features.nostr().engine_arc()
            {
                let npub = peer_config.npub.clone();
                tokio::spawn(async move {
                    let _ = bootstrap.refetch_advert_for_stale_check(&npub).await;
                });
            }

            let awaits_advert = self.awaits_advert(&peer_config).await;
            match self.dial_peer(&peer_config, source).await {
                // The core already pushed `retry_after` past the handshake
                // window; a successful promotion clears the entry, a later
                // timeout re-fires the reflex with proper backoff.
                Ok(()) => {}
                // A bar raised since the reconcile: the entry waits for the
                // bar's end, and the refusal is no failed attempt.
                Err(NodeError::AccessDenied(_))
                    if self
                        .gates()
                        .barred(&node_addr, Self::settle_now())
                        .is_some() => {}
                Err(e) => {
                    // Immediate failure counts as an attempt: overwrite the
                    // optimistic re-fire suppression with backoff.
                    self.note_handshake_timeout(node_addr, now);
                    // A peer lost with no advert cached is looked up for the
                    // first time here. At a later failure a fetch has already
                    // come back without one, and the peer is unreachable.
                    if awaits_advert && self.first_failure(&node_addr) {
                        debug!(
                            peer = %self.peer_display_name(&node_addr),
                            "Peer has no address yet, fetching its advert"
                        );
                    } else {
                        warn!(
                            peer = %self.peer_display_name(&node_addr),
                            error = %e,
                            "Retry connection initiation failed"
                        );
                    }
                }
            }
        }
    }

    /// Whether the dial failure just counted for `peer` is its first, with a
    /// retry to follow. A peer with no retry scheduled, or whose failures are
    /// not counted because `node.retry.max_retries` is 0, never has one.
    pub(in crate::node) fn first_failure(&self, peer: &NodeAddr) -> bool {
        let retry = self.peering.reconciler.retry_pending.get(peer);
        retry.is_some_and(|state| state.retry_count == 1)
    }

    /// Make the scheduled retry of `peer` due at `now`: no dial of it is
    /// in flight, and a new advert has arrived. A retry that is due
    /// already, or of a peer that is barred, is left as it is; a peer linked
    /// by then is passed over by the retry slot itself.
    pub(in crate::node) fn expedite_retry(&mut self, peer: &NodeAddr, now: PeeringInstant) {
        if self.gates().barred(peer, Self::settle_now()).is_some() {
            return;
        }
        if let Some(state) = self.peering.reconciler.retry_pending.get_mut(peer)
            && state.retry_after.is_some_and(|at| at > now)
        {
            state.retry_after = Some(now);
        }
    }

    /// The authors whose cached adverts survive a full advert cache: every
    /// configured peer and every peer with an established link.
    ///
    /// Configured npubs are canonicalised through `PeerIdentity`, because the
    /// cache keys adverts by canonical bech32 while configuration keeps the
    /// text as written. A configured entry that does not parse is left out; it
    /// cannot be dialled either.
    fn advert_protection_set(&self) -> HashSet<String> {
        self.config()
            .peers()
            .iter()
            .filter_map(|peer| PeerIdentity::from_npub(&peer.npub).ok())
            .map(|identity| identity.npub())
            .chain(
                self.peers
                    .values()
                    .map(ActivePeer::npub_str)
                    .map(str::to_string),
            )
            .collect()
    }

    /// Push the protected advert authors to the running Nostr engine when
    /// they changed since the last push. Called once per tick, so a dropped
    /// link or a configuration reload takes effect on the next tick.
    pub(in crate::node) fn push_advert_protection(&mut self) {
        let Some(engine) = self.runtime.features.nostr().engine_arc() else {
            return;
        };
        let set = self.advert_protection_set();
        if set != self.peering.advert_protected {
            engine.set_advert_protection(set.clone());
            self.peering.advert_protected = set;
        }
    }

    /// The npubs whose traversal offers the Nostr engine answers when the
    /// policy answers only configured peers: every configured peer that
    /// uses Nostr traversal ([`PeerConfig::uses_nostr`]), each as its
    /// canonical npub, the form the engine derives from a sender's key. A
    /// configured entry that does not parse is left out.
    ///
    /// [`PeerConfig::uses_nostr`]: crate::config::PeerConfig::uses_nostr
    fn offer_peer_set(&self) -> HashSet<String> {
        self.config()
            .peers()
            .iter()
            .filter(|peer| peer.uses_nostr())
            .filter_map(|peer| PeerIdentity::from_npub(&peer.npub).ok())
            .map(|identity| identity.npub())
            .collect()
    }

    /// Push the offer peer set to the running Nostr engine when it changed
    /// since the last push. Called once per tick, and by `update_peers` at
    /// once, so a peer added at run time is answered before the next tick.
    pub(in crate::node) fn push_offer_peers(&mut self) {
        let Some(engine) = self.runtime.features.nostr().engine_arc() else {
            return;
        };
        let set = self.offer_peer_set();
        if set != self.peering.offer_peers {
            engine.set_offer_peers(set.clone());
            self.peering.offer_peers = set;
        }
    }

    /// Give a freshly started Nostr engine the offer peer set, before its
    /// first await, unconditionally for the reason
    /// [`Self::install_advert_protection`] gives. Until it arrives the engine
    /// answers no offer under a gating policy.
    pub(in crate::node) fn install_offer_peers(&mut self, engine: &NostrRendezvous) {
        let set = self.offer_peer_set();
        engine.set_offer_peers(set.clone());
        self.peering.offer_peers = set;
    }

    /// Give a freshly started Nostr engine the protected advert authors.
    /// The start path calls this before its first await, so before relays
    /// can replay adverts on that task; the engine's own loops, already
    /// spawned, could still cache or refuse an advert on another worker
    /// thread in the moment before. Unconditional, unlike the per-tick push:
    /// the peering state outlives a stop and start, so an unchanged set
    /// would otherwise never reach the new engine.
    pub(in crate::node) fn install_advert_protection(&mut self, engine: &NostrRendezvous) {
        let set = self.advert_protection_set();
        engine.set_advert_protection(set.clone());
        self.peering.advert_protected = set;
    }
}
