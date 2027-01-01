//! Peering homeostatic reconciler — sans-IO core.
//!
//! A synchronous `reconcile(inputs) -> Vec<PeeringAction>` decision core over
//! the node's peer set. It owns the *decision* of which peers to dial and how
//! the cross-attempt retry schedule escalates. The async driver performs the
//! actual dial / advert-refetch I/O each [`PeeringAction`] names and reports
//! results back as reflex events
//! ([`PeeringReconciler::on_handshake_timeout`] /
//! [`PeeringReconciler::on_link_dead`]). The reflex wrappers and the retry-dial
//! cadence are in [`super::driver`]; the input builders and the other cadence
//! call sites (the startup connect, the overlay sweep, transport-neighbour and
//! LAN discovery) are in [`crate::node::lifecycle`]. The core reads no clock,
//! performs no I/O, and holds no runtime handles. Time enters only as the
//! `now` input (and, for the overlay layer's advert ages, a wall-clock
//! `wall_ms` input), and the live dataplane maps enter only as an immutable
//! [`Observed`] snapshot, so it is unit-testable with synthetic inputs and
//! can move across a thread boundary unchanged. It mirrors the
//! [`crate::node::lifecycle::supervisor`] template.
//!
//! ## The four reconcile layers
//!
//! [`PeeringReconciler::reconcile`] runs four layers in priority order, each
//! subsuming today's imperative `Node` methods verbatim:
//!
//! 1. **Mandatory floor** — the auto-connect config peers (subsumes
//!    `initiate_peer_connections`) plus the **retry-dial phase** (subsumes
//!    `process_pending_retries`). The floor is not budget-gated at startup;
//!    the retry-dial phase is gated only by [`Budget::admission_ok`], matching
//!    today.
//! 2. **Overlay pool** — Nostr open-discovery, **ceiling-only** enqueue with no
//!    set-point floor (option b; subsumes
//!    `run_open_discovery_sweep`). Enqueues into the durable retry schedule; the
//!    dial happens on a later retry-slot invocation (the two-phase timing,
//!    below).
//! 3. **Opportunistic growth** — transport-neighbor beacons (subsumes
//!    `poll_transport_discovery`, budget and admission, one dial per distinct
//!    path) and LAN mDNS peers (held candidates from `poll_lan_rendezvous`,
//!    budget, admission, the per-peer cap and an in-flight cap on unconfigured
//!    dials).
//! 4. **Ceiling** — not a separate pass; the `node.limits` triple plus the
//!    per-tick and per-peer caps are enforced inline in every layer through the
//!    [`Budget`] the driver builds. "Any limb binds → stop growing".
//!    Ceiling-only posture: never emits [`PeeringAction::Disconnect`].
//!
//! ### Two-phase overlay timing
//!
//! The durable `retry_pending` schedule survives between the reconcile
//! invocations at the two relevant cadence slots. The overlay layer at the
//! nostr-poll slot *enqueues* entries at `retry_after = Some(now)`; the retry-dial
//! phase at the retry slot *dials* those now-due entries. Layer order within a
//! single call runs the retry-dial phase **before** the overlay enqueue, so an
//! overlay enqueue never dials in its own call — reproducing today's
//! insert-then-later-dial exactly.
//!
//! ### Cadence contract (driver responsibility)
//!
//! Each cadence slot behaves correctly only if the driver populates just the
//! input relevant to it: the config-peer floor
//! runs only when `policy.auto_connect_peers` is non-empty (the startup
//! peer-connect seam); the overlay/opportunistic layers run only
//! when their pools are populated. The driver also excludes the node's own
//! identity and the driver-only "candidate fresh enough to skip" /
//! "already connecting on this exact path" predicates when building the pools —
//! those read the live freshness cache / connection table at path granularity,
//! which the pure core does not observe.
//!
//! ## The drain gate
//!
//! The `Gate` derived from the published `NodeState` gates the whole core: a
//! `Suspended` (draining) gate clears the retry schedule and returns no actions,
//! and the reflexes self-suppress, so the drain does not reconnect the peers it
//! just closed. `NotRunning` is the inert startup gate.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use crate::config::{ConnectPolicy, PeerAddress, PeerConfig};
use crate::node::NodeState;
use crate::proto::fmp::backoff_ms;
use crate::time::deadline;
use fips_core::identity::NodeAddr;
use fips_core::identity::PeerIdentity;
use fips_core::transport::{TransportAddr, TransportId};

use super::lan::MAX_LAN_DIALS_IN_FLIGHT;
use super::retry::{PeeringInstant, RetryState};
use super::vet::Provenance;

/// Drain/run gate derived from the supervisor's published [`NodeState`].
/// Not a bare bool: it must also express "not yet running" (the
/// startup gate) distinctly from "draining" (the suspend gate).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gate {
    /// Pre-`Running` (or post-drain terminal): the core is inert.
    NotRunning,
    /// `Running`/`Degraded`/`Faulted`: the core actively reconciles.
    Reconciling,
    /// `Draining`: the drain gate — clear the schedule, suppress reflexes,
    /// desired set is empty.
    Suspended,
}

impl Gate {
    /// Map the published [`NodeState`] to the gate:
    /// `Running`/`Degraded`/`Faulted` → `Reconciling`, since the three differ
    /// only in what an operator is told; `Draining` → `Suspended`;
    /// everything else (`Created`/`Starting`/`Stopping`/`Stopped`/`Failed`) →
    /// `NotRunning`.
    pub(crate) fn from_state(state: NodeState) -> Self {
        match state {
            NodeState::Running | NodeState::Degraded | NodeState::Faulted => Gate::Reconciling,
            NodeState::Draining => Gate::Suspended,
            NodeState::Created
            | NodeState::Starting
            | NodeState::Stopping
            | NodeState::Stopped
            | NodeState::Failed => Gate::NotRunning,
        }
    }
}

/// Admission observations the ceiling needs, built by the driver
/// from the live maps at each cadence point. This is the only place the deleted
/// `available_outbound_slots` / `outbound_handshake_slots` / `outbound_link_slots`
/// arithmetic survives.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Budget {
    /// `outbound_handshake_slots()`: `max_connections == 0 ? MAX
    /// : max_connections - (connections + pending_connects)`.
    pub handshake_slots: usize,
    /// `outbound_link_slots()`: `max_links == 0 ? MAX : max_links - links`.
    pub link_slots: usize,
    /// `available_outbound_slots()` peer limb: `max_peers == 0 ? MAX
    /// : max_peers - peers`.
    pub peer_slots: usize,
    /// `outbound_admission_check()`: `max_peers == 0 || peers < max_peers`.
    pub admission_ok: bool,
    /// `MAX_DISCOVERY_CONNECTS_PER_TICK` (16).
    pub discovery_per_tick: usize,
    /// `MAX_RETRY_CONNECTIONS_PER_TICK` (16).
    pub retry_per_tick: usize,
    /// `MAX_PARALLEL_PATH_CANDIDATES_PER_PEER` (4). Applies to LAN
    /// candidates only: a transport neighbour's key is the remote's
    /// unproven claim, so counting its dials against the claimed node would
    /// let links claiming a node use up that node's genuine path.
    pub per_peer_cap: usize,
}

/// What the reconciler observes of the dataplane maps (it never owns them).
/// A leg's identity may be absent: an XX first-contact leg has none yet.
#[derive(Clone, Debug, Default)]
pub(crate) struct Observed {
    /// `self.peers.len()`.
    // The scalar counts are carried for the ceiling's future set-point use.
    // At the ceiling-only posture the ceiling is enforced through `Budget`
    // (admission arithmetic) and the per-peer cap through `in_flight_by_peer`,
    // so no reconcile layer reads these scalars — they remain unread for now,
    // awaiting a future set-point.
    #[allow(dead_code)]
    // ceiling-only posture: no layer reads the scalar counts (future set-point)
    pub peers: usize,
    /// `self.connection_count()`.
    #[allow(dead_code)]
    // ceiling-only posture: no layer reads the scalar counts (future set-point)
    pub connections: usize,
    /// `self.links.len()`.
    #[allow(dead_code)]
    // ceiling-only posture: no layer reads the scalar counts (future set-point)
    pub links: usize,
    /// `self.pending_connects.len()`.
    #[allow(dead_code)]
    // ceiling-only posture: no layer reads the scalar counts (future set-point)
    pub pending_connects: usize,
    /// The `peers` map keys (fully authenticated peers).
    pub connected: HashSet<NodeAddr>,
    /// Peers with an in-flight handshake leg, leaving out legs dialled on a
    /// transport neighbour's claim.
    pub connecting: HashSet<NodeAddr>,
    /// In-flight legs per peer = connections(expected == addr) +
    /// pending_connects(addr), leaving out claim dials; used by the LAN
    /// layer's per-peer parallel cap. Anonymous None-identity legs never key
    /// this map.
    pub in_flight_by_peer: HashMap<NodeAddr, usize>,
    /// Legs and pending connects per peer dialled on a transport neighbour's
    /// claim. A claim is unproven, so these count against other claims of
    /// the same key only, never against another path to the node.
    pub claims_in_flight_by_peer: HashMap<NodeAddr, usize>,
    /// Unconfigured LAN dials still connecting, held against
    /// [`MAX_LAN_DIALS_IN_FLIGHT`].
    pub lan_in_flight: usize,
}

/// A dialable candidate. Mirrors the discovery tuple exactly
/// (`(TransportId, TransportAddr, Option<PeerIdentity>, bool)`), identity
/// anonymous-capable.
#[derive(Clone, Debug)]
pub(crate) struct Candidate {
    // transport_id / remote_addr carry the dial path for the opportunistic-growth
    // driver (transport-neighbor beacons + LAN mDNS); the mandatory-floor + retry
    // layers dial by identity and treat these as placeholders.
    /// The transport to dial over.
    pub transport_id: TransportId,
    /// The remote address to dial.
    pub remote_addr: TransportAddr,
    /// The peer identity; `None` is an anonymous first-contact leg.
    pub identity: Option<PeerIdentity>,
    /// The trailing bool in the tuple: whether this is an active-refresh dial
    /// against an already-connected peer.
    pub active_refresh: bool,
}

impl Candidate {
    /// Construct a peer-level dial candidate for the mandatory floor / retry
    /// layers.
    ///
    /// Config-peer dials are peer-level: the driver's `initiate_peer_connection`
    /// expands `peer_config.addresses` and selects transports as I/O, so the
    /// `transport_id` / `remote_addr` carried here are driver-reexpanded
    /// placeholders — only `identity` is authoritative for these layers. The
    /// placeholder `remote_addr` mirrors the peer's first configured address for
    /// observability; `transport_id` is a sentinel the driver ignores.
    fn for_peer_dial(identity: PeerIdentity, peer_config: &PeerConfig) -> Self {
        let remote_addr = peer_config
            .addresses
            .first()
            .map(|addr| TransportAddr::from_string(&addr.addr))
            .unwrap_or_else(|| TransportAddr::from_string(""));
        Self {
            transport_id: TransportId::new(0),
            remote_addr,
            identity: Some(identity),
            active_refresh: true,
        }
    }
}

/// One open-discovery candidate: an advert's author, the addresses its
/// endpoints give (in advert order, from priority 120, each seen at the
/// sweep's time), and when the advert was created.
#[derive(Clone, Debug)]
pub(crate) struct OverlayRow {
    pub npub: String,
    pub addresses: Vec<PeerAddress>,
    pub created_at_secs: u64,
}

/// Read-only candidate pools the driver drained this tick. Plain
/// data, no runtime handles.
#[derive(Clone, Debug, Default)]
pub(crate) struct DiscoveryPools {
    /// `bootstrap.cached_open_discovery_candidates(64, &skip)`, one row per
    /// advert with its endpoints mapped to addresses. The configured
    /// authors without an established link, plus a random draw of up to 64
    /// unconfigured authors that are neither linked nor already queued.
    pub overlay: Vec<OverlayRow>,
    /// `transport.discover()` beacons (auto-connect transports), pre-resolved.
    pub transport_neighbors: Vec<Candidate>,
    /// Held mDNS candidates, pre-resolved, configured ones first.
    pub lan: Vec<Candidate>,
    /// The configured nodes among `lan`, which bypass the LAN in-flight cap.
    pub lan_configured: HashSet<NodeAddr>,
    /// `config.peers()` npub set (the overlay configured-vs-open filter).
    pub configured_npubs: HashSet<String>,
    /// npubs with `bootstrap.cooldown_until(npub, now).is_some()`.
    pub overlay_cooldown: HashSet<String>,
    /// `Some` on the one-shot startup sweep: the advert-age filter in seconds.
    pub startup_sweep_max_age_secs: Option<u64>,
}

/// The desired-state policy knobs. Built once per invocation from
/// config.
#[derive(Clone, Debug)]
pub(crate) struct Policy {
    /// `config.peers()` filtered by `is_auto_connect()`.
    pub auto_connect_peers: Vec<PeerConfig>,
    // The limit triple is enforced through `Budget` (the admission arithmetic the
    // driver pre-computes), so the core does not read these directly; they are
    // carried on the policy for completeness and future set-point use.
    /// `node.limits.max_peers`.
    #[allow(dead_code)] // ceiling is enforced via Budget; carried for completeness
    pub max_peers: usize,
    /// `node.limits.max_connections`.
    #[allow(dead_code)] // ceiling is enforced via Budget; carried for completeness
    pub max_connections: usize,
    /// `node.limits.max_links`.
    #[allow(dead_code)] // ceiling is enforced via Budget; carried for completeness
    pub max_links: usize,
    /// `node.retry.base_interval_secs * 1000`.
    pub retry_base_interval_ms: u64,
    /// `node.retry.max_backoff_secs * 1000`.
    pub retry_max_backoff_ms: u64,
    /// `node.retry.max_retries`.
    pub retry_max_retries: u32,
    /// `node.rate_limit.handshake_timeout_secs * 1000`.
    pub handshake_timeout_ms: u64,
    /// `nostr.enabled && policy == Open`.
    pub open_discovery_enabled: bool,
    /// `nostr.open_discovery_max_pending`.
    pub open_discovery_max_pending: usize,
    /// `advert_ttl_secs * 1000 * OPEN_DISCOVERY_RETRY_LIFETIME_MULTIPLIER`.
    // NOTE: there is deliberately NO set-point N knob. The overlay pool is
    // CEILING-ONLY.
    pub open_discovery_expires_ms: u64,
}

/// The action vocabulary. `Connect` carries the
/// anonymous-capable [`Candidate`]; `ScheduleRetry` reports the retry-schedule
/// delta the reconciler owns (for driver observability; the durable mutation is
/// internal).
#[derive(Clone, Debug)]
pub(crate) enum PeeringAction {
    /// Dial this candidate (driver performs the connect / handshake I/O).
    Connect(Candidate),
    /// Shed this peer. Reserved and unused at the ceiling-only posture
    /// (refuse-to-grow, no shed).
    #[allow(dead_code)] // shedding/eviction will emit this
    Disconnect(NodeAddr),
    /// A retry was (re)scheduled for `peer` at `backoff_ms` delay. Observability
    /// only; the durable mutation is on the reconciler's `retry_pending`.
    ScheduleRetry {
        /// The peer whose retry was scheduled.
        #[allow(dead_code)] // observability payload; the durable mutation is internal
        peer: NodeAddr,
        /// The backoff delay applied.
        #[allow(dead_code)] // observability payload; the durable mutation is internal
        backoff_ms: u64,
    },
}

/// Per-sweep observability tally for the overlay-enqueue layer.
///
/// Sans-IO: the core counts each enqueue/skip decision as it makes it and
/// returns the tally as data; the driver performs the actual logging I/O. This
/// restores the operator-facing `"open-discovery sweep complete"` summary (with
/// its per-reason skip breakdown) that was dropped when the sweep moved into the
/// core. `cached` and `skipped_self` are counted driver-side — self is filtered
/// out of the overlay pool before the core ever sees it, and the raw cache size
/// is the driver's to know.
#[derive(Clone, Debug, Default)]
pub(crate) struct OverlaySweepTally {
    /// The enqueue budget was 0, so the layer returned before iterating any
    /// candidate (the old sweep's "enqueue budget is 0, skipping" early return).
    pub budget_zero: bool,
    /// Candidates enqueued for a due-now retry dial.
    pub enqueued: usize,
    /// Skipped: advert older than the startup-sweep max age.
    pub skipped_age: usize,
    /// Skipped: a configured (statically-peered) npub (retry expedited, then skip).
    pub skipped_configured: usize,
    /// Skipped: already an active peer.
    pub skipped_connected: usize,
    /// Skipped: already has a pending retry entry.
    pub skipped_retry_pending: usize,
    /// Skipped: already connecting.
    pub skipped_connecting: usize,
    /// Skipped: no usable endpoints in the advert.
    pub skipped_no_endpoints: usize,
    /// Skipped: npub failed to parse.
    pub skipped_invalid_npub: usize,
    /// Skipped: npub is in overlay cooldown.
    pub skipped_cooldown: usize,
}

/// The sans-IO decision core (mirror of `SupervisorFsm`). Holds the durable
/// cross-attempt retry schedule; time and I/O enter only as inputs.
#[derive(Default)]
pub(crate) struct PeeringReconciler {
    /// Cross-attempt retry schedule (moved off `Node.retry_pending`). The
    /// `retry_count` lives here, not per-connection, so escalating backoff
    /// survives a fresh connection per re-dial. Keyed
    /// by [`NodeAddr`].
    pub(in crate::node) retry_pending: HashMap<NodeAddr, RetryState>,
}

impl PeeringReconciler {
    /// Reconcile the observed peer set toward the desired-state policy, returning
    /// the actions the driver must perform. See the module docs for the four
    /// layers, the two-phase overlay timing, and the cadence contract.
    /// `now` is the retry schedule's clock and `wall_ms` the wall clock the
    /// overlay layer measures advert ages on (see
    /// [`Self::layer_overlay_enqueue`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reconcile(
        &mut self,
        policy: &Policy,
        observed: &Observed,
        budget: &Budget,
        pools: &DiscoveryPools,
        now: PeeringInstant,
        wall_ms: u64,
        gate: Gate,
    ) -> Vec<PeeringAction> {
        // Gate prologue.
        match gate {
            // Startup gate: inert before the substrate is ready.
            Gate::NotRunning => return Vec::new(),
            // Drain gate: clear the schedule and desire nothing.
            Gate::Suspended => {
                self.retry_pending.clear();
                return Vec::new();
            }
            Gate::Reconciling => {}
        }

        let mut actions = Vec::new();
        // Layer 1: mandatory floor. The config floor precedes the retry-dial
        // phase; the retry-dial phase precedes the overlay enqueue so a
        // same-call overlay insert never dials in its own call (two-phase).
        self.layer_config_floor(policy, observed, &mut actions);
        self.layer_retry_dial(policy, observed, budget, now, &mut actions);
        // Layer 2: overlay pool (ceiling-only enqueue). The tally is
        // observability-only and unused on the monolithic path (the per-layer
        // `reconcile_overlay` wrapper is what the open-discovery driver calls).
        self.layer_overlay_enqueue(
            policy,
            observed,
            budget,
            pools,
            now,
            wall_ms,
            &mut actions,
            &mut OverlaySweepTally::default(),
        );
        // Layer 3: opportunistic growth.
        self.layer_opportunistic(observed, budget, pools, &mut actions);
        actions
    }

    /// Per-layer wrapper: run **only** the overlay-enqueue layer.
    ///
    /// The monolithic [`reconcile`] runs the always-on retry-dial phase on every
    /// call, so the driver must NOT call it at the overlay (nostr-poll) cadence
    /// slot — that would re-fire the retry-dial there, dialing the due entries a
    /// second time in the tick and applying the per-tick 16-cap more than once
    /// (today the cap applies exactly once, at the retry slot). This wrapper is
    /// gate-checked and then calls [`Self::layer_overlay_enqueue`] only.
    ///
    /// On `NotRunning` / `Suspended` it returns no actions. It does **not**
    /// clear `retry_pending` on `Suspended` — that clear is owned by the drain
    /// gate (`enter_drain`) and the retry-slot [`reconcile`], not the overlay
    /// slot. The returned [`PeeringAction::ScheduleRetry`] items are
    /// observability only; the durable mutation is the insert the layer performed
    /// into `retry_pending`, dialed at the later retry slot (two-phase).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::node) fn reconcile_overlay(
        &mut self,
        policy: &Policy,
        observed: &Observed,
        budget: &Budget,
        pools: &DiscoveryPools,
        now: PeeringInstant,
        wall_ms: u64,
        gate: Gate,
    ) -> (Vec<PeeringAction>, OverlaySweepTally) {
        match gate {
            Gate::NotRunning | Gate::Suspended => {
                return (Vec::new(), OverlaySweepTally::default());
            }
            Gate::Reconciling => {}
        }
        let mut actions = Vec::new();
        let mut tally = OverlaySweepTally::default();
        self.layer_overlay_enqueue(
            policy,
            observed,
            budget,
            pools,
            now,
            wall_ms,
            &mut actions,
            &mut tally,
        );
        (actions, tally)
    }

    /// Per-layer wrapper: run **only** the opportunistic-growth layer.
    ///
    /// The monolithic [`reconcile`] runs the always-on retry-dial phase on every
    /// call, so the driver must NOT call it at the opportunistic (transport
    /// discovery / LAN rendezvous) cadence slots — that would re-fire the
    /// retry-dial there, dialing the due entries a second time in the tick and
    /// applying the per-tick 16-cap more than once (today the cap applies exactly
    /// once, at the retry slot). This wrapper is gate-checked and then calls
    /// [`Self::layer_opportunistic`] only, emitting `Connect` directly for the
    /// driver to dial.
    ///
    /// On `NotRunning` / `Suspended` it returns no actions. It does **not** clear
    /// `retry_pending` on `Suspended` — that clear is owned by the drain gate
    /// (`enter_drain`) and the retry-slot [`reconcile`], not the opportunistic
    /// slot. `policy` and `now` are accepted for wrapper-family
    /// uniformity with [`reconcile`] / [`reconcile_overlay`]; the ceiling-only
    /// opportunistic layer reads neither (it grows only against the live
    /// [`Budget`] / [`Observed`], with no time- or config-derived input).
    pub(in crate::node) fn reconcile_opportunistic(
        &mut self,
        _policy: &Policy,
        observed: &Observed,
        budget: &Budget,
        pools: &DiscoveryPools,
        _now: PeeringInstant,
        gate: Gate,
    ) -> Vec<PeeringAction> {
        match gate {
            Gate::NotRunning | Gate::Suspended => return Vec::new(),
            Gate::Reconciling => {}
        }
        let mut actions = Vec::new();
        self.layer_opportunistic(observed, budget, pools, &mut actions);
        actions
    }

    /// Layer 1a — config bring-up floor (subsumes `initiate_peer_connections`).
    ///
    /// Emits a `Connect` for every auto-connect peer not already connected or
    /// connecting. Not budget-gated (the startup floor is mandatory); the driver
    /// populates `policy.auto_connect_peers` only at the startup peer-connect
    /// seam so this does not re-fire every tick.
    fn layer_config_floor(
        &self,
        policy: &Policy,
        observed: &Observed,
        actions: &mut Vec<PeeringAction>,
    ) {
        for peer_config in &policy.auto_connect_peers {
            let Ok(identity) = PeerIdentity::from_npub(&peer_config.npub) else {
                continue;
            };
            let addr = *identity.node_addr();
            if observed.connected.contains(&addr) || observed.connecting.contains(&addr) {
                continue;
            }
            actions.push(PeeringAction::Connect(Candidate::for_peer_dial(
                identity,
                peer_config,
            )));
        }
    }

    /// Layer 1b — retry-dial phase (subsumes `process_pending_retries`).
    ///
    /// Drops expired entries, refuses to grow when admission binds, then dials
    /// the first `retry_per_tick` due entries. Gated only by
    /// [`Budget::admission_ok`], matching today's `process_pending_retries`
    /// (which checks neither handshake nor link slots here).
    fn layer_retry_dial(
        &mut self,
        policy: &Policy,
        observed: &Observed,
        budget: &Budget,
        now: PeeringInstant,
        actions: &mut Vec<PeeringAction>,
    ) {
        if self.retry_pending.is_empty() {
            return;
        }

        // Drop expired entries.
        let expired: Vec<NodeAddr> = self
            .retry_pending
            .iter()
            .filter_map(|(addr, state)| {
                state
                    .expires_at
                    .filter(|expires_at| now >= *expires_at)
                    .map(|_| *addr)
            })
            .collect();
        for addr in expired {
            self.retry_pending.remove(&addr);
        }
        if self.retry_pending.is_empty() {
            return;
        }

        // At capacity → no growth.
        if !budget.admission_ok {
            return;
        }

        // Due entries, in HashMap iteration order (do not sort — preserves
        // today's order), capped at retry_per_tick.
        let due: Vec<NodeAddr> = self
            .retry_pending
            .iter()
            .filter(|(_, state)| state.retry_after.is_none_or(|at| now >= at))
            .map(|(addr, _)| *addr)
            .collect();

        for addr in due.into_iter().take(budget.retry_per_tick) {
            // Peer may have connected inbound while we waited.
            if observed.connected.contains(&addr) {
                self.retry_pending.remove(&addr);
                continue;
            }
            let Some(state) = self.retry_pending.get(&addr) else {
                continue;
            };
            let Ok(identity) = PeerIdentity::from_npub(&state.peer_config.npub) else {
                continue;
            };
            let candidate = Candidate::for_peer_dial(identity, &state.peer_config);
            actions.push(PeeringAction::Connect(candidate));
            // Suppress re-fire until the handshake window closes.
            if let Some(state) = self.retry_pending.get_mut(&addr) {
                state.retry_after = Some(deadline(
                    now,
                    Duration::from_millis(policy.handshake_timeout_ms),
                ));
            }
        }
    }

    /// Layer 2 — overlay pool enqueue (subsumes `run_open_discovery_sweep`).
    ///
    /// Ceiling-only: the sole bound is the enqueue budget (pending cap ∧
    /// available outbound slots). No `>= N` set-point floor. Enqueues due-now
    /// retry entries; the dial happens on a later
    /// retry-slot invocation (two-phase).
    ///
    /// `now` places the entries on the retry schedule. `wall_ms` is Unix time
    /// in milliseconds, for what is measured against the adverts' own
    /// wall-clock stamps: the startup-sweep age filter and each address's
    /// `seen_at_ms`.
    #[allow(clippy::too_many_arguments)]
    fn layer_overlay_enqueue(
        &mut self,
        policy: &Policy,
        observed: &Observed,
        budget: &Budget,
        pools: &DiscoveryPools,
        now: PeeringInstant,
        wall_ms: u64,
        actions: &mut Vec<PeeringAction>,
        tally: &mut OverlaySweepTally,
    ) {
        if !policy.open_discovery_enabled {
            return;
        }
        let now_secs = wall_ms / 1000;

        // open_discovery_enqueue_budget: cap_remaining ∧ available_outbound_slots
        // (== handshake_slots ∧ peer_slots). Note this is min(cap, handshake,
        // peer) — the real helper uses available_outbound_slots, NOT peer_slots
        // alone.
        let current_open_discovery_pending = self
            .retry_pending
            .values()
            .filter(|state| !pools.configured_npubs.contains(&state.peer_config.npub))
            .count();
        let cap_remaining = policy
            .open_discovery_max_pending
            .saturating_sub(current_open_discovery_pending);
        let available_outbound = budget.handshake_slots.min(budget.peer_slots);
        let mut enqueue_budget = cap_remaining.min(available_outbound);
        if enqueue_budget == 0 {
            tally.budget_zero = true;
            return;
        }

        for OverlayRow {
            npub,
            addresses,
            created_at_secs,
        } in &pools.overlay
        {
            if enqueue_budget == 0 {
                break;
            }

            // Startup-sweep age filter.
            if let Some(max_age) = pools.startup_sweep_max_age_secs
                && now_secs.saturating_sub(*created_at_secs) > max_age
            {
                tally.skipped_age = tally.skipped_age.saturating_add(1);
                continue;
            }

            // Configured peer: expedite an existing pending retry, then skip.
            if pools.configured_npubs.contains(npub) {
                if let Ok(peer_identity) = PeerIdentity::from_npub(npub) {
                    let addr = *peer_identity.node_addr();
                    if !observed.connected.contains(&addr)
                        && !observed.connecting.contains(&addr)
                        && let Some(state) = self.retry_pending.get_mut(&addr)
                        && state.retry_after.is_some_and(|at| at > now)
                    {
                        state.retry_after = Some(now);
                    }
                }
                tally.skipped_configured = tally.skipped_configured.saturating_add(1);
                continue;
            }

            let Ok(peer_identity) = PeerIdentity::from_npub(npub) else {
                tally.skipped_invalid_npub = tally.skipped_invalid_npub.saturating_add(1);
                continue; // skipped_invalid_npub
            };
            let addr = *peer_identity.node_addr();
            // Self is excluded by the driver when building the pool (the core has
            // no self identity input); the driver tallies `skipped_self`.
            if observed.connected.contains(&addr) {
                tally.skipped_connected = tally.skipped_connected.saturating_add(1);
                continue; // skipped_connected
            }
            if self.retry_pending.contains_key(&addr) {
                tally.skipped_retry_pending = tally.skipped_retry_pending.saturating_add(1);
                continue; // skipped_retry_pending
            }
            if pools.overlay_cooldown.contains(npub) {
                tally.skipped_cooldown = tally.skipped_cooldown.saturating_add(1);
                continue; // skipped_cooldown
            }
            if observed.connecting.contains(&addr) {
                tally.skipped_connecting = tally.skipped_connecting.saturating_add(1);
                continue; // skipped_connecting
            }

            // The address list the advert endpoints gave.
            let addresses = addresses.clone();
            if addresses.is_empty() {
                tally.skipped_no_endpoints = tally.skipped_no_endpoints.saturating_add(1);
                continue; // skipped_no_endpoints
            }

            // Enqueue, immediately due.
            let mut state = RetryState::new(PeerConfig {
                npub: npub.clone(),
                alias: None,
                addresses,
                connect_policy: ConnectPolicy::AutoConnect,
                auto_reconnect: true,
                via_nostr: false,
            });
            state.reconnect = false;
            state.source = Provenance::OpenAdvert;
            state.retry_after = Some(now);
            state.expires_at = Some(deadline(
                now,
                Duration::from_millis(policy.open_discovery_expires_ms),
            ));
            self.retry_pending.insert(addr, state);
            actions.push(PeeringAction::ScheduleRetry {
                peer: addr,
                backoff_ms: 0,
            });
            enqueue_budget = enqueue_budget.saturating_sub(1);
            tally.enqueued = tally.enqueued.saturating_add(1);
        }
    }

    /// Layer 3 — opportunistic growth (transport neighbors + LAN).
    ///
    /// Transport-neighbor growth (subsumes `poll_transport_discovery`) uses the
    /// discovery connect budget and needs admission for a new peer; it dials
    /// each distinct path once per call. A claim is unproven until the
    /// handshake, so claims of a node are not counted against each other
    /// while admission is open; once admission closes, claims of a connected
    /// peer are held to `per_peer_cap` in flight per claimed key, so they
    /// cannot fill the handshake slots a dropped peer's redial needs. LAN growth
    /// (from the held mDNS candidates) continues from the same budget, needs
    /// admission for a new peer, and keeps unconfigured LAN handshakes in
    /// flight to at most `MAX_LAN_DIALS_IN_FLIGHT`. The driver pre-filters
    /// self, "fresh enough to skip", and "already connecting on this exact
    /// path" when building the pools. The two drivers call this layer
    /// separately, so each gets the per-tick discovery budget.
    fn layer_opportunistic(
        &self,
        observed: &Observed,
        budget: &Budget,
        pools: &DiscoveryPools,
        actions: &mut Vec<PeeringAction>,
    ) {
        // Transport neighbors: discovery_connect_budget ∧ admission, one dial
        // per distinct path.
        let mut connect_budget = budget
            .handshake_slots
            .min(budget.link_slots)
            .min(budget.discovery_per_tick);
        let mut queued_paths: HashSet<(TransportId, &TransportAddr, NodeAddr)> = HashSet::new();
        let mut queued_claims: HashMap<NodeAddr, usize> = HashMap::new();

        for cand in &pools.transport_neighbors {
            let Some(identity) = cand.identity else {
                // Anonymous first-contact leg: it has no NodeAddr to key
                // admission, the per-peer cap or the per-path dedupe below,
                // and it consumes no connect_budget. The driver already
                // applied its gates (the link index dedup, and the dial gate
                // of a capable linked peer holding the beacon's pair as a
                // proven path or one still Probing) when building the pool,
                // so emit unconditionally.
                // Named legs follow the per-path rule after it.
                actions.push(PeeringAction::Connect(cand.clone()));
                continue;
            };
            // `continue`, not `break`: an anonymous leg later in the pool is
            // still dialled once the named legs have spent the budget.
            if connect_budget == 0 {
                continue;
            }
            let addr = *identity.node_addr();
            let connected = observed.connected.contains(&addr);
            if !connected && !budget.admission_ok {
                continue;
            }
            // At the peer limit only claims of a connected peer get through,
            // and nothing else bounds them per key: hold them to the per-peer
            // cap, counting claims already in flight and those queued here.
            let capped = connected && !budget.admission_ok;
            if capped {
                let in_flight = observed
                    .claims_in_flight_by_peer
                    .get(&addr)
                    .copied()
                    .unwrap_or(0);
                let queued = queued_claims.get(&addr).copied().unwrap_or(0);
                if in_flight + queued >= budget.per_peer_cap {
                    continue;
                }
            }
            if !queued_paths.insert((cand.transport_id, &cand.remote_addr, addr)) {
                continue;
            }
            if capped {
                *queued_claims.entry(addr).or_default() += 1;
            }
            let mut emit = cand.clone();
            emit.active_refresh = connected;
            actions.push(PeeringAction::Connect(emit));
            connect_budget = connect_budget.saturating_sub(1);
        }

        // LAN: anyone on the link can advertise, so LAN growth draws on the
        // same discovery budget, needs admission for a new peer, dials each
        // node once per call, and keeps unconfigured dials in flight to at
        // most MAX_LAN_DIALS_IN_FLIGHT. Configured peers bypass that cap but
        // not the budget.
        let mut queued: HashSet<NodeAddr> = HashSet::new();
        let mut lan_in_flight = observed.lan_in_flight;
        for cand in &pools.lan {
            let Some(identity) = cand.identity else {
                continue;
            };
            let addr = *identity.node_addr();
            if observed.connected.contains(&addr)
                || observed.connecting.contains(&addr)
                || queued.contains(&addr)
            {
                continue;
            }
            if connect_budget == 0 {
                break;
            }
            if self.path_candidate_budget(&addr, observed, budget) == 0 {
                continue;
            }
            let configured = pools.lan_configured.contains(&addr);
            if !configured && lan_in_flight >= MAX_LAN_DIALS_IN_FLIGHT {
                continue;
            }
            actions.push(PeeringAction::Connect(cand.clone()));
            queued.insert(addr);
            connect_budget = connect_budget.saturating_sub(1);
            if !configured {
                lan_in_flight += 1;
            }
        }
    }

    /// The per-peer parallel-attempt budget for LAN candidates (subsumes
    /// `path_candidate_attempt_budget`): zero when the peer is new and admission
    /// binds, else `min(handshake_slots, link_slots, per_peer_cap - in_flight)`.
    fn path_candidate_budget(
        &self,
        addr: &NodeAddr,
        observed: &Observed,
        budget: &Budget,
    ) -> usize {
        if !observed.connected.contains(addr) && !budget.admission_ok {
            return 0;
        }
        let in_flight = observed.in_flight_by_peer.get(addr).copied().unwrap_or(0);
        budget
            .handshake_slots
            .min(budget.link_slots)
            .min(budget.per_peer_cap.saturating_sub(in_flight))
    }

    /// Reflex: an outbound handshake timed out. A peer with a retry entry has
    /// its `retry_count` bumped and its next attempt scheduled after the
    /// backoff; an entry that is not a reconnect is dropped once the count
    /// passes `retry_max_retries`. The first failure of an auto-connect peer
    /// starts an entry at a count of 1, a reconnect entry when the peer keeps
    /// `auto_reconnect`. No-op when the gate is `Suspended` (drain trap) or
    /// `retry_max_retries` is 0.
    ///
    /// The reflex takes no [`Observed`] (its signature is
    /// `(addr, now, policy, gate)`), so it cannot see whether the peer is
    /// already connected. The driver drops the event for a connected peer
    /// before it calls the reflex, in `Node::note_dial_failure`, which both
    /// `Node::note_handshake_timeout` and `Node::note_leg_timeout` go through.
    ///
    /// Each call counts one failed dial round. The driver calls it once per
    /// round, when the last leg toward the peer has failed, not once per leg.
    pub(crate) fn on_handshake_timeout(
        &mut self,
        addr: NodeAddr,
        now: PeeringInstant,
        policy: &Policy,
        gate: Gate,
    ) -> Vec<PeeringAction> {
        if gate == Gate::Suspended {
            return Vec::new();
        }
        let max_retries = policy.retry_max_retries;
        if max_retries == 0 {
            return Vec::new();
        }
        let base = policy.retry_base_interval_ms;
        let cap = policy.retry_max_backoff_ms;

        if let Some(state) = self.retry_pending.get_mut(&addr) {
            state.retry_count += 1;
            if !state.reconnect && state.retry_count > max_retries {
                self.retry_pending.remove(&addr);
                return Vec::new();
            }
            let delay = backoff_ms(state.retry_count, base, cap);
            state.retry_after = Some(deadline(now, Duration::from_millis(delay)));
            return vec![PeeringAction::ScheduleRetry {
                peer: addr,
                backoff_ms: delay,
            }];
        }

        // First failure — find the matching config peer.
        let Some(peer_config) = policy
            .auto_connect_peers
            .iter()
            .find(|pc| {
                PeerIdentity::from_npub(&pc.npub)
                    .map(|id| *id.node_addr() == addr)
                    .unwrap_or(false)
            })
            .cloned()
        else {
            return Vec::new();
        };
        // A peer that keeps auto_reconnect (the default) retries without limit
        // from its first failure; one that opted out is held to max_retries,
        // so a peer that never connects is given up.
        let reconnect = peer_config.auto_reconnect;
        let mut state = RetryState::new(peer_config);
        state.retry_count = 1;
        state.reconnect = reconnect;
        let delay = backoff_ms(state.retry_count, base, cap);
        state.retry_after = Some(deadline(now, Duration::from_millis(delay)));
        self.retry_pending.insert(addr, state);
        vec![PeeringAction::ScheduleRetry {
            peer: addr,
            backoff_ms: delay,
        }]
    }

    /// Reflex: a link went dead. For an auto-connect peer with
    /// `auto_reconnect` set, an existing retry entry is marked a reconnect and
    /// has its `retry_count` bumped, so backoff accumulated across repeated
    /// link-dead events is kept; otherwise a reconnect entry starts at a count
    /// of 0. Either way the next attempt is scheduled after the backoff. No-op
    /// when the gate is `Suspended` (drain trap).
    pub(crate) fn on_link_dead(
        &mut self,
        addr: NodeAddr,
        now: PeeringInstant,
        policy: &Policy,
        gate: Gate,
    ) -> Vec<PeeringAction> {
        if gate == Gate::Suspended {
            return Vec::new();
        }
        let Some(peer_config) = policy
            .auto_connect_peers
            .iter()
            .find(|pc| {
                PeerIdentity::from_npub(&pc.npub)
                    .map(|id| *id.node_addr() == addr)
                    .unwrap_or(false)
            })
            .cloned()
        else {
            return Vec::new();
        };
        if !peer_config.auto_reconnect {
            return Vec::new();
        }
        let base = policy.retry_base_interval_ms;
        let cap = policy.retry_max_backoff_ms;

        if let Some(state) = self.retry_pending.get_mut(&addr) {
            state.reconnect = true;
            state.retry_count += 1;
            let delay = backoff_ms(state.retry_count, base, cap);
            state.retry_after = Some(deadline(now, Duration::from_millis(delay)));
            return vec![PeeringAction::ScheduleRetry {
                peer: addr,
                backoff_ms: delay,
            }];
        }

        let mut state = RetryState::new(peer_config);
        state.reconnect = true;
        let delay = backoff_ms(state.retry_count, base, cap);
        state.retry_after = Some(deadline(now, Duration::from_millis(delay)));
        self.retry_pending.insert(addr, state);
        vec![PeeringAction::ScheduleRetry {
            peer: addr,
            backoff_ms: delay,
        }]
    }

    /// Number of scheduled retries (for the driver's bookkeeping and tests).
    #[cfg(test)]
    pub(crate) fn retry_pending_len(&self) -> usize {
        self.retry_pending.len()
    }

    /// Whether a retry is scheduled for `addr` (tests).
    #[cfg(test)]
    pub(crate) fn retry_state(&self, addr: &NodeAddr) -> Option<&RetryState> {
        self.retry_pending.get(addr)
    }
}

/// Owner of the peering-homeostasis state that left `Node`, plus the sans-IO
/// reconciler (mirror of `Supervisor`). Pure relocation: the driver reaches each
/// field via `self.peering.*`.
pub(crate) struct Peering {
    /// Sans-IO decision core (owns the retry schedule).
    pub(in crate::node) reconciler: PeeringReconciler,
    /// Links awaiting transport-level connect before handshake (moved off
    /// `Node.pending_connects`). This is driver I/O-completion state, not a
    /// decision, so it lives on the owner, not the pure core.
    pub(in crate::node) pending_connects: Vec<crate::node::PendingConnect>,
    /// The protected advert authors last pushed to the Nostr engine, so the
    /// per-tick push sends only changes.
    pub(in crate::node) advert_protected: HashSet<String>,
    /// The offer peer set last pushed to the Nostr engine, so the per-tick
    /// push sends only changes.
    pub(in crate::node) offer_peers: HashSet<String>,
    /// The `via_nostr` peers dialled with `node.retry.max_retries` at 0,
    /// which no retry follows, that have neither linked nor had a new advert
    /// since. The advert is dialled when it arrives. A peer leaves when it
    /// links, so one disconnected afterwards is not dialled again.
    pub(in crate::node) sole_dials: HashSet<NodeAddr>,
    /// Held LAN discovery candidates awaiting a dial.
    pub(in crate::node) lan: super::lan::PendingLan,
}

impl Peering {
    /// A fresh owner with an empty reconciler and no pending connects.
    pub(crate) fn new() -> Self {
        Self {
            reconciler: PeeringReconciler::default(),
            pending_connects: Vec::new(),
            advert_protected: HashSet::new(),
            offer_peers: HashSet::new(),
            sole_dials: HashSet::new(),
            lan: super::lan::PendingLan::default(),
        }
    }
}

#[cfg(test)]
#[path = "tests/reconcile.rs"]
mod claim_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::node::peering::retry::peering_at;

    const BASE_MS: u64 = 1_000;
    const CAP_MS: u64 = 60_000;
    const HS_TIMEOUT_MS: u64 = 5_000;

    /// A distinct random peer: its resolved identity, node address, and npub.
    fn mk_peer() -> (PeerIdentity, NodeAddr, String) {
        let identity = Identity::generate();
        let peer = PeerIdentity::from_pubkey(identity.pubkey());
        let addr = *peer.node_addr();
        let npub = peer.npub();
        (peer, addr, npub)
    }

    fn auto_peer(npub: &str) -> PeerConfig {
        PeerConfig {
            npub: npub.to_string(),
            alias: None,
            addresses: vec![PeerAddress::new("udp", "203.0.113.1:2121")],
            connect_policy: ConnectPolicy::AutoConnect,
            auto_reconnect: true,
            via_nostr: false,
        }
    }

    fn base_policy() -> Policy {
        Policy {
            auto_connect_peers: Vec::new(),
            max_peers: 0,
            max_connections: 0,
            max_links: 0,
            retry_base_interval_ms: BASE_MS,
            retry_max_backoff_ms: CAP_MS,
            retry_max_retries: 5,
            handshake_timeout_ms: HS_TIMEOUT_MS,
            open_discovery_enabled: false,
            open_discovery_max_pending: 32,
            open_discovery_expires_ms: 600_000,
        }
    }

    fn ample_budget() -> Budget {
        Budget {
            handshake_slots: 1_000,
            link_slots: 1_000,
            peer_slots: 1_000,
            admission_ok: true,
            discovery_per_tick: 16,
            retry_per_tick: 16,
            per_peer_cap: 4,
        }
    }

    fn count_connects(actions: &[PeeringAction]) -> usize {
        actions
            .iter()
            .filter(|a| matches!(a, PeeringAction::Connect(_)))
            .count()
    }

    // ---- Canonical test 1 --------------------------------------------------

    #[test]
    fn observed_3_desired_5_emits_two_connects() {
        let peers: Vec<_> = (0..5).map(|_| mk_peer()).collect();
        let mut policy = base_policy();
        policy.auto_connect_peers = peers.iter().map(|(_, _, npub)| auto_peer(npub)).collect();

        let mut observed = Observed::default();
        // First three are already connected.
        for (_, addr, _) in &peers[..3] {
            observed.connected.insert(*addr);
        }

        let mut r = PeeringReconciler::default();
        let actions = r.reconcile(
            &policy,
            &observed,
            &ample_budget(),
            &DiscoveryPools::default(),
            peering_at(10_000),
            10_000,
            Gate::Reconciling,
        );

        assert_eq!(count_connects(&actions), 2);
        // The two Connects are exactly the two unconnected peers.
        let connected_addrs: HashSet<NodeAddr> = actions
            .iter()
            .filter_map(|a| match a {
                PeeringAction::Connect(c) => Some(*c.identity.unwrap().node_addr()),
                _ => None,
            })
            .collect();
        let expected: HashSet<NodeAddr> = peers[3..].iter().map(|(_, addr, _)| *addr).collect();
        assert_eq!(connected_addrs, expected);
    }

    // ---- Canonical test 2 --------------------------------------------------

    #[test]
    fn at_cap_any_limit_binds_no_growth() {
        // Each limb is tested against the layers it actually gates in today's
        // code: admission gates retry + overlay + opportunistic; handshake gates
        // overlay + opportunistic; link gates opportunistic.
        let (_, retry_addr, retry_npub) = mk_peer();
        let (_, overlay_addr, overlay_npub) = mk_peer();
        let (_, neigh_id, _neigh_addr, _) = {
            let (id, addr, npub) = mk_peer();
            (id, id, addr, npub)
        };
        let _ = overlay_addr;

        // auto_connect_peers stays empty: these reconcile calls model non-startup
        // cadence slots, where the config floor does not run.
        let mut policy = base_policy();
        policy.open_discovery_enabled = true;

        // Seed a due retry, an overlay candidate, and a transport neighbor.
        let seed = |r: &mut PeeringReconciler| {
            let mut st = RetryState::new(auto_peer(&retry_npub));
            st.retry_after = None;
            r.insert_retry_for_test(retry_addr, st);
        };
        let pools = || DiscoveryPools {
            overlay: vec![OverlayRow {
                npub: overlay_npub.clone(),
                addresses: vec![
                    PeerAddress::with_priority("udp", "203.0.113.9:2121", 120).with_seen_at_ms(0),
                ],
                created_at_secs: 0,
            }],
            transport_neighbors: vec![Candidate {
                transport_id: TransportId::new(1),
                remote_addr: TransportAddr::from_string("203.0.113.5:2121"),
                identity: Some(neigh_id),
                active_refresh: false,
            }],
            ..DiscoveryPools::default()
        };

        // (a) admission binds (peer_slots == 0, admission_ok == false).
        {
            let mut r = PeeringReconciler::default();
            seed(&mut r);
            let mut b = ample_budget();
            b.peer_slots = 0;
            b.admission_ok = false;
            let actions = r.reconcile(
                &policy,
                &Observed::default(),
                &b,
                &pools(),
                peering_at(10_000),
                10_000,
                Gate::Reconciling,
            );
            assert_eq!(
                count_connects(&actions),
                0,
                "admission bind must refuse all growth"
            );
            assert!(
                !actions
                    .iter()
                    .any(|a| matches!(a, PeeringAction::ScheduleRetry { .. })),
                "admission bind must not enqueue overlay"
            );
        }

        // (b) handshake_slots == 0 → overlay + opportunistic refuse.
        {
            let mut r = PeeringReconciler::default();
            let mut b = ample_budget();
            b.handshake_slots = 0;
            let actions = r.reconcile(
                &policy,
                &Observed::default(),
                &b,
                &pools(),
                peering_at(10_000),
                10_000,
                Gate::Reconciling,
            );
            assert!(
                !actions
                    .iter()
                    .any(|a| matches!(a, PeeringAction::ScheduleRetry { .. })),
                "handshake bind must not enqueue overlay"
            );
            assert_eq!(
                count_connects(&actions),
                0,
                "handshake bind must refuse opportunistic"
            );
        }

        // (c) link_slots == 0 → opportunistic refuses.
        {
            let mut r = PeeringReconciler::default();
            let mut b = ample_budget();
            b.link_slots = 0;
            let neigh_only = DiscoveryPools {
                transport_neighbors: pools().transport_neighbors,
                ..DiscoveryPools::default()
            };
            let actions = r.reconcile(
                &policy,
                &Observed::default(),
                &b,
                &neigh_only,
                peering_at(10_000),
                10_000,
                Gate::Reconciling,
            );
            assert_eq!(
                count_connects(&actions),
                0,
                "link bind must refuse opportunistic"
            );
        }
    }

    // ---- Canonical test 3 --------------------------------------------------

    #[test]
    fn auto_connect_down_schedules_reconnect() {
        let (_, addr, npub) = mk_peer();
        let mut policy = base_policy();
        policy.auto_connect_peers = vec![auto_peer(&npub)];

        let mut r = PeeringReconciler::default();
        // First link-dead: fresh entry, retry_count stays 0, delay = backoff(0).
        let out = r.on_link_dead(addr, peering_at(1_000), &policy, Gate::Reconciling);
        assert!(matches!(
            out.as_slice(),
            [PeeringAction::ScheduleRetry { .. }]
        ));
        let st = r.retry_state(&addr).expect("entry scheduled");
        assert_eq!(st.retry_count, 0);
        assert_eq!(
            st.retry_after,
            Some(peering_at(1_000 + backoff_ms(0, BASE_MS, CAP_MS)))
        );

        // A later retry-slot reconcile (now past retry_after) dials once. The
        // retry-slot policy has an empty config floor (cadence contract),
        // so the single Connect comes only from the retry-dial phase.
        let now_ms = 1_000 + backoff_ms(0, BASE_MS, CAP_MS);
        let now = peering_at(now_ms);
        let tick_policy = base_policy();
        let actions = r.reconcile(
            &tick_policy,
            &Observed::default(),
            &ample_budget(),
            &DiscoveryPools::default(),
            now,
            now_ms,
            Gate::Reconciling,
        );
        assert_eq!(count_connects(&actions), 1);

        // Escalation: a second link-dead bumps retry_count (does NOT reset to
        // base) and lengthens the backoff.
        r.on_link_dead(addr, now, &policy, Gate::Reconciling);
        let st = r.retry_state(&addr).expect("entry still scheduled");
        assert_eq!(st.retry_count, 1, "retry_count escalates, not reset");
        assert_eq!(
            st.retry_after,
            Some(peering_at(now_ms + backoff_ms(1, BASE_MS, CAP_MS)))
        );
        assert!(backoff_ms(1, BASE_MS, CAP_MS) > backoff_ms(0, BASE_MS, CAP_MS));
    }

    // ---- Canonical test 4 --------------------------------------------------

    #[test]
    fn draining_gate_empties_and_suppresses() {
        let (_, addr, npub) = mk_peer();
        let mut policy = base_policy();
        policy.auto_connect_peers = vec![auto_peer(&npub)];

        let mut r = PeeringReconciler::default();
        // Seed a retry entry.
        r.on_link_dead(addr, peering_at(1_000), &policy, Gate::Reconciling);
        assert_eq!(r.retry_pending_len(), 1);

        // Draining reconcile returns nothing AND clears the schedule.
        let actions = r.reconcile(
            &policy,
            &Observed::default(),
            &ample_budget(),
            &DiscoveryPools::default(),
            peering_at(2_000),
            2_000,
            Gate::Suspended,
        );
        assert!(actions.is_empty());
        assert_eq!(r.retry_pending_len(), 0, "drain clears the schedule");

        // Reflex is suppressed while draining.
        let out = r.on_link_dead(addr, peering_at(3_000), &policy, Gate::Suspended);
        assert!(out.is_empty());
        assert_eq!(r.retry_pending_len(), 0, "drain suppresses the reflex");
        let out2 = r.on_handshake_timeout(addr, peering_at(3_000), &policy, Gate::Suspended);
        assert!(out2.is_empty());
        assert_eq!(r.retry_pending_len(), 0);
    }

    // ---- Canonical test 5 --------------------------------------------------

    #[test]
    fn startup_gate_no_connect_before_running() {
        let peers: Vec<_> = (0..3).map(|_| mk_peer()).collect();
        let mut policy = base_policy();
        policy.auto_connect_peers = peers.iter().map(|(_, _, npub)| auto_peer(npub)).collect();

        let mut r = PeeringReconciler::default();
        let actions = r.reconcile(
            &policy,
            &Observed::default(),
            &ample_budget(),
            &DiscoveryPools::default(),
            peering_at(10_000),
            10_000,
            Gate::NotRunning,
        );
        assert!(actions.is_empty(), "no dial before Running");
    }

    // ---- Parity: two-phase overlay enqueue → later dial --------------------

    #[test]
    fn overlay_two_phase_enqueue_then_dial() {
        let (_, addr, npub) = mk_peer();
        let mut policy = base_policy();
        policy.open_discovery_enabled = true;

        let pools = DiscoveryPools {
            overlay: vec![OverlayRow {
                npub: npub.clone(),
                addresses: vec![
                    PeerAddress::with_priority("udp", "203.0.113.7:2121", 120).with_seen_at_ms(0),
                ],
                created_at_secs: 0,
            }],
            ..DiscoveryPools::default()
        };

        let mut r = PeeringReconciler::default();
        // Phase 1 (nostr slot): overlay populated → enqueue only, no dial.
        let phase1 = r.reconcile(
            &policy,
            &Observed::default(),
            &ample_budget(),
            &pools,
            peering_at(10_000),
            10_000,
            Gate::Reconciling,
        );
        assert_eq!(
            count_connects(&phase1),
            0,
            "phase 1 enqueues, does not dial"
        );
        assert!(
            phase1
                .iter()
                .any(|a| matches!(a, PeeringAction::ScheduleRetry { peer, backoff_ms: 0 } if *peer == addr)),
            "phase 1 enqueues the overlay peer at 0 backoff"
        );
        assert!(r.retry_state(&addr).is_some());
        assert_eq!(
            r.retry_state(&addr).unwrap().retry_after,
            Some(peering_at(10_000))
        );

        // Phase 2 (retry slot): overlay empty → the now-due entry dials.
        let phase2 = r.reconcile(
            &policy,
            &Observed::default(),
            &ample_budget(),
            &DiscoveryPools::default(),
            peering_at(10_000),
            10_000,
            Gate::Reconciling,
        );
        assert_eq!(
            count_connects(&phase2),
            1,
            "phase 2 dials the enqueued entry"
        );
    }

    // ---- Parity: anonymous first-contact legs bypass budget + per-peer cap -

    #[test]
    fn anonymous_transport_neighbors_emit_unconditionally() {
        // Anonymous (None-identity) first-contact beacons are dialed even
        // when the named-leg connect budget is fully exhausted: the gates that
        // apply to them are the driver's, applied when it builds the pool, and
        // the core neither charges them to connect_budget nor applies the
        // per-peer cap to them.
        let anon = |i: u8| Candidate {
            transport_id: TransportId::new(1),
            remote_addr: TransportAddr::from_string(&format!("203.0.113.{i}:2121")),
            identity: None,
            active_refresh: false,
        };
        let pools = DiscoveryPools {
            transport_neighbors: (0..20).map(anon).collect(),
            ..DiscoveryPools::default()
        };

        let mut r = PeeringReconciler::default();
        // handshake_slots == 0 drives connect_budget to 0, which would block every
        // NAMED leg; anonymous legs bypass it entirely, so all 20 still emit
        // (also proving they ignore the 16 discovery_per_tick cap).
        let mut b = ample_budget();
        b.handshake_slots = 0;
        let actions = r.reconcile(
            &base_policy(),
            &Observed::default(),
            &b,
            &pools,
            peering_at(10_000),
            10_000,
            Gate::Reconciling,
        );
        assert_eq!(
            count_connects(&actions),
            20,
            "anonymous legs bypass connect_budget and the per-tick/per-peer caps"
        );
    }

    #[test]
    fn an_anonymous_leg_after_named_legs_that_spent_the_budget_is_still_dialled() {
        let (id, _addr, _npub) = mk_peer();
        let named = |i: u8| Candidate {
            transport_id: TransportId::new(1),
            remote_addr: TransportAddr::from_string(&format!("203.0.113.{i}:2121")),
            identity: Some(id),
            active_refresh: false,
        };
        let anon = Candidate {
            transport_id: TransportId::new(1),
            remote_addr: TransportAddr::from_string("203.0.113.99:2121"),
            identity: None,
            active_refresh: false,
        };
        let pools = DiscoveryPools {
            transport_neighbors: vec![named(1), named(2), anon],
            ..DiscoveryPools::default()
        };

        let mut r = PeeringReconciler::default();
        let mut b = ample_budget();
        b.handshake_slots = 1;
        let actions = r.reconcile(
            &base_policy(),
            &Observed::default(),
            &b,
            &pools,
            peering_at(10_000),
            10_000,
            Gate::Reconciling,
        );
        assert_eq!(
            count_connects(&actions),
            2,
            "one named leg within the budget, and the anonymous leg after it"
        );
    }

    // ---- Parity: per-tick retry cap (17 due → 16 dial + 1 deferred) --------

    #[test]
    fn per_tick_retry_cap_defers_seventeenth() {
        let peers: Vec<_> = (0..17).map(|_| mk_peer()).collect();
        // Empty config floor: the retry-dial phase alone drives this slot.
        let policy = base_policy();

        let mut r = PeeringReconciler::default();
        for (_, addr, npub) in &peers {
            let mut st = RetryState::new(auto_peer(npub));
            st.retry_after = None; // due
            r.insert_retry_for_test(*addr, st);
        }

        let actions = r.reconcile(
            &policy,
            &Observed::default(),
            &ample_budget(),
            &DiscoveryPools::default(),
            peering_at(10_000),
            10_000,
            Gate::Reconciling,
        );
        // retry_per_tick == 16 → exactly 16 dialed, the 17th deferred.
        assert_eq!(count_connects(&actions), 16);
        // All 17 entries survive (dialed ones just get retry_after bumped).
        assert_eq!(r.retry_pending_len(), 17);
    }

    // ---- Parity: expires_at drop -------------------------------------------

    #[test]
    fn expired_retry_entry_is_dropped_before_dial() {
        let (_, addr, npub) = mk_peer();
        // Empty config floor: the retry-dial phase alone drives this slot.
        let policy = base_policy();

        let mut r = PeeringReconciler::default();
        let mut st = RetryState::new(auto_peer(&npub));
        st.retry_after = None; // would be due
        st.expires_at = Some(peering_at(5_000)); // but expires before now
        r.insert_retry_for_test(addr, st);

        let actions = r.reconcile(
            &policy,
            &Observed::default(),
            &ample_budget(),
            &DiscoveryPools::default(),
            peering_at(10_000), // now >= expires_at
            10_000,
            Gate::Reconciling,
        );
        assert_eq!(count_connects(&actions), 0, "expired entry does not dial");
        assert_eq!(r.retry_pending_len(), 0, "expired entry is dropped");
    }

    // ---- Reflex: max-retries exhaustion -------------------------------------

    #[test]
    fn handshake_timeout_gives_up_after_max_retries() {
        let (_, addr, npub) = mk_peer();
        let mut policy = base_policy();
        policy.retry_max_retries = 3;
        // Seed an entry already at the limit to exercise the give-up path on its
        // own; the path from a first failure is covered in tests/reconcile.rs.
        policy.auto_connect_peers = vec![auto_peer(&npub)];

        let mut r = PeeringReconciler::default();
        // Seed a non-reconnect entry so the max-retries give-up path applies.
        let mut st = RetryState::new(auto_peer(&npub));
        st.reconnect = false;
        st.retry_count = 3; // at the limit
        r.insert_retry_for_test(addr, st);

        // Next timeout bumps to 4 > max(3) with reconnect=false → give up.
        let out = r.on_handshake_timeout(addr, peering_at(1_000), &policy, Gate::Reconciling);
        assert!(out.is_empty());
        assert_eq!(r.retry_pending_len(), 0, "exhausted retry is removed");
    }

    #[test]
    fn gate_from_state_maps_all_variants() {
        assert_eq!(Gate::from_state(NodeState::Running), Gate::Reconciling);
        assert_eq!(Gate::from_state(NodeState::Degraded), Gate::Reconciling);
        assert_eq!(Gate::from_state(NodeState::Faulted), Gate::Reconciling);
        assert_eq!(Gate::from_state(NodeState::Draining), Gate::Suspended);
        for s in [
            NodeState::Created,
            NodeState::Starting,
            NodeState::Stopping,
            NodeState::Stopped,
            NodeState::Failed,
        ] {
            assert_eq!(Gate::from_state(s), Gate::NotRunning);
        }
    }

    impl PeeringReconciler {
        /// Seed a retry entry directly (tests only).
        fn insert_retry_for_test(&mut self, addr: NodeAddr, state: RetryState) {
            self.retry_pending.insert(addr, state);
        }
    }

    // ---- LAN growth ---------------------------------------------------------

    /// A LAN candidate for a fresh peer at `port` on loopback.
    fn lan_cand(identity: PeerIdentity, port: u16) -> Candidate {
        Candidate {
            transport_id: TransportId::new(1),
            remote_addr: TransportAddr::from_string(&format!("127.0.0.1:{port}")),
            identity: Some(identity),
            active_refresh: false,
        }
    }

    fn opportunistic(budget: &Budget, observed: &Observed, pools: &DiscoveryPools) -> usize {
        let mut r = PeeringReconciler::default();
        count_connects(&r.reconcile_opportunistic(
            &base_policy(),
            observed,
            budget,
            pools,
            peering_at(1_000),
            Gate::Reconciling,
        ))
    }

    #[test]
    fn lan_candidates_are_limited_to_the_discovery_budget() {
        let pools = DiscoveryPools {
            lan: (0..100u16)
                .map(|i| lan_cand(mk_peer().0, 10_000 + i))
                .collect(),
            ..DiscoveryPools::default()
        };
        let mut budget = ample_budget();
        budget.discovery_per_tick = 3;
        assert_eq!(opportunistic(&budget, &Observed::default(), &pools), 3);
    }

    #[test]
    fn lan_candidates_for_new_peers_are_refused_when_admission_binds() {
        let pools = DiscoveryPools {
            lan: (0..5u16)
                .map(|i| lan_cand(mk_peer().0, 10_000 + i))
                .collect(),
            ..DiscoveryPools::default()
        };
        let mut full = ample_budget();
        full.admission_ok = false;
        full.peer_slots = 0;
        assert_eq!(opportunistic(&full, &Observed::default(), &pools), 0);

        // Controls: a connected peer is never redialled, and with admission
        // open the same five candidates are dialled.
        let (connected, connected_addr, _) = mk_peer();
        let observed = Observed {
            connected: [connected_addr].into_iter().collect(),
            ..Observed::default()
        };
        let one_connected = DiscoveryPools {
            lan: vec![lan_cand(connected, 9_999)],
            ..DiscoveryPools::default()
        };
        assert_eq!(opportunistic(&ample_budget(), &observed, &one_connected), 0);
        assert_eq!(
            opportunistic(&ample_budget(), &Observed::default(), &pools),
            5
        );
    }

    #[test]
    fn configured_lan_candidates_bypass_the_in_flight_cap_but_not_the_budget() {
        let peers: Vec<PeerIdentity> = (0..100).map(|_| mk_peer().0).collect();
        let pools = DiscoveryPools {
            lan: peers
                .iter()
                .enumerate()
                .map(|(i, id)| lan_cand(*id, 10_000 + i as u16))
                .collect(),
            lan_configured: peers.iter().map(|id| *id.node_addr()).collect(),
            ..DiscoveryPools::default()
        };
        let observed = Observed {
            lan_in_flight: MAX_LAN_DIALS_IN_FLIGHT,
            ..Observed::default()
        };
        assert_eq!(opportunistic(&ample_budget(), &observed, &pools), 16);
    }

    #[test]
    fn lan_dials_wait_when_eight_are_in_flight_and_resume_when_one_finishes() {
        let (configured, configured_addr, _) = mk_peer();
        let mut lan = vec![lan_cand(configured, 9_000)];
        lan.extend((0..5u16).map(|i| lan_cand(mk_peer().0, 10_000 + i)));
        let pools = DiscoveryPools {
            lan,
            lan_configured: [configured_addr].into_iter().collect(),
            ..DiscoveryPools::default()
        };
        let at = |in_flight| Observed {
            lan_in_flight: in_flight,
            ..Observed::default()
        };
        // At the cap only the configured candidate is dialled.
        assert_eq!(opportunistic(&ample_budget(), &at(8), &pools), 1);
        // One finished: one unconfigured dial resumes beside the configured.
        assert_eq!(opportunistic(&ample_budget(), &at(7), &pools), 2);
    }

    #[test]
    fn a_lan_candidate_waits_while_four_handshakes_to_its_node_are_in_flight() {
        let (id, addr, _) = mk_peer();
        let pools = DiscoveryPools {
            lan: vec![lan_cand(id, 10_000)],
            ..DiscoveryPools::default()
        };
        let at = |in_flight| Observed {
            in_flight_by_peer: [(addr, in_flight)].into_iter().collect(),
            ..Observed::default()
        };
        assert_eq!(
            opportunistic(&ample_budget(), &at(4), &pools),
            0,
            "the per-peer cap holds a LAN candidate back"
        );
        // The control: one fewer in flight and the same candidate is dialled.
        assert_eq!(opportunistic(&ample_budget(), &at(3), &pools), 1);
    }

    // ---- Transport neighbours: other claims to a node do not block a path ---

    /// A transport-neighbour candidate for `identity` at a distinct BLE
    /// address `n`.
    fn neighbour_cand(identity: PeerIdentity, n: u8) -> Candidate {
        Candidate {
            transport_id: TransportId::new(1),
            remote_addr: TransportAddr::from_string(&format!("hci0/AA:BB:CC:DD:EE:{n:02X}")),
            identity: Some(identity),
            active_refresh: false,
        }
    }

    /// Four handshakes in flight to addresses claiming a node, answered or
    /// not, must not stop a new path to that node being dialled.
    #[test]
    fn a_transport_neighbour_is_dialled_while_four_handshakes_claiming_its_node_are_in_flight() {
        let (id, addr, _) = mk_peer();
        let pools = DiscoveryPools {
            transport_neighbors: vec![neighbour_cand(id, 1)],
            ..DiscoveryPools::default()
        };
        let observed = Observed {
            in_flight_by_peer: [(addr, 4)].into_iter().collect(),
            ..Observed::default()
        };
        assert_eq!(
            opportunistic(&ample_budget(), &observed, &pools),
            1,
            "the new path is dropped because four other handshakes claim its node"
        );
    }

    /// Five distinct transport-neighbour paths to one node in one poll are
    /// all dialled within the per-tick budget.
    #[test]
    fn five_transport_neighbours_for_one_node_in_one_poll_are_all_dialled() {
        let (id, _, _) = mk_peer();
        let pools = DiscoveryPools {
            transport_neighbors: (1..=5).map(|n| neighbour_cand(id, n)).collect(),
            ..DiscoveryPools::default()
        };
        assert_eq!(
            opportunistic(&ample_budget(), &Observed::default(), &pools),
            5,
            "candidates beyond four for one node in a poll are dropped"
        );
    }

    /// Dropping the per-node count leaves the per-tick discovery budget as
    /// the bound on one poll's dials, for one node's paths as for many.
    #[test]
    fn discovery_per_tick_still_caps_a_poll() {
        let (id, _, _) = mk_peer();
        let pools = DiscoveryPools {
            transport_neighbors: (1..=20).map(|n| neighbour_cand(id, n)).collect(),
            ..DiscoveryPools::default()
        };
        assert_eq!(
            opportunistic(&ample_budget(), &Observed::default(), &pools),
            16
        );
    }

    /// A transport neighbour for a node not yet a peer is not dialled while
    /// admission refuses new peers; one for a connected peer still is.
    #[test]
    fn admission_still_blocks_a_new_node() {
        let (id, addr, _) = mk_peer();
        let pools = DiscoveryPools {
            transport_neighbors: vec![neighbour_cand(id, 1)],
            ..DiscoveryPools::default()
        };
        let closed = Budget {
            admission_ok: false,
            ..ample_budget()
        };
        assert_eq!(opportunistic(&closed, &Observed::default(), &pools), 0);
        let connected = Observed {
            connected: [addr].into_iter().collect(),
            ..Observed::default()
        };
        assert_eq!(opportunistic(&closed, &connected, &pools), 1);
    }

    /// The same path offered twice in one poll is dialled once; a second
    /// node claimed at that address is a distinct candidate.
    #[test]
    fn the_same_path_twice_in_one_poll_dials_once() {
        let (id, _, _) = mk_peer();
        let (other, _, _) = mk_peer();
        let pools = DiscoveryPools {
            transport_neighbors: vec![
                neighbour_cand(id, 1),
                neighbour_cand(id, 1),
                neighbour_cand(other, 1),
            ],
            ..DiscoveryPools::default()
        };
        assert_eq!(
            opportunistic(&ample_budget(), &Observed::default(), &pools),
            2
        );
    }
}
