//! The node's side of its probes.
//!
//! The probe needs a mesh lookup, a Noise XK handshake and at least one remote
//! MMP tick, so it cannot be one control round-trip: `IO_TIMEOUT` is 5s and the
//! command dispatcher is awaited inline inside the rx-loop `select!`. It is
//! therefore a daemon-side job driven on the tick, with a start/poll/cancel
//! control triplet. Every round-trip returns immediately; `fipsctl` hides the
//! polling.
//!
//! Because the job carries its own deadline it self-cleans when the client
//! goes away, which is what makes running a probe against a production node
//! safe. `../probes.rs` decides, on the stage machine of
//! [`crate::proto::probe`]. The methods here answer the control calls, read
//! the clocks and the node for it, run what it asks for through the work
//! queue, and carry each effect out.

use secp256k1::PublicKey;
use tracing::{debug, info};

use crate::node::effects::NodeEffect;
use crate::node::probes::{ProbeAnswer, ProbeAsk, ProbeEffect, ProbeNote, Seen, SessionFacts};
use crate::node::session::SessionEntry;
use crate::node::session::effect::WarmupFor;
use crate::node::work::run;
use crate::node::{Node, NodeError};
use crate::proto::probe::{Budgets, Observation, Preflight, RttCounters, describe_path};
use crate::time::HostInstant;
use fips_core::identity::{NodeAddr, PeerIdentity};

impl Node {
    // === Control API methods ===

    /// Start a probe toward `npub` and return immediately.
    pub(crate) async fn api_probe_start(
        &mut self,
        npub: &str,
    ) -> Result<serde_json::Value, String> {
        let identity =
            PeerIdentity::from_npub(npub).map_err(|e| format!("invalid peer npub: {e}"))?;
        let target = *identity.node_addr();
        if target == *self.node_addr() {
            return Err("cannot probe this node".to_string());
        }
        let route_now = Self::route_now();
        let now_ms = crate::time::mono_ms();
        let tick_ms = u64::try_from(crate::node::TICK.as_millis()).unwrap_or(u64::MAX);
        let budgets = Budgets::derive(tick_ms, &self.config().node.lookup.attempt_timeouts_secs);
        let budget_ms = budgets.total_ms();
        let found = Preflight {
            session_present: self.sessions.contains_key(&target),
            coords_cached: self.coord_cache.get(&target, route_now).is_some(),
            // Stored below, before the probe does anything.
            identity_cached: true,
            ..Preflight::default()
        };
        let started = self
            .probes
            .start(npub, &identity, budgets, found, now_ms, route_now);
        let Some((id, effects)) = started else {
            return Err("too many probes in flight".to_string());
        };

        // Seeding the identity cache is mandatory, not a convenience: the
        // originator path aborts a LookupResponse it cannot verify. `connect`
        // seeds identically for the same reason.
        self.names.set_alias(target, identity.short_npub());
        self.register_identity(target, identity.pubkey_full());

        let data = serde_json::json!({
            "probe_id": id,
            "npub": npub,
            "node_addr": target.to_string(),
            "display_name": self.peer_display_name(&target),
            "budget_ms": budget_ms,
        });
        self.run_probe(effects).await;
        info!(npub = %npub, probe_id = id, budget_ms, "Probe started");
        Ok(data)
    }

    /// Report a probe's progress. A terminal job is removed on the poll that
    /// observes it, so the report is delivered exactly once.
    pub(crate) fn api_probe_poll(&mut self, probe_id: u64) -> Result<serde_json::Value, String> {
        let now_ms = crate::time::mono_ms();
        let Some(job) = self.probes.job(probe_id) else {
            return Err(format!("unknown probe id: {probe_id}"));
        };
        let done = job.probe().is_finished();
        let report = crate::control::probe::ProbeReport::build(self, job, now_ms);
        let data = serde_json::json!({
            "state": if done { "done" } else { "running" },
            "report": report,
        });
        self.probes.reported(probe_id);
        Ok(data)
    }

    /// Read a job without consuming it, for tests that assert on a probe's
    /// progress without the poll API's remove-on-done behaviour.
    #[cfg(test)]
    pub(crate) fn probe_job(&self, probe_id: u64) -> Option<&crate::node::ProbeJob> {
        self.probes.job(probe_id)
    }

    /// Cancel a probe: run its terminal actions now, without the grace tick.
    pub(crate) async fn api_probe_cancel(
        &mut self,
        probe_id: u64,
    ) -> Result<serde_json::Value, String> {
        let now_ms = crate::time::mono_ms();
        let Some(job) = self.probes.job(probe_id) else {
            return Err(format!("unknown probe id: {probe_id}"));
        };
        let session = self.sessions.get(job.target()).map(session_facts);
        let effects = self.probes.cancel(probe_id, session, now_ms);
        self.run_probe(effects).await;
        Ok(serde_json::json!({ "probe_id": probe_id, "cancelled": true }))
    }

    // === Tick driver ===

    /// Advance every in-flight probe by one observation, and forget the
    /// terminal ones whose retention window has passed.
    pub(in crate::node) async fn poll_probes(&mut self) {
        let effects = self.probes.tick(crate::time::mono_ms(), Self::route_now());
        self.run_probe(effects).await;
    }

    /// Carry out what the probes asked for at an event.
    async fn run_probe(&mut self, effects: Vec<ProbeEffect>) {
        run(self, effects.into_iter().map(NodeEffect::Probe).collect()).await;
    }

    /// Hand the probes the `answer` to what one of them `asked`.
    pub(in crate::node) fn answer_probe(
        &mut self,
        asked: ProbeEffect,
        answer: ProbeAnswer,
    ) -> Vec<NodeEffect> {
        let effects = self.probes.answered(asked, answer);
        effects.into_iter().map(NodeEffect::Probe).collect()
    }

    /// Carry out one effect of the probes and say what came of it.
    pub(in crate::node) async fn carry_probe(&mut self, effect: ProbeEffect) -> ProbeAnswer {
        let ProbeEffect { id, target, ask } = effect;
        match ask {
            ProbeAsk::Observe { now_ms, route_now } => {
                return ProbeAnswer::Seen(Box::new(self.see_for_probe(&target, now_ms, route_now)));
            }
            ProbeAsk::StartLookup => {
                let outcome = self.maybe_initiate_lookup(&target).await;
                return ProbeAnswer::LookupStarted(outcome.kind(), outcome.fanout());
            }
            ProbeAsk::OpenSession(key) => return self.open_for_probe(target, key).await,
            ProbeAsk::SendWarmup => self.send_warmup(target, WarmupFor::Probe(id)).await,
            ProbeAsk::CloseSession => self.close_for_probe(id, &target),
            ProbeAsk::Note(note) => self.log_probe(id, &target, note),
        }
        ProbeAnswer::Done
    }

    /// Read what a probe of `target` goes by. Every read here is deliberately
    /// non-mutating: `coord_cache.get` rather than `get_and_touch`.
    fn see_for_probe(&self, target: &NodeAddr, now_ms: u64, route_now: HostInstant) -> Seen {
        let entry = self.sessions.get(target);
        let mmp = entry.and_then(SessionEntry::mmp);
        let coords = self.coord_cache.get(target, route_now);
        let (next_hop, no_hop_reason) = self.preview_next_hop(target, route_now);
        let mut lookups = self.pending_lookups_iter();
        let attempt = lookups
            .find(|(addr, _)| *addr == target)
            .map(|(_, pending)| pending.attempt);
        let observation = Observation {
            now_ms,
            coords_cached: coords.is_some(),
            lookup_pending: attempt.is_some(),
            lookup_outcome: None,
            lookup_fanout: None,
            path: coords.map(|c| describe_path(self.tree_state().my_coords(), c)),
            next_hop,
            no_hop_reason,
            session_present: entry.is_some(),
            session_established: entry.is_some_and(SessionEntry::is_established),
            session_is_ours: false,
            session_error: None,
            target_is_direct_peer: self.peers.contains_key(target),
            counters: mmp.map_or(RttCounters::default(), |m| RttCounters {
                reports_seen: m.metrics.reports_seen(),
                samples: m.metrics.rtt_samples(),
                zero: m.metrics.rtt_zero(),
                arith_fail: m.metrics.rtt_arith_fail(),
            }),
            last_rtt_ms: mmp.and_then(|m| m.metrics.last_rtt_ms()),
            srtt_ms: mmp.and_then(|m| m.metrics.srtt_ms()),
            path_mtu: mmp
                .map(|m| m.path_mtu.last_observed_mtu())
                .filter(|mtu| *mtu != u16::MAX)
                .map(u32::from),
        };
        Seen {
            observation,
            attempt,
            session: entry.map(session_facts),
        }
    }

    /// Open a session to `target`, whose key is `key`, for a probe. An entry
    /// that is there already is left alone. A probe's session grows the table
    /// like any other this node opens, so it is held to the table cap.
    async fn open_for_probe(&mut self, target: NodeAddr, key: PublicKey) -> ProbeAnswer {
        if self.sessions.contains_key(&target) {
            return ProbeAnswer::SessionPresent;
        }
        if !self.admit_new_session(&target) {
            return ProbeAnswer::SessionRefused("session not admitted (table full)".to_string());
        }
        match self.initiate_session(target, key).await {
            Ok(()) => {
                let entry = self.sessions.get(&target);
                ProbeAnswer::SessionOpened(entry.map(SessionEntry::created_at))
            }
            Err(e) => ProbeAnswer::SessionRefused(e.to_string()),
        }
    }

    /// Remove the session to `target` that the probe `id` opened.
    ///
    /// The path MTU the session learned for the target goes with the entry,
    /// as at every other session close: an entry the session tightened
    /// carries no deadline, so nothing else would release it.
    ///
    /// `tun_hold` is deliberately untouched: the idle-purge path
    /// removes it because it runs after the idle timeout, but here the map can
    /// only hold real user packets queued while the session was `Initiating`.
    /// The probe queues none, so it has none to remove.
    fn close_for_probe(&mut self, id: u64, target: &NodeAddr) {
        let name = self.peer_display_name(target);
        if let Some(gone) = self.sessions.end(target)
            && let Some(mmp) = &gone.mmp
        {
            Self::log_session_mmp_teardown(&name, mmp);
        }
        if !node_fault!(ClampEntryKept) {
            self.path_mtu_lookup_release(target);
        }
        debug!(probe_id = id, dest = %name, "Probe tore down the session it opened");
    }

    /// Log that the warmup the probe `id` asked for failed.
    pub(in crate::node) fn log_probe_unwarmed(id: u64, error: &NodeError) {
        debug!(probe_id = id, error = %error, "Probe warmup send failed");
    }

    /// Log the line of the probe `id` of `target` that `note` stands for.
    fn log_probe(&self, id: u64, target: &NodeAddr, note: ProbeNote) {
        let name = || self.peer_display_name(target);
        match note {
            ProbeNote::Declined => {
                debug!(probe_id = id, "Probe declined to open an existing session");
            }
            ProbeNote::LeftToIdle => {
                debug!(probe_id = id, dest = %name(), "Probe left the session it opened to the idle timeout");
            }
            ProbeNote::LeftToTarget => {
                debug!(probe_id = id, dest = %name(), "Probe left the target's handshake to complete the session");
            }
            ProbeNote::Finished => debug!(probe_id = id, "Probe finished"),
        }
    }
}

/// What a probe goes by of a session.
fn session_facts(entry: &SessionEntry) -> SessionFacts {
    SessionFacts {
        created: entry.created_at(),
        initiator: entry.is_initiator(),
        established: entry.is_established(),
        candidates: entry.candidate_count(),
        usage: (entry.last_activity(), entry.traffic_counters()),
    }
}
