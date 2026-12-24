//! MMP report dispatch, periodic report generation, and operator logging.
//!
//! Handles incoming SenderReport / ReceiverReport messages, drives
//! periodic report generation on the tick timer, and emits periodic
//! and teardown metric logs.

use crate::node::Node;
use crate::node::bloom::link_epoch;
use crate::node::diag::OrNone;
use crate::node::reject::{MmpReject, RejectReason, TreeReject};
use crate::node::settle::exec::Removed;
use crate::node::tree::sign_declaration;
use crate::node::unsent::Unsent;
use crate::peer::ActivePeer;
use crate::proto::link::LinkMessageType;
use crate::proto::mmp::{
    LinkReportKind, LinkReportSnapshot, MmpAction, PeerLivenessSnapshot, ReceiverReport, RrLog,
    SenderReport,
};
use crate::proto::settle::output::Why;
use crate::proto::stp::{Stp, TreeDecision};
use crate::time::HostClock;
use fips_core::identity::NodeAddr;
use fips_core::proto::rekey::Slot;
use fips_core::time::Clock;
use std::time::{Duration, Instant};
use tracing::{debug, info, trace, warn};

/// How long a peer whose heartbeat send *failed* waits before the next attempt.
///
/// Applies to the failure path only. Gating a healthy peer on it too would
/// floor `node.heartbeat_interval_secs` at this value without validating or
/// reporting it, which is a configured knob quietly not doing what it says.
///
/// Short against `heartbeat_interval_secs`, because a failed heartbeat means
/// the peer has heard nothing and the point is to recover well inside
/// `link_dead_timeout_secs` rather than after another full interval. Not
/// shorter still, because the send behind it awaits an unbounded `write_all`
/// on a connection-oriented transport, on the rx loop; retrying that every
/// tick would make a stranded stream a stalled node. Once that write is
/// bounded this can come down to the tick.
const HEARTBEAT_RETRY_INTERVAL: Duration = Duration::from_secs(2);

/// The instant heartbeat pacing reads: the node's monotonic clock, the one
/// the link-dead check and the FMP handshake timeout read, as the
/// `std::time::Instant` the peer's heartbeat stamps hold. Outside test builds
/// that clock is `std::time::Instant::now()`; in a test it moves with
/// `crate::time::advance`, so a test that moves time past the heartbeat
/// interval makes a heartbeat due as it makes a silent peer dead.
pub(in crate::node) fn heartbeat_now() -> Instant {
    if node_fault!(HeartbeatsOnStdClock) {
        return Instant::now();
    }
    Instant::from(HostClock.now())
}

/// Decide whether a peer is due a heartbeat, from the two timestamps it keeps.
///
/// Two gates rather than one. `sent` is when a heartbeat last *landed*, and it
/// alone paces a healthy peer. `attempt` is when one was last *tried*, and it
/// gates only a peer whose last try failed, holding the retry off for
/// [`HEARTBEAT_RETRY_INTERVAL`] so a peer whose send keeps failing is not
/// retried on every tick.
///
/// **The retry gate is deliberately not consulted on the healthy path.** On a
/// peer whose last send succeeded the two timestamps are equal, so gating there
/// would clamp a configured `heartbeat_interval_secs` up to the retry interval,
/// and that setting has no validation floor.
fn heartbeat_due(
    sent: Option<Instant>,
    attempt: Option<Instant>,
    now: Instant,
    interval: Duration,
) -> bool {
    let landed_due = match sent {
        None => true,
        Some(last) => now.duration_since(last) >= interval,
    };

    // An attempt later than the last success is one that failed, and an attempt
    // with no success behind it is the same thing on a peer never reached.
    let retry_due = match (attempt, sent) {
        (Some(last), Some(landed)) if last > landed => {
            now.duration_since(last) >= HEARTBEAT_RETRY_INTERVAL
        }
        (Some(last), None) => now.duration_since(last) >= HEARTBEAT_RETRY_INTERVAL,
        _ => true,
    };

    landed_due && retry_due
}

/// Emit the operator `trace!` point for a processed ReceiverReport outcome.
///
/// These log points used to live inside `MmpMetrics::process_receiver_report`;
/// the sans-IO migration returns the outcome as an [`RrLog`] and re-emits it
/// here, shell-side, preserving the original field set, content, and (relative
/// to the surrounding handler logs) ordering. `from` is the display name of
/// the peer that sent the report, at the link or the session layer.
pub(super) fn log_rr_outcome(from: &str, rr: &ReceiverReport, our_timestamp_ms: u32, log: RrLog) {
    match log {
        RrLog::Stale {
            prev_highest,
            prev_packets,
            prev_bytes,
        } => trace!(
            from = %from,
            highest_counter = rr.highest_counter,
            prev_highest_counter = prev_highest,
            cumulative_packets_recv = rr.cumulative_packets_recv,
            prev_cumulative_packets_recv = prev_packets,
            cumulative_bytes_recv = rr.cumulative_bytes_recv,
            prev_cumulative_bytes_recv = prev_bytes,
            "Ignoring stale MMP ReceiverReport"
        ),
        RrLog::RttSample { rtt_ms, srtt_ms } => trace!(
            from = %from,
            our_ts = our_timestamp_ms,
            echo = rr.timestamp_echo,
            dwell = u32::from(rr.dwell_time),
            rtt_ms = rtt_ms,
            srtt_ms = srtt_ms,
            "RTT sample from timestamp echo"
        ),
        RrLog::InvalidRtt => trace!(
            from = %from,
            our_ts = our_timestamp_ms,
            echo = rr.timestamp_echo,
            dwell = u32::from(rr.dwell_time),
            "Ignoring invalid MMP RTT sample"
        ),
        RrLog::Overclaim { sent } => debug!(
            from = %from,
            highest_counter = rr.highest_counter,
            next_send_counter = sent,
            "Ignoring MMP ReceiverReport claiming counters not yet sent"
        ),
        RrLog::None => {}
    }
}

/// Format bytes/sec as human-readable throughput.
pub(in crate::node) fn format_throughput(bps: f64) -> String {
    if bps == 0.0 {
        "n/a".to_string()
    } else if bps >= 1_000_000.0 {
        format!("{:.1}MB/s", bps / 1_000_000.0)
    } else if bps >= 1_000.0 {
        format!("{:.1}KB/s", bps / 1_000.0)
    } else {
        format!("{:.0}B/s", bps)
    }
}

impl Node {
    /// Record each counter the node used for a frame that never left it in
    /// the MMP state measuring the counter's epoch, so the next report does
    /// not read it as path loss. A record whose epoch is no longer measured
    /// is dropped: that epoch's metrics are gone.
    ///
    /// A link counter is also given to the filter and tree announce
    /// tracking: the report takes it out of the span by count, so an
    /// announce whose own frame it was must be marked lost there, or the
    /// report would confirm it.
    pub(in crate::node) fn drain_unsent(&mut self) {
        for unsent in self.unsent.take() {
            match unsent {
                Unsent::Link {
                    peer: addr,
                    tag,
                    counter,
                } => {
                    let Some(peer) = self.peers.get_mut(&addr) else {
                        continue;
                    };
                    if peer.epoch_tag(Slot::Current) != Some(tag) {
                        continue;
                    }
                    let epoch = peer.noise_session().map(link_epoch);
                    if let Some(mmp) = peer.mmp_mut() {
                        mmp.metrics.record_unsent(counter);
                    }
                    if let Some(epoch) = epoch {
                        self.bloom_state.record_unsent(&addr, epoch, counter);
                        self.tree_state.record_unsent(&addr, epoch, counter);
                    }
                }
                Unsent::Session { dest, tag, counter } => {
                    if let Some(mmp) = self
                        .sessions
                        .get_mut(&dest)
                        .and_then(|entry| entry.epoch_mmp(tag))
                    {
                        mmp.metrics.record_unsent(counter);
                    }
                }
            }
        }
    }

    /// Handle an incoming SenderReport from a peer.
    ///
    /// The peer is telling us about what they sent. It feeds no metric:
    /// the report is decoded, traced and dropped.
    pub(in crate::node) fn handle_sender_report(&mut self, from: &NodeAddr, payload: &[u8]) {
        let sr = match SenderReport::decode(payload) {
            Ok(sr) => sr,
            Err(e) => {
                self.stats_mut()
                    .record_reject(RejectReason::Mmp(MmpReject::DecodeError));
                debug!(from = %self.peer_display_name(from), error = %e, "Malformed SenderReport");
                return;
            }
        };

        let peer = match self.peers.get_mut(from) {
            Some(p) => p,
            None => {
                self.stats_mut()
                    .record_reject(RejectReason::Mmp(MmpReject::UnknownPeer));
                debug!(from = %self.peer_display_name(from), "SenderReport from unknown peer");
                return;
            }
        };

        if peer.mmp().is_none() {
            return;
        }

        trace!(
            from = %self.peer_display_name(from),
            cum_pkts = sr.cumulative_packets_sent,
            interval_pkts = sr.interval_packets_sent,
            interval_bytes = sr.interval_bytes_sent,
            "Received SenderReport"
        );
    }

    /// Handle an incoming ReceiverReport from a peer.
    ///
    /// The peer is telling us about what they received from us. We feed
    /// this to our metrics to compute RTT, loss rate, and trend indicators.
    pub(in crate::node) async fn handle_receiver_report(
        &mut self,
        from: &NodeAddr,
        payload: &[u8],
    ) {
        let rr = match ReceiverReport::decode(payload) {
            Ok(rr) => rr,
            Err(e) => {
                self.stats_mut()
                    .record_reject(RejectReason::Mmp(MmpReject::DecodeError));
                debug!(from = %self.peer_display_name(from), error = %e, "Malformed ReceiverReport");
                return;
            }
        };
        // Counters of frames that never left must reach the metrics before
        // the report that covers them.
        self.drain_unsent();

        let peer_name = self.peer_display_name(from);

        let peer = match self.peers.get_mut(from) {
            Some(p) => p,
            None => {
                self.stats_mut()
                    .record_reject(RejectReason::Mmp(MmpReject::UnknownPeer));
                debug!(from = %peer_name, "ReceiverReport from unknown peer");
                return;
            }
        };

        // Get session timestamp and the send bound before taking mutable
        // borrow on MMP
        let our_timestamp_ms = peer.session_elapsed_ms();
        let sent = peer
            .noise_session()
            .map_or(0, |session| session.current_send_counter());

        let Some(mmp) = peer.mmp_mut() else {
            return;
        };

        // Process the report: computes RTT from timestamp echo, updates
        // loss rate, goodput rate, jitter trend, and ETX.
        let now_ms = crate::time::mono_ms();
        let (first_rtt, rr_log) =
            mmp.metrics
                .process_receiver_report(&rr, sent, our_timestamp_ms, now_ms);
        let applied = !rr_log.refused();
        // Re-emit the operator trace the core used to log mid-decision.
        log_rr_outcome(&peer_name, &rr, our_timestamp_ms, rr_log);

        // Feed SRTT back to sender/receiver report interval tuning
        if let Some(srtt_ms) = mmp.metrics.srtt_ms() {
            let srtt_us = (srtt_ms * 1000.0) as i64;
            mmp.sender.update_report_interval_from_srtt(srtt_us);
            mmp.receiver.update_report_interval_from_srtt(srtt_us);
        }

        // Update reverse delivery ratio from our own receiver state
        // (what fraction of peer's frames we received), using per-interval deltas.
        let our_recv_packets = mmp.receiver.cumulative_packets_recv();
        let peer_highest = mmp.receiver.highest_counter();
        mmp.metrics
            .update_reverse_delivery(our_recv_packets, peer_highest);

        trace!(
            from = %peer_name,
            rtt_ms = ?mmp.metrics.srtt_ms(),
            loss = format_args!("{:.1}%", mmp.metrics.loss_rate() * 100.0),
            etx = format_args!("{:.2}", mmp.metrics.etx),
            "Processed ReceiverReport"
        );

        // A report the metrics took counts toward the hold on the link's
        // cost after a change of active path, this node's own choice since
        // the multipath draft leaves a bundle's cost to the node; a stale or
        // repeated one brings no sample.
        if applied {
            self.step_path(from, fips_core::proto::path::Input::Report)
                .await;
        }

        // First RTT sample — peer is now eligible for a cost-based switch.
        // Trigger re-evaluation so the node doesn't wait for the next
        // periodic tick or TreeAnnounce.
        if first_rtt {
            let peer_costs: std::collections::BTreeMap<fips_core::identity::NodeAddr, f64> = self
                .peers
                .iter()
                .filter(|(_, p)| p.has_srtt())
                .map(|(a, p)| (*a, p.link_cost()))
                .collect();
            // Wall-clock seconds for the escaping declaration timestamp;
            // monotonic ms for the flap-dampening / hold-down timers.
            let now_secs = Self::now_ms() / 1000;
            let mono_now_ms = crate::time::mono_ms();
            let skip = self.non_full_peers();
            // Compute the flap-dampening / hold-down veto at the edge; a mandatory
            // switch bypasses it, a discretionary one is taken only if not suppressed.
            let switch_suppressed = self.tree_state.is_switch_suppressed(mono_now_ms);
            match Stp::classify_periodic(&self.tree_state, &peer_costs, &skip, switch_suppressed) {
                TreeDecision::Switch {
                    new_parent,
                    new_seq,
                } => {
                    let flap_dampened =
                        self.tree_state
                            .set_parent(new_parent, new_seq, now_secs, mono_now_ms);
                    self.tree_state.recompute_coords();
                    // Clone identity once: sign_declaration borrows &mut tree_state while
                    // the identity() accessor borrows all of &self, so an owned copy avoids
                    // the split-borrow conflict on this infrequent parent-switch path.
                    let our_identity = self.identity().clone();
                    if let Err(e) =
                        sign_declaration(self.tree_state.my_declaration_mut(), &our_identity)
                    {
                        warn!(error = %e, "Failed to sign declaration after first-RTT parent eval");
                        self.metrics()
                            .tree
                            .record_reject(TreeReject::OutboundSignFailed);
                        return;
                    }
                    // Surgical invalidation — see CoordCache::invalidate_via_node doc.
                    self.coord_cache
                        .invalidate_via_node(our_identity.node_addr());
                    self.reset_lookup_backoff();
                    self.metrics().tree.parent_switches.inc();
                    info!(
                        new_parent = %self.peer_display_name(&new_parent),
                        new_seq = new_seq,
                        new_root = %self.tree_state.root(),
                        depth = self.tree_state.my_coords().depth(),
                        trigger = "first-rtt",
                        "Parent switched after first RTT measurement"
                    );
                    if flap_dampened {
                        self.note_flap("first-rtt");
                    }
                    self.send_tree_announce_to_all().await;
                    let all_peers: Vec<fips_core::identity::NodeAddr> =
                        self.peers.keys().copied().collect();
                    self.bloom_state.mark_all_updates_needed(all_peers);
                }
                TreeDecision::SelfRoot => {
                    self.tree_state.become_root(now_secs);
                    // Clone identity once (see the parent-switch branch above for why).
                    let our_identity = self.identity().clone();
                    if let Err(e) =
                        sign_declaration(self.tree_state.my_declaration_mut(), &our_identity)
                    {
                        warn!(error = %e, "Failed to sign self-root declaration after first-RTT");
                        self.metrics()
                            .tree
                            .record_reject(TreeReject::OutboundSignFailed);
                        return;
                    }
                    // Surgical invalidation — see CoordCache::invalidate_other_roots doc.
                    self.coord_cache
                        .invalidate_other_roots(our_identity.node_addr());
                    self.reset_lookup_backoff();
                    self.metrics().tree.parent_switches.inc();
                    info!(
                        new_root = %self.tree_state.root(),
                        trigger = "first-rtt",
                        "Self-promoted to root after first RTT: smallest visible NodeAddr"
                    );
                    self.send_tree_announce_to_all().await;
                    let all_peers: Vec<fips_core::identity::NodeAddr> =
                        self.peers.keys().copied().collect();
                    self.bloom_state.mark_all_updates_needed(all_peers);
                }
                // Nothing changed. The periodic tick rebroadcasts; this path does not.
                TreeDecision::PeriodicRebroadcast => {}
                // classify_periodic never yields these: there is no announcing
                // peer, so the loop-drop / ancestry-update arms cannot arise, and
                // ParentLost is the removal drive's outcome.
                TreeDecision::LoopDrop
                | TreeDecision::AncestryUpdate { .. }
                | TreeDecision::ParentLost
                | TreeDecision::NoChange => {
                    unreachable!(
                        "classify_periodic yields only Switch / SelfRoot / PeriodicRebroadcast"
                    )
                }
            }
        }
    }

    /// Check all peers for pending MMP reports and send them.
    ///
    /// Called from the tick handler. Also emits periodic operator logs.
    pub(in crate::node) async fn check_mmp_reports(&mut self) {
        // Keep the unsent counts the operator sees current between reports.
        self.drain_unsent();
        let now_ms = crate::time::mono_ms();

        // Build one report-gating snapshot per peer, resolving every timing read
        // shell-side into a `bool`. `send_sr`/`send_rr` come from the peer's
        // negotiated profile (whether it provides/wants each report); the core
        // ANDs them into the mode/timing gate. The snapshots own only
        // `NodeAddr`/`MmpMode`/`bool`, so the peer-iteration borrow is released
        // before the pure decision runs and the driving loop mutates the
        // reporting state.
        let snapshots: Vec<LinkReportSnapshot> = self
            .peers
            .iter()
            .filter_map(|(node_addr, peer)| {
                let mmp = peer.mmp()?;
                Some(LinkReportSnapshot {
                    peer: *node_addr,
                    mode: mmp.mode(),
                    send_sr: peer.send_sr(),
                    send_rr: peer.send_rr(),
                    sr_due: mmp.sender.should_send_report(now_ms),
                    rr_due: mmp.receiver.should_send_report(now_ms),
                    log_due: mmp.should_log(now_ms),
                })
            })
            .collect();

        let actions = self.mmp.plan_link_reports(&snapshots);

        // Drive the planned actions in their phase-grouped order (all logs, then
        // all SenderReports, then all ReceiverReports). Logs run first because the
        // operator log reads cumulative_packets_sent, which each report send
        // advances (send_encrypted_link_message -> sender.record_sent); the
        // pre-refactor handler logged during its collect pass, before any send.
        // `build_report` (which advances the interval state) is called only on a
        // SendLinkReport action, exactly as the pre-refactor gate did.
        for action in actions {
            match action {
                MmpAction::SendLinkReport { peer, kind } => {
                    let encoded = self
                        .peers
                        .get_mut(&peer)
                        .and_then(|p| p.mmp_mut())
                        .and_then(|mmp| match kind {
                            LinkReportKind::Sender => {
                                mmp.sender.build_report(now_ms).map(|sr| sr.encode())
                            }
                            LinkReportKind::Receiver => {
                                mmp.receiver.build_report(now_ms).map(|rr| rr.encode())
                            }
                        });
                    if let Some(encoded) = encoded
                        && let Err(e) = self.send_encrypted_link_message(&peer, &encoded).await
                    {
                        let label = match kind {
                            LinkReportKind::Sender => "Failed to send SenderReport",
                            LinkReportKind::Receiver => "Failed to send ReceiverReport",
                        };
                        debug!(peer = %self.peer_display_name(&peer), error = %e, "{}", label);
                    }
                }
                MmpAction::LogLink { peer } => {
                    // Resolve the display name exactly as the pre-refactor loop
                    // did (alias, else short_npub) — not `peer_display_name`,
                    // which also consults the host map.
                    let peer_name = self.peer_aliases.get(&peer).cloned().unwrap_or_else(|| {
                        self.peers
                            .get(&peer)
                            .map(|p| p.identity().short_npub())
                            .unwrap_or_default()
                    });
                    if let Some(mmp) = self.peers.get_mut(&peer).and_then(|p| p.mmp_mut()) {
                        Self::log_mmp_metrics(&peer_name, mmp);
                        mmp.mark_logged(now_ms);
                    }
                }
                MmpAction::ReapPeer { .. }
                | MmpAction::Heartbeat { .. }
                | MmpAction::SendSessionReport { .. }
                | MmpAction::LogSession { .. } => {}
            }
        }
    }

    /// Emit periodic MMP metrics for a peer.
    fn log_mmp_metrics(peer_name: &str, mmp: &crate::proto::mmp::MmpPeerState) {
        let m = &mmp.metrics;

        let rtt_str = if m.rtt_trend.initialized() {
            format!("{:.1}ms", m.rtt_trend.long() / 1000.0)
        } else {
            "n/a".to_string()
        };
        let loss_str = if m.loss_trend.initialized() {
            format!("{:.1}%", m.loss_trend.long() * 100.0)
        } else {
            "n/a".to_string()
        };
        let jitter_ms = mmp.receiver.jitter_us() as f64 / 1000.0;
        // The peer's count of our frames it received out of order, from its
        // last receiver report.
        let rr_reordered = m
            .rr_counters()
            .map_or_else(|| "n/a".to_string(), |(_, _, reorder)| reorder.to_string());

        debug!(
            peer = %peer_name,
            rtt = %rtt_str,
            loss = %loss_str,
            jitter = format_args!("{:.1}ms", jitter_ms),
            goodput = %format_throughput(m.goodput_bps()),
            tx_pkts = mmp.sender.cumulative_packets_sent(),
            rx_pkts = mmp.receiver.cumulative_packets_recv(),
            rr_reordered = %rr_reordered,
            "MMP link metrics"
        );
    }

    /// Emit a teardown log summarizing lifetime MMP metrics for a removed peer.
    pub(in crate::node) fn log_mmp_teardown(
        peer_name: &str,
        mmp: &crate::proto::mmp::MmpPeerState,
    ) {
        let m = &mmp.metrics;
        let jitter_ms = mmp.receiver.jitter_us() as f64 / 1000.0;

        let rtt_str = match m.srtt_ms() {
            Some(rtt) => format!("{:.1}ms", rtt),
            None => "n/a".to_string(),
        };
        let loss_str = format!("{:.1}%", m.loss_rate() * 100.0);

        debug!(
            peer = %peer_name,
            rtt = %rtt_str,
            loss = %loss_str,
            jitter = format_args!("{:.1}ms", jitter_ms),
            etx = format_args!("{:.2}", m.etx),
            goodput = %format_throughput(m.goodput_bps()),
            tx_pkts = mmp.sender.cumulative_packets_sent(),
            rx_pkts = mmp.receiver.cumulative_packets_recv(),
            rx_bytes = mmp.receiver.cumulative_bytes_recv(),
            "MMP link teardown"
        );
    }

    /// Send heartbeats and remove dead peers.
    ///
    /// Called from the tick handler. Sends a 1-byte heartbeat to each peer
    /// whose heartbeat interval has elapsed, and removes any peer that
    /// hasn't sent us a frame within the link dead timeout.
    pub(in crate::node) async fn check_link_heartbeats(&mut self) {
        self.heartbeats_body().await;
        self.audit_live("check_link_heartbeats");
    }

    /// The work of [`Self::check_link_heartbeats`], which audits the per-peer maps
    /// after it.
    async fn heartbeats_body(&mut self) {
        // Both clocks are the node's monotonic one: `now` as an `Instant` for
        // the shell-owned heartbeat stamps, and `now_ms` as the milliseconds
        // the MMP receiver's injected-`u64` liveness clock takes. The
        // session-start fallback is measured on the peer clock, which the
        // receiver's milliseconds also read.
        let now = heartbeat_now();
        let now_ms = crate::time::mono_ms();
        let heartbeat_interval = Duration::from_secs(self.config().node.heartbeat_interval_secs);
        let dead_timeout = Duration::from_secs(self.config().node.link_dead_timeout_secs);
        let dead_timeout_ms = dead_timeout.as_millis() as u64;
        let heartbeat_msg = [LinkMessageType::Heartbeat.to_byte()];

        // Build one liveness snapshot per peer, resolving every clock read and
        // the rekey-suppression predicate shell-side. The snapshots own only
        // `NodeAddr`/`bool`, so the peer-iteration borrow is released before the
        // pure decision runs and the driving loop mutates the registry.
        let snapshots: Vec<PeerLivenessSnapshot> = self
            .peers
            .iter()
            .map(|(node_addr, peer)| {
                // Check liveness via the MMP receiver's last-received monotonic
                // ms. Fall back to the session's age for peers that sent
                // nothing since it started, kept as a `Duration` so no
                // monotonic-ms epoch conversion is needed.
                let time_dead = !node_fault!(LinkDeadNever)
                    && silence(peer, now_ms)
                        .is_some_and(|s| s.is_dead(dead_timeout, dead_timeout_ms));

                // Suppress teardown while this node's FMP rekey is in
                // flight: a rekey-handshake link is not silent. Bounded by
                // the attempt's 30 s deadline, and the back-off after an
                // attempt given up keeps the next from starting until a
                // check has run, so a dead link is still reaped.
                let rekey_active = peer.rekey_in_progress();

                // Check if heartbeat is due. Two gates, not one: a send that
                // failed does not satisfy the interval, so a peer that has
                // heard nothing stays due instead of being suppressed by an
                // attempt that went nowhere, and the retry gap keeps a peer
                // whose send keeps failing from being tried on every tick.
                // Both are decided by `heartbeat_due`, which is a pure
                // function so it can be tested without driving a send.
                let heartbeat_due = heartbeat_due(
                    peer.last_heartbeat_sent(),
                    peer.last_heartbeat_attempt(),
                    now,
                    heartbeat_interval,
                );

                PeerLivenessSnapshot {
                    peer: *node_addr,
                    time_dead,
                    rekey_active,
                    heartbeat_due,
                }
            })
            .collect();

        let actions = self.mmp.plan_heartbeats(&snapshots);

        // Wall-clock basis for reconnect scheduling, sourced once (as before).
        let wall_ms = Self::now_ms();

        // Drive the planned actions: all reaps first (each removed +
        // reconnect-scheduled), then all heartbeats (a just-reaped peer is never
        // heartbeated — the core never emits both for the same peer).
        for action in actions {
            match action {
                MmpAction::ReapPeer { peer } => {
                    // Log SHELL-SIDE before routing so the reap keeps the
                    // `fips::node::handlers::mmp` tracing target (no relocation into
                    // the executor, no target pin needed).
                    // The same silence the decision read, with what the
                    // peer's sessions did since the last cutover.
                    let p = self.peers.get(&peer);
                    let quiet = p.and_then(|p| silence(p, now_ms));
                    let basis = OrNone(quiet.as_ref().map(Silence::basis));
                    let basis_age_ms = OrNone(quiet.as_ref().map(Silence::age_ms));
                    let since_cutover_ms =
                        OrNone(p.and_then(|p| p.since_cutover()).map(|d| d.as_millis()));
                    let kbit_ours = OrNone(p.map(|p| p.current_k_bit()));
                    let prev_slot_frames = OrNone(p.map(|p| p.prev_frames()));
                    let link_tid = OrNone(p.and_then(|p| p.transport_id()));
                    let link_addr = OrNone(p.and_then(|p| p.current_addr()).cloned());
                    debug!(
                        peer = %self.peer_display_name(&peer),
                        timeout_secs = self.config().node.link_dead_timeout_secs,
                        basis = %basis,
                        basis_age_ms = %basis_age_ms,
                        since_cutover_ms = %since_cutover_ms,
                        kbit_ours = %kbit_ours,
                        prev_slot_frames = %prev_slot_frames,
                        link_tid = %link_tid,
                        link_addr = %link_addr,
                        "Removing peer: link dead timeout"
                    );
                    self.route_link_dead(peer, wall_ms, Why::Dead).await;
                }
                MmpAction::Heartbeat { peer } => {
                    // Attempt first, success after: the attempt is recorded
                    // even if the send below fails or never returns, so the
                    // retry stays spaced; only a send that came back clean
                    // moves the interval that says the peer has heard from us.
                    if let Some(p) = self.peers.get_mut(&peer) {
                        p.mark_heartbeat_attempt(now);
                    }
                    match self
                        .send_encrypted_link_message(&peer, &heartbeat_msg)
                        .await
                    {
                        Ok(()) => {
                            if let Some(p) = self.peers.get_mut(&peer) {
                                p.mark_heartbeat_sent(now);
                            }
                        }
                        Err(e) => {
                            trace!(peer = %self.peer_display_name(&peer), error = %e, "Failed to send heartbeat");
                        }
                    }
                }
                MmpAction::SendLinkReport { .. }
                | MmpAction::LogLink { .. }
                | MmpAction::SendSessionReport { .. }
                | MmpAction::LogSession { .. } => {}
            }
        }
    }

    /// Carry out a link-dead reap. Two callers decide: the tick sweep's
    /// `plan_heartbeats` batch emits a `ReapPeer` for a peer that has gone
    /// quiet, and a link's path machine, stepped by [`Self::path_presence`],
    /// [`Self::path_removed`] or any other input, orphans a link that has no
    /// original or acked path left, as when the interface its one path used
    /// goes away. The peer is removed, then noted lost for a reconnect, as
    /// the inline reap body did, in that order.
    ///
    /// An established peer always has a handshake entry, marked as the
    /// peer's. If the peer vanished between snapshot and effect, the reap is
    /// a no-op; an entry not marked as an established peer's (a peer already
    /// found dead) is left as it is; if the entry is absent (which should be
    /// impossible) the peer is removed under a `debug_assert`.
    ///
    /// `now_ms` is the caller's hoisted wall-clock ms; the reconnect
    /// schedule itself is on the peering clock, which `note_link_dead`'s
    /// callers read. `why` is which of the two callers decided: `Dead` from
    /// the sweep, `Orphaned` from the path machine.
    pub(in crate::node) async fn route_link_dead(
        &mut self,
        node_addr: NodeAddr,
        now_ms: u64,
        why: Why,
    ) {
        self.linkdead_body(node_addr, now_ms, why).await;
        self.audit_live("route_link_dead");
    }

    /// The work of [`Self::route_link_dead`], which audits the per-peer maps
    /// after it.
    async fn linkdead_body(&mut self, node_addr: NodeAddr, _now_ms: u64, why: Why) {
        let link = match self.peers.get(&node_addr) {
            Some(peer) => peer.link_id(),
            None => return,
        };
        match self.handshakes.get_mut(&link) {
            Some(entry) if entry.is_established() => entry.closed(),
            Some(_) => return,
            None => {
                debug_assert!(false, "handshake entry present for every established peer");
                if let Some(removed) = self.remove(&node_addr, Why::Dead) {
                    self.removed(&node_addr, removed).await;
                }
                return;
            }
        }
        // The removal closes the peer's link rekey machine, whose outputs
        // free every index its sessions hold. The loss is noted for a
        // reconnect below, once the removal has run.
        let removed = self.remove(&node_addr, why).map(|removed| Removed {
            noted: true,
            ..removed
        });
        if let Some(removed) = removed {
            self.removed(&node_addr, removed).await;
        }
        self.note_link_dead(node_addr, Self::peering_now());
    }
}

/// How long a peer has been silent, and what the silence is measured from.
#[derive(Debug, PartialEq, Eq)]
enum Silence {
    /// Monotonic ms since the MMP receiver last recorded a frame.
    LastRecv(u64),
    /// Time since the session started, for a peer the MMP receiver has
    /// recorded no frame from since then.
    SessionStart(Duration),
    /// Monotonic ms since the link's rekey machine last heard the peer, when
    /// that is more recent than either of the above: a frame under the
    /// previous session while the drain holds it, which the MMP receiver
    /// does not count.
    LastHeard(u64),
}

impl Silence {
    /// Whether the silence has reached the link-dead timeout. Each basis
    /// keeps its own comparison: milliseconds for the receiver's clock and
    /// the machine's last frame read on it, `Duration` for the session
    /// start, so no conversion is added to the latter.
    fn is_dead(&self, dead_timeout: Duration, dead_timeout_ms: u64) -> bool {
        match self {
            Self::LastRecv(ms) | Self::LastHeard(ms) => *ms >= dead_timeout_ms,
            Self::SessionStart(d) => *d >= dead_timeout,
        }
    }

    /// The basis, as the link-dead line logs it.
    fn basis(&self) -> &'static str {
        match self {
            Self::LastRecv(_) => "last_recv",
            Self::SessionStart(_) => "session_start",
            Self::LastHeard(_) => "last_heard",
        }
    }

    /// The silence in milliseconds, for display.
    fn age_ms(&self) -> u128 {
        match self {
            Self::LastRecv(ms) | Self::LastHeard(ms) => u128::from(*ms),
            Self::SessionStart(d) => d.as_millis(),
        }
    }
}

/// The silence of `peer` as of the monotonic `now_ms`; `None` for a peer
/// without MMP state, which is never declared dead on time.
///
/// The MMP receiver counts only frames under the current session, and a
/// cutover or a cross-connection move resets it. Frames the peer still
/// seals under the previous session while the drain holds it count for
/// liveness too, so the link machine's last frame under any held session
/// bounds the silence as well. A move keeps the replaced session's start
/// and carries that last frame into the new machine, so a moved link is not
/// taken for silent before the peer's first frame on the new session.
fn silence(peer: &ActivePeer, now_ms: u64) -> Option<Silence> {
    let mmp = peer.mmp()?;
    let own = match mmp.receiver.last_recv_ms() {
        Some(last_ms) => Silence::LastRecv(now_ms.saturating_sub(last_ms)),
        None => Silence::SessionStart(peer.session_age()),
    };
    let heard = peer
        .last_heard()
        .map(|t| now_ms.saturating_sub(crate::time::mono_ms_at(t)));
    Some(match heard {
        Some(ms) if u128::from(ms) < own.age_ms() => Silence::LastHeard(ms),
        _ => own,
    })
}

#[cfg(test)]
mod tests {
    use super::{HEARTBEAT_RETRY_INTERVAL, Silence, heartbeat_due};
    use std::time::{Duration, Instant};

    /// The link-dead timeout the boundary tests use, as `check_link_heartbeats`
    /// derives both forms of it.
    fn timeout(secs: u64) -> (Duration, u64) {
        let d = Duration::from_secs(secs);
        (d, d.as_millis() as u64)
    }

    #[test]
    fn silence_reaches_the_timeout_at_exactly_the_timeout_on_either_basis() {
        let (d, ms) = timeout(30);
        assert!(!Silence::LastRecv(29_999).is_dead(d, ms));
        assert!(Silence::LastRecv(30_000).is_dead(d, ms));
        assert!(!Silence::SessionStart(Duration::from_millis(29_999)).is_dead(d, ms));
        assert!(Silence::SessionStart(Duration::from_millis(30_000)).is_dead(d, ms));
    }

    /// A timeout whose millisecond count wraps in `u64` to 384 ms. The
    /// session-start basis compares `Duration`s, so 31 s is still well short
    /// of it; a comparison in wrapped milliseconds would call it dead.
    #[test]
    fn the_session_start_basis_compares_durations_for_a_timeout_too_large_for_u64_ms() {
        let (d, ms) = timeout(18_446_744_073_709_552);
        assert_eq!(ms, 384, "the millisecond form wraps");
        assert!(!Silence::SessionStart(Duration::from_secs(31)).is_dead(d, ms));
    }

    #[test]
    fn silence_names_its_basis_and_age() {
        assert_eq!(Silence::LastRecv(1_500).basis(), "last_recv");
        assert_eq!(Silence::LastRecv(1_500).age_ms(), 1_500);
        let s = Silence::SessionStart(Duration::from_millis(31_250));
        assert_eq!(s.basis(), "session_start");
        assert_eq!(s.age_ms(), 31_250);
    }

    const INTERVAL: Duration = Duration::from_secs(10);

    #[test]
    fn a_peer_never_heartbeated_is_due_immediately() {
        let now = Instant::now();
        assert!(heartbeat_due(None, None, now, INTERVAL));
    }

    #[test]
    fn a_peer_whose_heartbeat_landed_waits_the_configured_interval() {
        let landed = Instant::now();
        assert!(!heartbeat_due(
            Some(landed),
            Some(landed),
            landed + INTERVAL - Duration::from_millis(1),
            INTERVAL
        ));
        assert!(heartbeat_due(
            Some(landed),
            Some(landed),
            landed + INTERVAL,
            INTERVAL
        ));
    }

    #[test]
    fn a_healthy_peer_is_paced_by_the_configured_interval_and_not_by_the_retry_floor() {
        // The interval a peer configures can be shorter than the retry floor.
        // Consulting the retry gate on the healthy path would clamp it, and
        // `heartbeat_interval_secs` has no validation floor to prevent that.
        let short = Duration::from_secs(1);
        assert!(short < HEARTBEAT_RETRY_INTERVAL);
        let landed = Instant::now();
        assert!(heartbeat_due(
            Some(landed),
            Some(landed),
            landed + short,
            short
        ));
    }

    #[test]
    fn a_failed_attempt_does_not_suppress_the_next_heartbeat_for_a_full_interval() {
        // A heartbeat landed at t0 and the next attempt, at t0 + INTERVAL,
        // failed. Once the retry interval has passed the peer is due again,
        // rather than waiting another whole interval on a send that never
        // reached it.
        let landed = Instant::now();
        let failed = landed + INTERVAL;
        assert!(heartbeat_due(
            Some(landed),
            Some(failed),
            failed + HEARTBEAT_RETRY_INTERVAL,
            INTERVAL
        ));
    }

    #[test]
    fn a_failed_attempt_is_not_retried_before_the_retry_interval() {
        let landed = Instant::now();
        let failed = landed + INTERVAL;
        assert!(!heartbeat_due(
            Some(landed),
            Some(failed),
            failed + HEARTBEAT_RETRY_INTERVAL - Duration::from_millis(1),
            INTERVAL
        ));
    }

    #[test]
    fn a_peer_never_reached_is_retried_on_the_retry_interval_not_the_heartbeat_interval() {
        // No heartbeat has ever landed, so there is no interval to pace by.
        // The attempt alone spaces the retries.
        let failed = Instant::now();
        assert!(!heartbeat_due(
            None,
            Some(failed),
            failed + Duration::from_millis(1),
            INTERVAL
        ));
        assert!(heartbeat_due(
            None,
            Some(failed),
            failed + HEARTBEAT_RETRY_INTERVAL,
            INTERVAL
        ));
    }
}
