//! Session-layer measurements: the reports sent and received, their log lines,
//! and the path MTU a peer reports.

use crate::node::Node;
use crate::node::handlers::mmp::format_throughput;
use crate::node::reject::{RejectReason, SessionReject};
use crate::node::session::SessionEntry;
use crate::proto::fsp::{FspAction, SessionMessageType};
use crate::proto::mmp::{
    BackoffUpdate, MAX_SESSION_REPORT_INTERVAL_MS, MIN_SESSION_REPORT_INTERVAL_MS, MmpAction,
    MmpSessionState, PathMtuNotification, ReceiverReport, SendResult, SessionReceiverReport,
    SessionReportKind, SessionReportSnapshot, SessionSenderReport,
};
use fips_core::identity::NodeAddr;
use fips_core::proto::rekey::EpochTag;

impl Node {
    /// Check all sessions for pending MMP reports and send them.
    ///
    /// Called from the tick handler. Also emits periodic session MMP logs.
    /// Uses the collect-then-send pattern to avoid borrowing conflicts.
    pub(in crate::node) async fn check_session_mmp_reports(&mut self) {
        let now_ms = crate::time::mono_ms();

        // Build one report-gating snapshot per session, resolving every timing
        // read shell-side into a `bool`. The snapshots own only
        // `NodeAddr`/`MmpMode`/`bool`, so the session-iteration borrow is released
        // before the pure decision runs and the driving loop mutates the
        // reporting state / performs the sends.
        let snapshots: Vec<SessionReportSnapshot> = self
            .sessions
            .iter()
            .filter_map(|(dest_addr, entry)| {
                let mmp = entry.mmp()?;
                Some(SessionReportSnapshot {
                    dest: *dest_addr,
                    mode: mmp.mode(),
                    sr_due: mmp.sender.should_send_report(now_ms),
                    rr_due: mmp.receiver.should_send_report(now_ms),
                    mtu_due: mmp.path_mtu.should_send_notification(now_ms),
                    log_due: mmp.should_log(now_ms),
                })
            })
            .collect();

        let actions = self.mmp.plan_session_reports(&snapshots);

        // Drive the planned actions in phase-grouped order (all logs, then the
        // sends in per-session SR/RR/MTU order). Logs run first because the
        // session operator log reads cumulative_packets_sent, which each send
        // advances (send_session_msg -> sender.record_sent); the pre-refactor
        // handler logged during its collect pass, before any send. Each build
        // (`build_report`/`build_notification`, which advance interval/
        // notification state) runs only on its SendSessionReport action, exactly
        // as the pre-refactor collect pass did. Per-destination success/failure
        // is collected for the backoff dedup + failure-log suppression.
        let mut send_results: Vec<SendResult> = Vec::new();
        for action in actions {
            match action {
                MmpAction::LogSession { dest } => {
                    // Resolve the display name exactly as the pre-refactor loop
                    // did (alias, else short_npub from the session's remote key).
                    let session_name = self.names.alias(&dest).cloned().unwrap_or_else(|| {
                        self.sessions
                            .get(&dest)
                            .and_then(SessionEntry::peer_key)
                            .map(|xonly| {
                                fips_core::identity::PeerIdentity::from_pubkey(xonly).short_npub()
                            })
                            .unwrap_or_default()
                    });
                    if let Some(mmp) = self.sessions.get_mut(&dest).and_then(|e| e.mmp_mut()) {
                        Self::log_session_mmp_metrics(&session_name, mmp);
                        mmp.mark_logged(now_ms);
                    }
                }
                MmpAction::SendSessionReport { dest, kind } => {
                    let built = self
                        .sessions
                        .get_mut(&dest)
                        .and_then(|entry| entry.mmp_mut())
                        .and_then(|mmp| match kind {
                            SessionReportKind::Sender => {
                                mmp.sender.build_report(now_ms).map(|sr| {
                                    (
                                        SessionMessageType::SenderReport.to_byte(),
                                        SessionSenderReport::from(&sr).encode(),
                                    )
                                })
                            }
                            SessionReportKind::Receiver => {
                                mmp.receiver.build_report(now_ms).map(|rr| {
                                    (
                                        SessionMessageType::ReceiverReport.to_byte(),
                                        SessionReceiverReport::from(&rr).encode(),
                                    )
                                })
                            }
                            SessionReportKind::PathMtu => {
                                mmp.path_mtu.build_notification(now_ms).map(|mtu_value| {
                                    (
                                        SessionMessageType::PathMtuNotification.to_byte(),
                                        PathMtuNotification::new(mtu_value).encode(),
                                    )
                                })
                            }
                        });

                    let Some((msg_type, body)) = built else {
                        continue;
                    };

                    match self.send_session_msg(&dest, msg_type, &body).await {
                        Ok(()) => send_results.push(SendResult { dest, ok: true }),
                        Err(e) => {
                            // Peek at current failure count for log suppression
                            // (unchanged by the backoff apply, which runs later).
                            let failures = self
                                .sessions
                                .get(&dest)
                                .and_then(|entry| entry.mmp())
                                .map(|mmp| mmp.sender.consecutive_send_failures())
                                .unwrap_or(0);

                            if failures < 3 {
                                debug!(
                                    dest = %self.peer_display_name(&dest),
                                    msg_type,
                                    error = %e,
                                    "Failed to send session MMP report"
                                );
                            } else if failures == 3 {
                                debug!(
                                    dest = %self.peer_display_name(&dest),
                                    "Suppressing further session MMP send failure logs"
                                );
                            }
                            // failures > 3: silently suppressed

                            send_results.push(SendResult { dest, ok: false });
                        }
                    }
                }
                MmpAction::ReapPeer { .. }
                | MmpAction::Heartbeat { .. }
                | MmpAction::SendLinkReport { .. }
                | MmpAction::LogLink { .. } => {}
            }
        }

        // Deduplicate send results per destination (any-ok -> success, all-fail
        // -> failure) and apply the backoff state transition for each dest.
        for update in self.mmp.plan_backoff(&send_results) {
            match update {
                BackoffUpdate::Success { dest } => {
                    if let Some(mmp) = self.sessions.get_mut(&dest).and_then(|e| e.mmp_mut()) {
                        let prev = mmp.sender.record_send_success();
                        if prev > 3 {
                            debug!(
                                dest = %self.peer_display_name(&dest),
                                consecutive_failures = prev,
                                "Resumed session MMP reporting"
                            );
                        }
                    }
                }
                BackoffUpdate::Failure { dest } => {
                    if let Some(mmp) = self.sessions.get_mut(&dest).and_then(|e| e.mmp_mut()) {
                        mmp.sender.record_send_failure();
                    }
                }
            }
        }
    }

    /// Emit periodic session MMP metrics.
    fn log_session_mmp_metrics(session_name: &str, mmp: &MmpSessionState) {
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

        debug!(
            session = %session_name,
            rtt = %rtt_str,
            loss = %loss_str,
            jitter = format_args!("{:.1}ms", jitter_ms),
            goodput = %format_throughput(m.goodput_bps()),
            mtu = mmp.path_mtu.last_observed_mtu(),
            tx_pkts = mmp.sender.cumulative_packets_sent(),
            rx_pkts = mmp.receiver.cumulative_packets_recv(),
            "MMP session metrics"
        );
    }

    /// Emit a teardown log summarizing lifetime session MMP metrics.
    pub(in crate::node) fn log_session_mmp_teardown(session_name: &str, mmp: &MmpSessionState) {
        let m = &mmp.metrics;
        let jitter_ms = mmp.receiver.jitter_us() as f64 / 1000.0;

        let rtt_str = match m.srtt_ms() {
            Some(rtt) => format!("{:.1}ms", rtt),
            None => "n/a".to_string(),
        };
        let loss_str = format!("{:.1}%", m.loss_rate() * 100.0);

        debug!(
            session = %session_name,
            rtt = %rtt_str,
            loss = %loss_str,
            jitter = format_args!("{:.1}ms", jitter_ms),
            etx = format_args!("{:.2}", m.etx),
            goodput = %format_throughput(m.goodput_bps()),
            send_mtu = mmp.path_mtu.current_mtu(),
            observed_mtu = mmp.path_mtu.last_observed_mtu(),
            tx_pkts = mmp.sender.cumulative_packets_sent(),
            tx_bytes = mmp.sender.cumulative_bytes_sent(),
            rx_pkts = mmp.receiver.cumulative_packets_recv(),
            rx_bytes = mmp.receiver.cumulative_bytes_recv(),
            "MMP session teardown"
        );
    }

    /// Handle an incoming session-layer SenderReport (msg_type 0x11).
    ///
    /// Informational only — the peer is telling us about what they sent.
    /// Logged but not used for metrics (same pattern as link-layer).
    pub(super) fn handle_session_sender_report(&mut self, src_addr: &NodeAddr, body: &[u8]) {
        let sr = match SessionSenderReport::decode(body) {
            Ok(sr) => sr,
            Err(e) => {
                debug!(src = %self.peer_display_name(src_addr), error = %e, "Malformed SessionSenderReport");
                return;
            }
        };

        trace!(
            src = %self.peer_display_name(src_addr),
            cum_pkts = sr.cumulative_packets_sent,
            interval_bytes = sr.interval_bytes_sent,
            "Received SessionSenderReport"
        );
    }

    /// Handle an incoming session-layer ReceiverReport (msg_type 0x12),
    /// authenticated under the epoch `tag`.
    ///
    /// The peer is telling us about what they received from us. We feed
    /// this to our metrics to compute RTT, loss rate, and trend indicators.
    /// A report sealed under the epoch a cutover retired describes this
    /// node's frames of that epoch, and is dropped rather than judged
    /// against the new epoch's metrics.
    pub(super) fn handle_session_receiver_report(
        &mut self,
        src_addr: &NodeAddr,
        tag: EpochTag,
        body: &[u8],
    ) {
        let session_rr = match SessionReceiverReport::decode(body) {
            Ok(rr) => rr,
            Err(e) => {
                debug!(src = %self.peer_display_name(src_addr), error = %e, "Malformed SessionReceiverReport");
                return;
            }
        };

        // Convert to link-layer ReceiverReport for MmpMetrics processing
        let rr: ReceiverReport = ReceiverReport::from(&session_rr);
        // Counters of messages that never left must reach the metrics before
        // the report that covers them.
        self.drain_unsent();

        let now = Self::session_now();
        let peer_name = self.peer_display_name(src_addr);
        let entry = match self.sessions.get_mut(src_addr) {
            Some(e) => e,
            None => {
                debug!(src = %peer_name, "SessionReceiverReport for unknown session");
                self.stats_mut()
                    .record_reject(RejectReason::Session(SessionReject::UnknownSession));
                return;
            }
        };

        let our_timestamp_ms = entry.session_timestamp(now);
        let sent = entry.send_counter();

        let Some(mmp) = entry.epoch_mmp(tag) else {
            trace!(src = %peer_name, "SessionReceiverReport under a retired epoch, dropped");
            return;
        };

        let (_first_rtt, rr_log) = mmp.metrics.process_receiver_report(
            &rr,
            sent,
            our_timestamp_ms,
            crate::time::mono_ms(),
        );
        // Re-emit the operator trace the core used to log mid-decision.
        crate::node::handlers::mmp::log_rr_outcome(&peer_name, &rr, our_timestamp_ms, rr_log);

        // Feed SRTT back to sender/receiver report interval tuning (session-layer bounds)
        if let Some(srtt_ms) = mmp.metrics.srtt_ms() {
            let srtt_us = (srtt_ms * 1000.0) as i64;
            mmp.sender.update_report_interval_with_bounds(
                srtt_us,
                MIN_SESSION_REPORT_INTERVAL_MS,
                MAX_SESSION_REPORT_INTERVAL_MS,
            );
            mmp.receiver.update_report_interval_with_bounds(
                srtt_us,
                MIN_SESSION_REPORT_INTERVAL_MS,
                MAX_SESSION_REPORT_INTERVAL_MS,
            );
            // Also update PathMtu notification interval from SRTT
            mmp.path_mtu.update_interval_from_srtt(srtt_ms);
        }

        // Update reverse delivery ratio from our own receiver state, using per-interval deltas.
        let our_recv_packets = mmp.receiver.cumulative_packets_recv();
        let peer_highest = mmp.receiver.highest_counter();
        mmp.metrics
            .update_reverse_delivery(our_recv_packets, peer_highest);

        trace!(
            src = %peer_name,
            rtt_ms = ?mmp.metrics.srtt_ms(),
            loss = format_args!("{:.1}%", mmp.metrics.loss_rate() * 100.0),
            "Processed SessionReceiverReport"
        );
    }

    /// Handle an incoming PathMtuNotification (msg_type 0x13).
    ///
    /// The destination is telling us the path MTU has changed.
    /// Apply source-side rules (decrease immediate, increase validated).
    pub(in crate::node) fn handle_session_path_mtu_notification(
        &mut self,
        src_addr: &NodeAddr,
        body: &[u8],
    ) {
        let notif = match PathMtuNotification::decode(body) {
            Ok(n) => n,
            Err(e) => {
                debug!(src = %self.peer_display_name(src_addr), error = %e, "Malformed PathMtuNotification");
                return;
            }
        };

        let peer_name = self.peer_display_name(src_addr);
        let entry = match self.sessions.get_mut(src_addr) {
            Some(e) => e,
            None => {
                debug!(src = %peer_name, "PathMtuNotification for unknown session");
                self.stats_mut()
                    .record_reject(RejectReason::Session(SessionReject::UnknownSession));
                return;
            }
        };

        // Session MMP runs only on an established session, so its peer has a
        // proven key.
        let peer_key = entry
            .key()
            .map(|k| crate::ipv6tun::link::PeerKey::from_xonly(&k));
        let Some(mmp) = entry.mmp_mut() else {
            return;
        };

        // `apply_notification` refuses a sub-floor value, but it returns the
        // same `false` it returns for the ordinary "no change" case, which is
        // the common one. Test the floor here so the refusal is visible: this
        // arrives on the decrypted service-payload path, so a value this low
        // means an authenticated peer we hold a session with is sending
        // something unusable.
        if notif.path_mtu < crate::proto::mmp::MIN_ACTIONABLE_PATH_MTU {
            warn!(
                src = %peer_name,
                reported_mtu = notif.path_mtu,
                floor = crate::proto::mmp::MIN_ACTIONABLE_PATH_MTU,
                "PathMtuNotification reports a path MTU below the actionable floor; ignoring"
            );
            self.metrics.errors.path_mtu_notif_below_floor.inc();
            return;
        }

        let old_mtu = mmp.path_mtu.current_mtu();
        let changed = mmp
            .path_mtu
            .apply_notification(notif.path_mtu, crate::time::mono_ms());
        let new_mtu = mmp.path_mtu.current_mtu();

        if !changed {
            return;
        }

        debug!(
            src = %peer_name,
            old_mtu,
            new_mtu,
            "Path MTU changed via notification"
        );

        // Mirror the new effective MTU into the Ipv6Address-keyed lookup, which
        // publishes it to the IPv6 adapter's TCP MSS clamp. Without this, new
        // TCP flows opened on a path the proactive end-to-end echo has
        // already tightened keep getting clamped by the staler discovery-
        // time value until a reactive MtuExceeded happens to fire. Keep the
        // tighter of existing-or-new — never loosen the clamp.
        let fips_addr = fips_core::identity::Ipv6Address::from_node_addr(src_addr);
        // Read existing, decide, and apply the write in one step on the
        // receive loop, so the keep-tighter update stays atomic.
        let prior = self.path_mtu_lookup.get(&fips_addr).copied();
        let actions = self
            .fsp
            .plan_path_mtu_tighten(fips_addr, prior.map(|e| e.mtu), new_mtu);
        if actions.is_empty() {
            debug!(
                dest = %peer_name,
                fips_addr = %fips_addr,
                new_mtu,
                existing = prior.map(|e| e.mtu).unwrap_or(new_mtu),
                "PathMtuNotification: keeping tighter existing path_mtu_lookup value"
            );
        }
        for action in actions {
            if let FspAction::TightenPathMtuLookup { fips_addr, mtu } = action {
                // Held, not expiring. This value arrives inside a
                // session, and a session's teardown or a PathBroken
                // naming it already releases the entry. A deadline here
                // would instead recreate the gap this mirror exists to
                // close: a peer repeating an identical value on a stable
                // path takes the unchanged early-return above and never
                // rewrites the entry, so an expiring one would vanish
                // and stay gone.
                let held = crate::node::path_mtu::PathMtuEntry::held(mtu);
                debug_assert!(peer_key.is_some(), "a session path MTU with no peer key");
                match peer_key {
                    Some(key) => self.path_mtu_lookup.insert(fips_addr, key, held),
                    None => self.path_mtu_lookup.insert_unkeyed(fips_addr, held),
                };
                debug!(
                    dest = %peer_name,
                    fips_addr = %fips_addr,
                    new_mtu,
                    prior = ?prior,
                    map_len = self.path_mtu_lookup.len(),
                    "PathMtuNotification: tightened path_mtu_lookup"
                );
            }
        }
    }
}
