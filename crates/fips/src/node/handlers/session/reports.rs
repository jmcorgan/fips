//! Session-layer measurements: the reports as they fall due and as they arrive,
//! the line about a session that ended, and the path MTU a peer reports.

use crate::ipv6tun::link::PeerKey;
use crate::node::Node;
use crate::node::handlers::mmp::{format_throughput, log_rr_outcome};
use crate::node::session::{Notified, SessionEvent, Unheard};
use crate::proto::mmp::{
    MIN_ACTIONABLE_PATH_MTU, MmpSessionState, PathMtuNotification, ReceiverReport,
    SessionReceiverReport, SessionSenderReport,
};
use fips_core::identity::NodeAddr;
use fips_core::node::path_mtus::Write;
use fips_core::proto::rekey::EpochTag;

impl Node {
    /// Send the session reports that are due, after the periodic lines. Called
    /// from the tick handler.
    pub(in crate::node) async fn check_session_mmp_reports(&mut self) {
        let now_ms = crate::time::mono_ms();
        self.tell_sessions(SessionEvent::Reports { now_ms }).await;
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
    /// What it changes is decided by `Sessions::report_heard`.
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

        let heard = self
            .sessions
            .report_heard(src_addr, tag, &rr, Self::session_now());
        let peer_name = self.peer_display_name(src_addr);
        let heard = match heard {
            Ok(heard) => heard,
            Err(Unheard::NoSession) => {
                debug!(src = %peer_name, "SessionReceiverReport for unknown session");
                return;
            }
            Err(Unheard::Retired) => {
                trace!(src = %peer_name, "SessionReceiverReport under a retired epoch, dropped");
                return;
            }
        };
        log_rr_outcome(&peer_name, &rr, heard.our_timestamp_ms, heard.outcome);
        trace!(
            src = %peer_name,
            rtt_ms = ?heard.srtt_ms,
            loss = format_args!("{:.1}%", heard.loss * 100.0),
            "Processed SessionReceiverReport"
        );
    }

    /// Handle an incoming PathMtuNotification (msg_type 0x13).
    ///
    /// The destination is telling us the path MTU has changed. What that changes
    /// is decided by `Sessions::mtu_notified`.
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

        let now = Self::session_now();
        let notified = self
            .sessions
            .mtu_notified(src_addr, notif.path_mtu, now, &*self.metrics);
        let peer_name = self.peer_display_name(src_addr);
        let (key, old_mtu, new_mtu) = match notified {
            Notified::Changed { key, old, new } => (key, old, new),
            Notified::Unchanged => return,
            Notified::NoSession => {
                debug!(src = %peer_name, "PathMtuNotification for unknown session");
                return;
            }
            Notified::BelowFloor => {
                warn!(
                    src = %peer_name,
                    reported_mtu = notif.path_mtu,
                    floor = MIN_ACTIONABLE_PATH_MTU,
                    "PathMtuNotification reports a path MTU below the actionable floor; ignoring"
                );
                return;
            }
        };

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
        let peer_key = key.map(|key| PeerKey::from_xonly(&key));
        let (write, news) = self.path_mtus.tighten(fips_addr, peer_key, new_mtu);
        self.runtime.adapter.tell(news);
        match write {
            Write::Kept { existing } => debug!(
                dest = %peer_name,
                fips_addr = %fips_addr,
                new_mtu,
                existing,
                "PathMtuNotification: keeping tighter existing path_mtu_lookup value"
            ),
            Write::Wrote { prior, len } => debug!(
                dest = %peer_name,
                fips_addr = %fips_addr,
                new_mtu,
                prior = ?prior,
                map_len = len,
                "PathMtuNotification: tightened path_mtu_lookup"
            ),
        }
    }
}
