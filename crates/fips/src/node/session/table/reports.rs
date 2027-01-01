//! What the sessions measure: when their reports are sent, what the peers'
//! reports change, and the periodic line about it all.

use super::Sessions;
use crate::node::reject::SessionReject;
use crate::node::session::effect::{
    Ask, Metrics, ReportKind, SessionCount, SessionEffect, SessionNote, SessionStep,
};
use crate::node::session::host::millis;
use crate::node::session::{SealFailure, SealedFrame, SessionEntry, SessionInstant};
use crate::proto::fsp::SessionMessageType;
use crate::proto::mmp::{
    MAX_SESSION_REPORT_INTERVAL_MS, MIN_ACTIONABLE_PATH_MTU, MIN_SESSION_REPORT_INTERVAL_MS,
    MmpMode, MmpSessionState, PathMtuNotification, ReceiverReport, RrLog, SessionReceiverReport,
    SessionSenderReport,
};
use fips_core::identity::NodeAddr;
use fips_core::proto::rekey::EpochTag;
use fips_core::utils::counts::Counts;
use fips_core::utils::verdict::{Cause, Verdict};
use secp256k1::XOnlyPublicKey;

/// How many ticks in a row whose reports all failed have a line for each. The
/// next one says that no more will.
const FAILURES_LOGGED: u32 = 3;

/// What a peer's report on this node's messages came to.
pub(in crate::node) struct Heard {
    /// When it was taken, by this node's own timestamps.
    pub(in crate::node) our_timestamp_ms: u32,
    /// What became of the round trip it carried, or why it was not taken.
    pub(in crate::node) outcome: RrLog,
    /// The round trip as smoothed since, in milliseconds.
    pub(in crate::node) srtt_ms: Option<f64>,
    /// The share of this node's messages lost.
    pub(in crate::node) loss: f64,
}

/// Why a peer's report on this node's messages is not looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum Unheard {
    /// There is no session with it.
    NoSession,
    /// It was sealed under an epoch that is no longer measured.
    Retired,
}

/// What a path MTU that a peer reports on its session comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum Notified {
    /// Nothing: there is no session with it.
    NoSession,
    /// Nothing: it is too small to be one.
    BelowFloor,
    /// The session's estimate stays as it was, or there is none.
    Unchanged,
    /// The estimate of the session with the peer, whose key this is, changed.
    Changed {
        /// The peer's key.
        key: Option<XOnlyPublicKey>,
        /// From this.
        old: u16,
        /// To this.
        new: u16,
    },
}

impl Sessions {
    /// The reports due at a tick that begins at `now_ms`, after the periodic
    /// lines.
    ///
    /// Every line comes before the first report, since a report is a packet
    /// the line would count. Which reports are due is settled here for all
    /// sessions; each is built when its turn to be sent comes. By its mode a
    /// session sends both reports (`Full`), only the one on what it receives
    /// (`Lightweight`), or neither (`Minimal`); the path MTU is told in all.
    #[must_use]
    pub(super) fn reports(&mut self, now_ms: u64) -> Vec<SessionEffect> {
        // What a tick whose event was dropped had left says nothing of this.
        self.reported.clear();
        let mut effects = Vec::new();
        let mut sends = Vec::new();
        for (dest, entry) in &mut self.table {
            let Some(mmp) = entry.mmp_mut() else {
                continue;
            };
            if mmp.should_log(now_ms) {
                let line = SessionNote::Metrics(Box::new(metrics(*dest, mmp)));
                effects.push(SessionEffect::Note(line));
                mmp.mark_logged(now_ms);
            }
            let mode = mmp.mode();
            let ours = mode == MmpMode::Full && mmp.sender.should_send_report(now_ms);
            let theirs = mode != MmpMode::Minimal && mmp.receiver.should_send_report(now_ms);
            let mtu = mmp.path_mtu.should_send_notification(now_ms);
            let due = [
                (ReportKind::OurSends, ours),
                (ReportKind::TheirSends, theirs),
                (ReportKind::PathMtu, mtu),
            ];
            for (kind, _) in due.into_iter().filter(|(_, due)| *due) {
                let dest = *dest;
                sends.push(SessionEffect::Send(Ask::Report { dest, kind, now_ms }));
            }
        }
        if !sends.is_empty() {
            sends.push(SessionEffect::Step(SessionStep::Settle));
        }
        effects.extend(sends);
        effects
    }

    /// The report `kind` to `dest` for the tick that began at `now_ms`, by its
    /// message type, sealed at `now`. `None` if there is nothing to report.
    pub(super) fn report(
        &mut self,
        dest: &NodeAddr,
        kind: ReportKind,
        now_ms: u64,
        now: SessionInstant,
    ) -> Option<(u8, Result<SealedFrame, SealFailure>)> {
        let entry = self.table.get_mut(dest)?;
        let mmp = entry.mmp_mut()?;
        let (of, body) = match kind {
            ReportKind::OurSends => {
                let report = mmp.sender.build_report(now_ms)?;
                let body = SessionSenderReport::from(&report).encode();
                (SessionMessageType::SenderReport, body)
            }
            ReportKind::TheirSends => {
                let report = mmp.receiver.build_report(now_ms)?;
                let body = SessionReceiverReport::from(&report).encode();
                (SessionMessageType::ReceiverReport, body)
            }
            ReportKind::PathMtu => {
                let mtu = mmp.path_mtu.build_notification(now_ms)?;
                let body = PathMtuNotification::new(mtu).encode();
                (SessionMessageType::PathMtuNotification, body)
            }
        };
        let of = of.to_byte();
        Some((of, entry.seal_frame(now, 0, of, &body)))
    }

    /// Take what became of a report to `dest`, of message type `of`.
    ///
    /// The count of failed ticks goes up once the tick is over, so every
    /// report of one tick has the same line or none.
    pub(super) fn report_sent(
        &mut self,
        dest: NodeAddr,
        of: u8,
        verdict: Verdict,
    ) -> Vec<SessionEffect> {
        let good = self.reported.entry(dest).or_default();
        let error: Cause = match verdict {
            Verdict::Accepted => {
                *good = true;
                return Vec::new();
            }
            Verdict::Refused(error) => error,
        };
        let mmp = self.table.get(&dest).and_then(SessionEntry::mmp);
        let failures = mmp.map_or(0, |mmp| mmp.sender.consecutive_send_failures());
        let line = match failures {
            0..FAILURES_LOGGED => SessionNote::ReportFailed(dest, of, error),
            FAILURES_LOGGED => SessionNote::ReportsSuppressed(dest),
            _ => return Vec::new(),
        };
        vec![SessionEffect::Note(line)]
    }

    /// Count the tick for each destination a report was sent to: as a good one
    /// if any was, and as a failed one, which spaces this node's reports out,
    /// if none was.
    pub(super) fn settle_reports(&mut self) -> Vec<SessionEffect> {
        let mut lines = Vec::new();
        for (dest, good) in std::mem::take(&mut self.reported) {
            let entry = self.table.get_mut(&dest);
            let Some(mmp) = entry.and_then(SessionEntry::mmp_mut) else {
                continue;
            };
            if !good {
                mmp.sender.record_send_failure();
                continue;
            }
            let failures = mmp.sender.record_send_success();
            if failures > FAILURES_LOGGED {
                let line = SessionNote::ReportsResumed(dest, failures);
                lines.push(SessionEffect::Note(line));
            }
        }
        lines
    }

    // === What the peers report ===

    /// Take the report `rr` of the peer `src` on what it received of this
    /// node's, authenticated under the epoch `tag`, at `now`. It gives the
    /// round trip and the loss, and the round trip sets how often this node
    /// reports.
    ///
    /// One sealed under the epoch a cutover retired is about this node's
    /// messages of that epoch, and is not judged by the counters of the new
    /// one. The counters of messages that never left must have been given to
    /// [`Self::unsent`] before, or the report shows them as lost.
    pub(in crate::node) fn report_heard(
        &mut self,
        src: &NodeAddr,
        tag: EpochTag,
        rr: &ReceiverReport,
        now: SessionInstant,
    ) -> Result<Heard, Unheard> {
        let Some(entry) = self.table.get_mut(src) else {
            self.stats.record_reject(SessionReject::UnknownSession);
            return Err(Unheard::NoSession);
        };
        let our_timestamp_ms = entry.session_timestamp(now);
        let sent = entry.send_counter();
        let mmp = entry.epoch_mmp(tag).ok_or(Unheard::Retired)?;
        let metrics = &mut mmp.metrics;
        let (_, outcome) = metrics.process_receiver_report(rr, sent, our_timestamp_ms, millis(now));
        if let Some(srtt_ms) = metrics.srtt_ms() {
            let srtt_us = (srtt_ms * 1000.0) as i64;
            let (min, max) = (
                MIN_SESSION_REPORT_INTERVAL_MS,
                MAX_SESSION_REPORT_INTERVAL_MS,
            );
            mmp.sender
                .update_report_interval_with_bounds(srtt_us, min, max);
            mmp.receiver
                .update_report_interval_with_bounds(srtt_us, min, max);
            mmp.path_mtu.update_interval_from_srtt(srtt_ms);
        }
        // The delivery the other way is this node's own to measure, since the
        // last report.
        let received = mmp.receiver.cumulative_packets_recv();
        let highest = mmp.receiver.highest_counter();
        metrics.update_reverse_delivery(received, highest);
        Ok(Heard {
            our_timestamp_ms,
            outcome,
            srtt_ms: metrics.srtt_ms(),
            loss: metrics.loss_rate(),
        })
    }

    /// Take the path MTU `mtu` that the peer `src` reports on its session at
    /// `now`: less than the estimate is taken at once, and more once it has
    /// been said often enough. One too small to be a path MTU comes from a
    /// peer that is misconfigured or misbehaves, and is counted, since the
    /// session is authenticated.
    pub(in crate::node) fn mtu_notified(
        &mut self,
        src: &NodeAddr,
        mtu: u16,
        now: SessionInstant,
        counts: &impl Counts<SessionCount>,
    ) -> Notified {
        let Some(entry) = self.table.get_mut(src) else {
            self.stats.record_reject(SessionReject::UnknownSession);
            return Notified::NoSession;
        };
        let key = entry.key();
        let Some(mmp) = entry.mmp_mut() else {
            return Notified::Unchanged;
        };
        if mtu < MIN_ACTIONABLE_PATH_MTU {
            counts.count(SessionCount::ReportedMtuBelowFloor);
            return Notified::BelowFloor;
        }
        let old = mmp.path_mtu.current_mtu();
        if !mmp.path_mtu.apply_notification(mtu, millis(now)) {
            return Notified::Unchanged;
        }
        let new = mmp.path_mtu.current_mtu();
        Notified::Changed { key, old, new }
    }
}

/// What the periodic line of the session to `dest` says.
fn metrics(dest: NodeAddr, mmp: &MmpSessionState) -> Metrics {
    let m = &mmp.metrics;
    let (rtt, loss) = (&m.rtt_trend, &m.loss_trend);
    Metrics {
        dest,
        rtt_ms: rtt.initialized().then(|| rtt.long() / 1000.0),
        loss: loss.initialized().then(|| loss.long()),
        jitter_ms: mmp.receiver.jitter_us() as f64 / 1000.0,
        goodput: m.goodput_bps(),
        mtu: mmp.path_mtu.last_observed_mtu(),
        sent: mmp.sender.cumulative_packets_sent(),
        received: mmp.receiver.cumulative_packets_recv(),
    }
}
