//! Derived MMP metrics (sans-IO).
//!
//! Sender-side derived metrics (RTT, loss, goodput, ETX, trends) computed from
//! incoming `ReceiverReport`s, plus the [`RrLog`] observability outcome returned
//! to the shell so the operator `trace!` points can fire there rather than
//! mid-decision. All time inputs are injected `u64` milliseconds.

use super::MAX_UNSENT_HELD;
use super::algorithms::{DualEwma, SrttEstimator, compute_etx};
use super::wire::ReceiverReport;
use alloc::collections::VecDeque;

// ============================================================================
// ReceiverReport processing outcome (observability hoisted to the shell)
// ============================================================================

/// The observability outcome of [`MmpMetrics::process_receiver_report`], returned
/// so the async shell can emit the operator `trace!` points that used to live
/// mid-decision (per the sans-IO rule that migrated code carries no `tracing`).
///
/// Exactly one variant applies per call; the shell has the incoming report and
/// our timestamp, so this only carries the values the shell cannot otherwise
/// reconstruct (the previous cumulative snapshot / the derived RTT).
pub enum RrLog {
    /// No RTT log point fires (the report carried no timestamp echo).
    None,
    /// The report was ignored as stale/duplicate. Carries the previous
    /// cumulative snapshot for the operator trace.
    Stale {
        prev_highest: u64,
        prev_packets: u64,
        prev_bytes: u64,
    },
    /// A valid RTT sample was taken; carries the derived RTT and the SRTT as it
    /// stood **before** this sample was folded in (matching the original log,
    /// which read `srtt` before `update`).
    RttSample { rtt_ms: u32, srtt_ms: f64 },
    /// The report carried an echo but the derived RTT was invalid (wrapped /
    /// non-positive).
    InvalidRtt,
    /// The report was refused: it claims a highest counter at or above
    /// `sent`, the next counter this session would send. It describes
    /// another session or is false, so it moved no metric and did not become
    /// the reference for later deltas.
    Overclaim { sent: u64 },
}

impl RrLog {
    /// Whether the report was refused rather than taken: a stale or
    /// duplicate report, or one claiming counters never sent.
    pub fn refused(&self) -> bool {
        matches!(self, Self::Stale { .. } | Self::Overclaim { .. })
    }
}

// ============================================================================
// MmpMetrics (derived metrics)
// ============================================================================

/// Derived MMP metrics, updated from incoming ReceiverReports.
///
/// This lives on the sender side: when we receive a ReceiverReport from
/// our peer describing what they observed about our traffic, we process
/// it here to compute RTT, loss, goodput, and trend indicators.
pub struct MmpMetrics {
    /// Smoothed RTT from timestamp echo.
    pub srtt: SrttEstimator,

    /// Dual EWMA trend detectors.
    pub rtt_trend: DualEwma,
    pub loss_trend: DualEwma,
    pub goodput_trend: DualEwma,
    pub jitter_trend: DualEwma,
    pub etx_trend: DualEwma,

    /// Forward delivery ratio (what fraction of our frames the peer received).
    pub delivery_ratio_forward: f64,
    /// Reverse delivery ratio (set when we compute from our own receiver state).
    pub delivery_ratio_reverse: f64,
    /// ETX computed from bidirectional delivery ratios.
    pub etx: f64,

    /// Smoothed goodput in bytes/sec (forward direction: what the peer received from us).
    pub goodput_bps: f64,

    // --- State for delta computation ---
    /// Previous ReceiverReport's cumulative counters (for computing interval deltas).
    prev_rr_cum_packets: u64,
    prev_rr_cum_bytes: u64,
    prev_rr_highest_counter: u64,
    prev_rr_ecn_ce: u32,
    prev_rr_reorder: u32,
    /// Time (injected `u64` ms) of previous ReceiverReport (for goodput rate).
    prev_rr_ms: Option<u64>,
    /// Whether we have a previous ReceiverReport for delta computation.
    has_prev_rr: bool,

    // --- Counters used for frames that never left this node ---
    /// Such counters of the current session above the reference report's
    /// highest counter (all of them before the first report), ascending.
    /// The next accepted report takes those it covers out of its span.
    unsent: VecDeque<u64>,
    /// Such counters of the current session at or below the reference
    /// report's highest counter: the ones accepted reports took out.
    unsent_settled: u64,
    /// Such counters recorded over the metrics' life, whatever came of them.
    unsent_total: u64,

    // --- State for reverse delivery ratio delta computation ---
    /// Previous reverse-side cumulative packets received (our receiver state).
    prev_reverse_packets: u64,
    /// Previous reverse-side highest counter (our receiver state).
    prev_reverse_highest: u64,
    /// Whether we have a previous reverse-side snapshot for delta computation.
    has_prev_reverse: bool,

    // --- Report-processing counters (in-memory process state only) ---
    /// ReceiverReports that arrived at all, counted before the stale/duplicate
    /// early return. A diagnostic that reads only the accepted-sample count
    /// cannot tell "nothing came back" from "nothing usable came back", and
    /// those mean opposite things about reverse-path reachability.
    reports_seen: u64,
    /// Reports that produced an accepted RTT sample (`rtt_ms > 0`).
    rtt_samples: u64,
    /// Echoes whose derived RTT truncated to 0 ms, or to -1 ms when both
    /// ends' truncation falls that way — the expected outcome on loopback and
    /// same-host meshes, not a fault.
    rtt_zero: u64,
    /// Echoes whose arithmetic failed: the session-relative timestamp wrapped,
    /// or the peer echoed a bogus or stale value. A real anomaly.
    rtt_arith_fail: u64,
    /// The most recent accepted per-exchange RTT in ms, which the SRTT
    /// estimator otherwise smooths away.
    last_rtt_ms: Option<u32>,
}

impl MmpMetrics {
    /// Reset state derived from ReceiverReport counters for rekey cutover.
    ///
    /// The new session starts with counter 0, so the prev_rr deltas must
    /// be reset to avoid computing bogus loss/goodput from the counter
    /// discontinuity. RTT (SRTT) is preserved since it remains valid.
    pub fn reset_for_rekey(&mut self) {
        self.prev_rr_cum_packets = 0;
        self.prev_rr_cum_bytes = 0;
        self.prev_rr_highest_counter = 0;
        self.prev_rr_ecn_ce = 0;
        self.prev_rr_reorder = 0;
        self.prev_rr_ms = None;
        self.has_prev_rr = false;
        self.delivery_ratio_forward = 1.0;
        self.unsent.clear();
        self.unsent_settled = 0;
        self.prev_reverse_packets = 0;
        self.prev_reverse_highest = 0;
        self.has_prev_reverse = false;
        // Keep srtt, etx, trends, goodput_bps — they'll refresh from data
    }

    /// Metrics with no sample yet: delivery ratios and ETX at their ideal
    /// values, and the SRTT estimator and every trend empty.
    pub fn new() -> Self {
        Self {
            srtt: SrttEstimator::new(),
            rtt_trend: DualEwma::new(),
            loss_trend: DualEwma::new(),
            goodput_trend: DualEwma::new(),
            jitter_trend: DualEwma::new(),
            etx_trend: DualEwma::new(),
            delivery_ratio_forward: 1.0,
            delivery_ratio_reverse: 1.0,
            etx: 1.0,
            goodput_bps: 0.0,
            prev_rr_cum_packets: 0,
            prev_rr_cum_bytes: 0,
            prev_rr_highest_counter: 0,
            prev_rr_ecn_ce: 0,
            prev_rr_reorder: 0,
            prev_rr_ms: None,
            has_prev_rr: false,
            unsent: VecDeque::new(),
            unsent_settled: 0,
            unsent_total: 0,
            prev_reverse_packets: 0,
            prev_reverse_highest: 0,
            has_prev_reverse: false,
            reports_seen: 0,
            rtt_samples: 0,
            rtt_zero: 0,
            rtt_arith_fail: 0,
            last_rtt_ms: None,
        }
    }

    /// Record that this session used `counter` for a frame that never left
    /// this node: the send failed, or the frame was dropped before it.
    ///
    /// The peer sees such a counter as a gap, which is not path loss, so the
    /// report that covers it takes it out of its counter span. A counter at
    /// or below the reference report's highest counter has been judged
    /// already and is only counted.
    pub fn record_unsent(&mut self, counter: u64) {
        self.unsent_total += 1;
        if self.has_prev_rr && counter <= self.prev_rr_highest_counter {
            return;
        }
        if self.unsent.len() >= MAX_UNSENT_HELD {
            return;
        }
        // Counters are recorded mostly in order; a late one from an
        // off-task sender is placed by search.
        if let Err(at) = self.unsent.binary_search(&counter) {
            self.unsent.insert(at, counter);
        }
    }

    /// Take out of the held unsent counters those at or below `highest`,
    /// settling them, and return how many there were.
    fn settle_unsent(&mut self, highest: u64) -> u64 {
        let mut covered = 0;
        while self.unsent.front().is_some_and(|&c| c <= highest) {
            self.unsent.pop_front();
            covered += 1;
        }
        self.unsent_settled += covered;
        covered
    }

    /// Process an incoming ReceiverReport (from the peer about our traffic).
    ///
    /// `sent` is the next counter this session would send: the peer cannot
    /// have received a counter at or above it. (The report's cumulative
    /// packet and byte counts run across sessions, so they have no such
    /// bound.) `our_timestamp_ms` is the current session-relative time in ms
    /// (for RTT). `now_ms` is the injected monotonic time in ms (for goodput
    /// rate).
    ///
    /// Returns `(first_srtt, log)`: `first_srtt` is `true` if this report
    /// produced the first SRTT measurement (transition from uninitialized to
    /// initialized); `log` is the [`RrLog`] observability outcome the shell
    /// emits (the `tracing` that used to fire here now lives shell-side).
    pub fn process_receiver_report(
        &mut self,
        rr: &ReceiverReport,
        sent: u64,
        our_timestamp_ms: u32,
        now_ms: u64,
    ) -> (bool, RrLog) {
        let had_srtt = self.srtt.initialized();
        // Counted before the returns below: this counter means "a report
        // arrived at all", not "a report was useful".
        self.reports_seen += 1;

        // A report about counters this session has not used yet describes
        // another session (a rekey race) or is false. Taken, it would clamp
        // ETX and, as the reference, make every later honest report look
        // regressed until the send counter passed the claim.
        if rr.highest_counter >= sent {
            return (false, RrLog::Overclaim { sent });
        }

        if self.has_prev_rr {
            let counters_regressed = rr.highest_counter < self.prev_rr_highest_counter
                || rr.cumulative_packets_recv < self.prev_rr_cum_packets
                || rr.cumulative_bytes_recv < self.prev_rr_cum_bytes
                || rr.ecn_ce_count < self.prev_rr_ecn_ce
                || rr.cumulative_reorder_count < self.prev_rr_reorder;
            let duplicate_counters = rr.highest_counter == self.prev_rr_highest_counter
                && rr.cumulative_packets_recv == self.prev_rr_cum_packets
                && rr.cumulative_bytes_recv == self.prev_rr_cum_bytes
                && rr.ecn_ce_count == self.prev_rr_ecn_ce
                && rr.cumulative_reorder_count == self.prev_rr_reorder;
            // Safe to drop: reports are only built after interval data, so
            // a fresh report always advances at least one cumulative counter.
            if counters_regressed || duplicate_counters {
                return (
                    false,
                    RrLog::Stale {
                        prev_highest: self.prev_rr_highest_counter,
                        prev_packets: self.prev_rr_cum_packets,
                        prev_bytes: self.prev_rr_cum_bytes,
                    },
                );
            }
        }

        let mut log = RrLog::None;

        // --- RTT from timestamp echo ---
        // RTT = now - echoed_timestamp - dwell_time
        if rr.timestamp_echo > 0 {
            let echo_ms = rr.timestamp_echo;
            let dwell_ms = u32::from(rr.dwell_time);
            let rtt_sample_ms = echo_ms
                .checked_add(dwell_ms)
                .and_then(|send_done_ms| our_timestamp_ms.checked_sub(send_done_ms));

            match rtt_sample_ms {
                Some(rtt_ms) if rtt_ms > 0 => {
                    let rtt_us = (rtt_ms as i64) * 1000;
                    // Capture SRTT before folding in this sample (the original
                    // trace read `srtt` before `update`).
                    let srtt_ms = self.srtt.srtt_us() as f64 / 1000.0;
                    log = RrLog::RttSample { rtt_ms, srtt_ms };
                    self.rtt_samples += 1;
                    self.last_rtt_ms = Some(rtt_ms);
                    self.srtt.update(rtt_us);
                    self.rtt_trend.update(rtt_us as f64);
                }
                Some(_) => {
                    // A sample that truncated to 0 ms: sub-millisecond path.
                    self.rtt_zero += 1;
                    log = RrLog::InvalidRtt;
                }
                // Each end truncates to whole ms, so an honest sub-ms round
                // trip can come out at -1: sub-millisecond, not a bad echo.
                None if echo_ms
                    .checked_add(dwell_ms)
                    .is_some_and(|done| our_timestamp_ms.checked_add(1) == Some(done)) =>
                {
                    self.rtt_zero += 1;
                    log = RrLog::InvalidRtt;
                }
                None => {
                    // `checked_add` / `checked_sub` failed: wrapped or bogus.
                    self.rtt_arith_fail += 1;
                    log = RrLog::InvalidRtt;
                }
            }
        }

        // --- Loss rate from cumulative counters ---
        // Delta: frames the peer should have received vs. actually received.
        // Counters used for frames that never left are no frames sent.
        let unsent = self.settle_unsent(rr.highest_counter);
        if self.has_prev_rr {
            let counter_span = rr
                .highest_counter
                .saturating_sub(self.prev_rr_highest_counter)
                .saturating_sub(unsent);
            let packets_delta = rr
                .cumulative_packets_recv
                .saturating_sub(self.prev_rr_cum_packets);

            if counter_span > 0 {
                let delivery = (packets_delta as f64) / (counter_span as f64);
                self.delivery_ratio_forward = delivery.clamp(0.0, 1.0);
                let loss_rate = 1.0 - self.delivery_ratio_forward;
                self.loss_trend.update(loss_rate);
                self.etx = compute_etx(self.delivery_ratio_forward, self.delivery_ratio_reverse);
                self.etx_trend.update(self.etx);
            }
        }

        // --- Goodput from cumulative bytes + time delta ---
        if self.has_prev_rr {
            let bytes_delta = rr
                .cumulative_bytes_recv
                .saturating_sub(self.prev_rr_cum_bytes);
            self.goodput_trend.update(bytes_delta as f64);

            // Compute bytes/sec if we have a time reference
            if let Some(prev_ms) = self.prev_rr_ms {
                let secs = (now_ms.saturating_sub(prev_ms) as f64) / 1000.0;
                if secs > 0.0 {
                    let bps = bytes_delta as f64 / secs;
                    // EWMA smoothing: α = 1/4
                    if self.goodput_bps == 0.0 {
                        self.goodput_bps = bps;
                    } else {
                        self.goodput_bps += (bps - self.goodput_bps) * 0.25;
                    }
                }
            }
        }

        // --- Jitter trend ---
        self.jitter_trend.update(rr.jitter as f64);

        // --- Save for next delta ---
        self.prev_rr_cum_packets = rr.cumulative_packets_recv;
        self.prev_rr_cum_bytes = rr.cumulative_bytes_recv;
        self.prev_rr_highest_counter = rr.highest_counter;
        self.prev_rr_ecn_ce = rr.ecn_ce_count;
        self.prev_rr_reorder = rr.cumulative_reorder_count;
        self.prev_rr_ms = Some(now_ms);
        self.has_prev_rr = true;

        (!had_srtt && self.srtt.initialized(), log)
    }

    /// Update the reverse delivery ratio from our own receiver state.
    ///
    /// Computes a per-interval delta (same as forward ratio) rather than
    /// a lifetime cumulative ratio, so ETX responds to recent conditions.
    ///
    /// The raw `etx` is recomputed here, but the smoothed `etx_trend` is not
    /// stepped: it moves once per accepted ReceiverReport, in
    /// [`Self::process_receiver_report`], and takes a reverse change at the
    /// next report. Stepping it here as well moved it twice per report, and
    /// once more after a stale one.
    pub fn update_reverse_delivery(&mut self, our_recv_packets: u64, peer_highest: u64) {
        if self.has_prev_reverse {
            let counter_span = peer_highest.saturating_sub(self.prev_reverse_highest);
            let packets_delta = our_recv_packets.saturating_sub(self.prev_reverse_packets);

            if counter_span > 0 {
                let delivery = (packets_delta as f64) / (counter_span as f64);
                self.delivery_ratio_reverse = delivery.clamp(0.0, 1.0);
                self.etx = compute_etx(self.delivery_ratio_forward, self.delivery_ratio_reverse);
            }
        }

        self.prev_reverse_packets = our_recv_packets;
        self.prev_reverse_highest = peer_highest;
        self.has_prev_reverse = true;
    }

    /// Current smoothed RTT in milliseconds, or `None` if not yet measured.
    pub fn srtt_ms(&self) -> Option<f64> {
        if self.srtt.initialized() {
            Some(self.srtt.srtt_us() as f64 / 1000.0)
        } else {
            None
        }
    }

    /// Current loss rate (0.0 = no loss, 1.0 = total loss).
    pub fn loss_rate(&self) -> f64 {
        1.0 - self.delivery_ratio_forward
    }

    /// Smoothed loss rate (long-term EWMA), or `None` if not yet initialized.
    pub fn smoothed_loss(&self) -> Option<f64> {
        if self.loss_trend.initialized() {
            Some(self.loss_trend.long())
        } else {
            None
        }
    }

    /// The quality index, [`quality_index`](super::quality_index) of the
    /// smoothed ETX and the smoothed RTT. `None` until both are measured.
    pub fn quality_index(&self) -> Option<f64> {
        match (self.srtt_ms(), self.smoothed_etx()) {
            (Some(srtt), Some(setx)) => Some(super::quality_index(setx, srtt)),
            _ => None,
        }
    }

    /// Smoothed ETX (long-term EWMA), or `None` if not yet initialized.
    pub fn smoothed_etx(&self) -> Option<f64> {
        if self.etx_trend.initialized() {
            Some(self.etx_trend.long())
        } else {
            None
        }
    }

    /// Current smoothed goodput in bytes/sec, or 0 if not yet measured.
    pub fn goodput_bps(&self) -> f64 {
        self.goodput_bps
    }

    /// Cumulative ECN CE count from the most recent ReceiverReport.
    pub fn last_ecn_ce_count(&self) -> u32 {
        self.prev_rr_ecn_ce
    }

    /// Cumulative counters of the last accepted ReceiverReport: highest counter,
    /// packets received and reorder count. `None` until a report is accepted in
    /// the current session.
    pub fn rr_counters(&self) -> Option<(u64, u64, u32)> {
        self.has_prev_rr.then_some((
            self.prev_rr_highest_counter,
            self.prev_rr_cum_packets,
            self.prev_rr_reorder,
        ))
    }

    /// Counters of the current session used for frames that never left this
    /// node, at or below the last accepted report's highest counter.
    pub fn rr_unsent(&self) -> u64 {
        self.unsent_settled
    }

    /// Counters used for frames that never left this node, over the
    /// metrics' life: local send failures and drops, which the loss rate
    /// does not count.
    pub fn unsent_total(&self) -> u64 {
        self.unsent_total
    }

    /// ReceiverReports processed, including stale and duplicate ones.
    pub fn reports_seen(&self) -> u64 {
        self.reports_seen
    }

    /// Reports that yielded an accepted RTT sample.
    pub fn rtt_samples(&self) -> u64 {
        self.rtt_samples
    }

    /// Echoes whose derived RTT truncated to 0 ms or -1 ms.
    pub fn rtt_zero(&self) -> u64 {
        self.rtt_zero
    }

    /// Echoes whose RTT arithmetic failed.
    pub fn rtt_arith_fail(&self) -> u64 {
        self.rtt_arith_fail
    }

    /// The most recent accepted per-exchange RTT in ms.
    pub fn last_rtt_ms(&self) -> Option<u32> {
        self.last_rtt_ms
    }
}

impl Default for MmpMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// What a metrics state still carries, for tests: see `algorithms.rs`.
#[cfg(any(test, feature = "test-hooks"))]
impl MmpMetrics {
    /// The fields of `self` that differ from `fresh`'s. A field of a nested
    /// estimator is named once, by the estimator's name.
    pub(super) fn fresh_diff(&self, fresh: &Self) -> alloc::vec::Vec<&'static str> {
        use super::algorithms::{note, same_float};
        let Self {
            srtt,
            rtt_trend,
            loss_trend,
            goodput_trend,
            jitter_trend,
            etx_trend,
            delivery_ratio_forward,
            delivery_ratio_reverse,
            etx,
            goodput_bps,
            prev_rr_cum_packets,
            prev_rr_cum_bytes,
            prev_rr_highest_counter,
            prev_rr_ecn_ce,
            prev_rr_reorder,
            prev_rr_ms,
            has_prev_rr,
            unsent,
            unsent_settled,
            unsent_total,
            prev_reverse_packets,
            prev_reverse_highest,
            has_prev_reverse,
            reports_seen,
            rtt_samples,
            rtt_zero,
            rtt_arith_fail,
            last_rtt_ms,
        } = self;
        let mut out = alloc::vec::Vec::new();
        note(
            &mut out,
            "metrics.srtt",
            srtt.fresh_diff(&fresh.srtt).is_empty(),
        );
        note(
            &mut out,
            "metrics.rtt_trend",
            rtt_trend.fresh_diff(&fresh.rtt_trend).is_empty(),
        );
        note(
            &mut out,
            "metrics.loss_trend",
            loss_trend.fresh_diff(&fresh.loss_trend).is_empty(),
        );
        note(
            &mut out,
            "metrics.goodput_trend",
            goodput_trend.fresh_diff(&fresh.goodput_trend).is_empty(),
        );
        note(
            &mut out,
            "metrics.jitter_trend",
            jitter_trend.fresh_diff(&fresh.jitter_trend).is_empty(),
        );
        note(
            &mut out,
            "metrics.etx_trend",
            etx_trend.fresh_diff(&fresh.etx_trend).is_empty(),
        );
        note(
            &mut out,
            "metrics.delivery_ratio_forward",
            same_float(*delivery_ratio_forward, fresh.delivery_ratio_forward),
        );
        note(
            &mut out,
            "metrics.delivery_ratio_reverse",
            same_float(*delivery_ratio_reverse, fresh.delivery_ratio_reverse),
        );
        note(&mut out, "metrics.etx", same_float(*etx, fresh.etx));
        note(
            &mut out,
            "metrics.goodput_bps",
            same_float(*goodput_bps, fresh.goodput_bps),
        );
        note(
            &mut out,
            "metrics.prev_rr_cum_packets",
            *prev_rr_cum_packets == fresh.prev_rr_cum_packets,
        );
        note(
            &mut out,
            "metrics.prev_rr_cum_bytes",
            *prev_rr_cum_bytes == fresh.prev_rr_cum_bytes,
        );
        note(
            &mut out,
            "metrics.prev_rr_highest_counter",
            *prev_rr_highest_counter == fresh.prev_rr_highest_counter,
        );
        note(
            &mut out,
            "metrics.prev_rr_ecn_ce",
            *prev_rr_ecn_ce == fresh.prev_rr_ecn_ce,
        );
        note(
            &mut out,
            "metrics.prev_rr_reorder",
            *prev_rr_reorder == fresh.prev_rr_reorder,
        );
        note(
            &mut out,
            "metrics.prev_rr_ms",
            *prev_rr_ms == fresh.prev_rr_ms,
        );
        note(
            &mut out,
            "metrics.has_prev_rr",
            *has_prev_rr == fresh.has_prev_rr,
        );
        note(&mut out, "metrics.unsent", *unsent == fresh.unsent);
        note(
            &mut out,
            "metrics.unsent_settled",
            *unsent_settled == fresh.unsent_settled,
        );
        note(
            &mut out,
            "metrics.unsent_total",
            *unsent_total == fresh.unsent_total,
        );
        note(
            &mut out,
            "metrics.prev_reverse_packets",
            *prev_reverse_packets == fresh.prev_reverse_packets,
        );
        note(
            &mut out,
            "metrics.prev_reverse_highest",
            *prev_reverse_highest == fresh.prev_reverse_highest,
        );
        note(
            &mut out,
            "metrics.has_prev_reverse",
            *has_prev_reverse == fresh.has_prev_reverse,
        );
        note(
            &mut out,
            "metrics.reports_seen",
            *reports_seen == fresh.reports_seen,
        );
        note(
            &mut out,
            "metrics.rtt_samples",
            *rtt_samples == fresh.rtt_samples,
        );
        note(&mut out, "metrics.rtt_zero", *rtt_zero == fresh.rtt_zero);
        note(
            &mut out,
            "metrics.rtt_arith_fail",
            *rtt_arith_fail == fresh.rtt_arith_fail,
        );
        note(
            &mut out,
            "metrics.last_rtt_ms",
            *last_rtt_ms == fresh.last_rtt_ms,
        );
        out
    }

    /// A metrics state with every field away from a new one's.
    pub(super) fn dirtied() -> Self {
        Self {
            srtt: SrttEstimator::dirtied(),
            rtt_trend: DualEwma::dirtied(),
            loss_trend: DualEwma::dirtied(),
            goodput_trend: DualEwma::dirtied(),
            jitter_trend: DualEwma::dirtied(),
            etx_trend: DualEwma::dirtied(),
            delivery_ratio_forward: 0.9,
            delivery_ratio_reverse: 0.8,
            etx: 1.4,
            goodput_bps: 12_000.0,
            prev_rr_cum_packets: 100,
            prev_rr_cum_bytes: 80_000,
            prev_rr_highest_counter: 110,
            prev_rr_ecn_ce: 1,
            prev_rr_reorder: 2,
            prev_rr_ms: Some(5_000),
            has_prev_rr: true,
            unsent: VecDeque::from([112, 115]),
            unsent_settled: 3,
            unsent_total: 5,
            prev_reverse_packets: 90,
            prev_reverse_highest: 95,
            has_prev_reverse: true,
            reports_seen: 4,
            rtt_samples: 3,
            rtt_zero: 1,
            rtt_arith_fail: 1,
            last_rtt_ms: Some(40),
        }
    }
}
