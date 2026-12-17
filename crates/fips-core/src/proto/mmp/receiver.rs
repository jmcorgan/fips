//! Per-peer receiver-side MMP state (sans-IO).
//!
//! Accumulates per-frame observations (loss bursts, jitter, OWD trend, ECN)
//! and produces `ReceiverReport` snapshots. All time inputs are injected `u64`
//! milliseconds.

use super::algorithms::{JitterEstimator, OwdTrendDetector};
use super::wire::ReceiverReport;
use super::{
    COLD_START_SAMPLES, DEFAULT_COLD_START_INTERVAL_MS, DEFAULT_OWD_WINDOW_SIZE,
    MAX_REPORT_INTERVAL_MS, MIN_REPORT_INTERVAL_MS,
};

/// Grace period after rekey before resuming jitter calculation.
///
/// During rekey cutover, frames from the old session may still arrive via the
/// drain window (10 s once the peer is seen to move). These carry large
/// sender timestamps from the old session, producing enormous transit deltas
/// that spike the EWMA jitter estimator. We suppress jitter updates for drain
/// window + 5s margin.
const REKEY_JITTER_GRACE_SECS: u64 = 15;

/// Receive time after which the one-way delay reference restarts, in ms
/// (about 12.4 days, reached only by a session that long without a rekey).
///
/// A sample measures sender time from the reference as a wrapping `u32`
/// difference read as `i32`, which changes sign at 2^31 ms. Restarting at
/// 2^30 leaves a wide margin for any delay, and keeps the receive offset
/// within the detector's `u32`.
const OWD_REF_SPAN_MS: u64 = 1 << 30;

// ============================================================================
// Gap Tracker (burst loss detection)
// ============================================================================

/// Tracks counter gaps to detect loss bursts.
///
/// Each gap in the counter sequence is a burst of lost frames.
/// Maintains per-interval statistics that are reset when a report is built.
struct GapTracker {
    /// Next expected counter value.
    expected_next: Option<u64>,
    /// Whether we are currently in a burst (gap).
    in_burst: bool,
    /// Length of the current burst.
    current_burst_len: u16,

    // --- Per-interval stats (reset on report) ---
    /// Number of distinct burst events this interval.
    burst_count: u32,
    /// Longest burst in this interval.
    max_burst_len: u16,
    /// Sum of all burst lengths (for mean computation).
    total_burst_len: u64,
}

impl GapTracker {
    fn new() -> Self {
        Self {
            expected_next: None,
            in_burst: false,
            current_burst_len: 0,
            burst_count: 0,
            max_burst_len: 0,
            total_burst_len: 0,
        }
    }

    /// Process a received counter value. Returns the number of lost frames
    /// detected (0 if in order or first frame).
    fn observe(&mut self, counter: u64) -> u64 {
        let Some(expected) = self.expected_next else {
            // First frame: initialize
            self.expected_next = Some(counter.saturating_add(1));
            return 0;
        };

        let lost = if counter > expected {
            // Gap detected
            let gap = counter - expected;
            if self.in_burst {
                // Extend current burst
                self.current_burst_len = self.current_burst_len.saturating_add(gap as u16);
            } else {
                // New burst
                self.in_burst = true;
                self.current_burst_len = gap as u16;
                self.burst_count += 1;
            }
            gap
        } else {
            // In-order or duplicate (counter <= expected)
            if self.in_burst {
                // End current burst
                self.finish_burst();
            }
            0
        };

        // Update expected (always advance to counter+1 or keep expected if
        // this was a late/reordered frame)
        if counter >= expected {
            self.expected_next = Some(counter.saturating_add(1));
        }

        lost
    }

    /// Finish the current burst and record its stats.
    fn finish_burst(&mut self) {
        if self.in_burst {
            self.max_burst_len = self.max_burst_len.max(self.current_burst_len);
            self.total_burst_len += self.current_burst_len as u64;
            self.in_burst = false;
            self.current_burst_len = 0;
        }
    }

    /// Get interval stats and reset for next interval.
    fn take_interval_stats(&mut self) -> (u32, u16, u16) {
        // Finish any in-progress burst
        self.finish_burst();

        let count = self.burst_count;
        let max_len = self.max_burst_len;
        let mean_len = if count > 0 {
            // u8.8 fixed-point: (total / count) * 256
            let mean_f = (self.total_burst_len as f64) / (count as f64);
            (mean_f * 256.0) as u16
        } else {
            0
        };

        // Reset interval
        self.burst_count = 0;
        self.max_burst_len = 0;
        self.total_burst_len = 0;

        (count, max_len, mean_len)
    }
}

// ============================================================================
// ReceiverState
// ============================================================================

/// Per-peer receiver-side MMP state.
///
/// Accumulates per-frame observations and produces `ReceiverReport` snapshots.
pub struct ReceiverState {
    // --- Cumulative (lifetime) ---
    cumulative_packets_recv: u64,
    cumulative_bytes_recv: u64,
    cumulative_reorder_count: u64,

    /// Highest counter value ever received.
    highest_counter: u64,

    // --- Current interval ---
    interval_packets_recv: u32,
    interval_bytes_recv: u32,

    // --- Jitter ---
    jitter: JitterEstimator,

    // --- OWD trend ---
    owd_trend: OwdTrendDetector,
    /// Receive instant (injected ms) and sender timestamp of the frame every
    /// OWD sample is measured from: the first sampled since creation, a rekey
    /// reset or a reference restart.
    owd_ref: Option<(u64, u32)>,

    // --- Loss tracking ---
    gap_tracker: GapTracker,

    // --- ECN ---
    ecn_ce_count: u32,

    // --- Timestamp echo ---
    /// Sender timestamp from the most recent sampled frame (for echo).
    last_sender_timestamp: u32,
    /// Local time (injected `u64` ms) when the most recent sampled frame was
    /// received (for dwell / jitter computation).
    last_recv_ms: Option<u64>,

    // --- Rekey grace ---
    /// When set, jitter and OWD updates are suppressed until this injected-ms
    /// instant passes. Prevents drain-window frames from the old session from
    /// spiking the jitter estimator or becoming the OWD reference.
    rekey_jitter_grace_until_ms: Option<u64>,

    // --- Report timing (injected `u64` ms) ---
    last_report_ms: Option<u64>,
    report_interval_ms: u64,
    /// Whether any frames have been received since the last report.
    interval_has_data: bool,

    // --- Cold-start tracking ---
    /// Number of SRTT-based interval updates received.
    srtt_sample_count: u32,
}

impl ReceiverState {
    pub fn new(owd_window_size: usize) -> Self {
        Self::new_with_cold_start(owd_window_size, DEFAULT_COLD_START_INTERVAL_MS)
    }

    /// Create with a custom cold-start interval (ms).
    ///
    /// Used by session-layer MMP which needs a longer initial interval
    /// since reports consume bandwidth on every transit link.
    pub fn new_with_cold_start(owd_window_size: usize, cold_start_ms: u64) -> Self {
        Self {
            cumulative_packets_recv: 0,
            cumulative_bytes_recv: 0,
            cumulative_reorder_count: 0,
            highest_counter: 0,
            interval_packets_recv: 0,
            interval_bytes_recv: 0,
            jitter: JitterEstimator::new(),
            owd_trend: OwdTrendDetector::new(owd_window_size),
            owd_ref: None,
            gap_tracker: GapTracker::new(),
            ecn_ce_count: 0,
            last_sender_timestamp: 0,
            last_recv_ms: None,
            rekey_jitter_grace_until_ms: None,
            last_report_ms: None,
            report_interval_ms: cold_start_ms,
            interval_has_data: false,
            srtt_sample_count: 0,
        }
    }

    /// Reset counter-dependent state for rekey cutover.
    ///
    /// After cutover, the new session starts with counter 0 and reset
    /// timestamps. Without resetting, the old `highest_counter` and
    /// `GapTracker.expected_next` cause false reorder/loss detection.
    /// `now_ms` is the injected monotonic time in milliseconds.
    pub fn reset_for_rekey(&mut self, now_ms: u64) {
        self.highest_counter = 0;
        self.cumulative_reorder_count = 0;
        self.gap_tracker = GapTracker::new();
        self.interval_packets_recv = 0;
        self.interval_bytes_recv = 0;
        self.jitter = JitterEstimator::new();
        self.owd_trend.clear();
        self.owd_ref = None;
        self.last_sender_timestamp = 0;
        self.last_recv_ms = None;
        self.rekey_jitter_grace_until_ms = Some(now_ms + REKEY_JITTER_GRACE_SECS * 1000);
        self.ecn_ce_count = 0;
        self.interval_has_data = false;
        // Keep cumulative_packets_recv, cumulative_bytes_recv (lifetime stats)
        // Keep last_report_ms, report_interval_ms (report scheduling)
    }

    /// Record a received frame from this peer, sampling its timing.
    ///
    /// Called on the RX path after AEAD decryption, before message dispatch.
    /// The same as [`record_frame`](Self::record_frame) with the frame
    /// sampled, which every frame of a link of one path is.
    ///
    /// - `counter`: AEAD counter from outer header
    /// - `sender_timestamp_ms`: session-relative timestamp from inner header (ms)
    /// - `bytes`: wire payload size
    /// - `ce_flag`: CE bit from flags byte
    /// - `now_ms`: injected monotonic local time in milliseconds
    pub fn record_recv(
        &mut self,
        counter: u64,
        sender_timestamp_ms: u32,
        bytes: usize,
        ce_flag: bool,
        now_ms: u64,
    ) {
        self.record_frame(counter, sender_timestamp_ms, bytes, ce_flag, now_ms, true);
    }

    /// Record a received frame from this peer, and sample its timing only
    /// when `sampled`.
    ///
    /// Every frame is counted: packets and bytes, reordering, loss bursts
    /// and ECN describe the link, whichever path carried the frame. Only a
    /// sampled frame feeds jitter, the one-way-delay trend and the
    /// timestamp echo. On a link of several paths a frame is sampled only
    /// when it arrived on the peer's active path (multipath draft Section
    /// 5.12), because a transit difference taken across two paths measures
    /// the paths' difference, not the queue, and an echo of a standby
    /// probe would hand the peer a round trip of that standby. The trend
    /// follows the same flag, as a local choice: its delay samples from
    /// several paths would mix their delays, and it reads the receive
    /// instant the echo keeps.
    pub fn record_frame(
        &mut self,
        counter: u64,
        sender_timestamp_ms: u32,
        bytes: usize,
        ce_flag: bool,
        now_ms: u64,
        sampled: bool,
    ) {
        self.count(counter, bytes, ce_flag);
        if sampled {
            self.sample(sender_timestamp_ms, now_ms);
        }
    }

    /// The counting half of a frame: interval and cumulative counts,
    /// reordering, loss bursts and ECN.
    fn count(&mut self, counter: u64, bytes: usize, ce_flag: bool) {
        self.interval_has_data = true;
        self.cumulative_packets_recv += 1;
        self.cumulative_bytes_recv += bytes as u64;
        self.interval_packets_recv = self.interval_packets_recv.saturating_add(1);
        self.interval_bytes_recv = self.interval_bytes_recv.saturating_add(bytes as u32);

        // Reordering detection: counter < highest means out-of-order
        if counter < self.highest_counter {
            self.cumulative_reorder_count += 1;
        } else {
            self.highest_counter = counter;
        }

        // Loss/burst detection
        let _lost = self.gap_tracker.observe(counter);

        // ECN
        if ce_flag {
            self.ecn_ce_count = self.ecn_ce_count.saturating_add(1);
        }
    }

    /// The sampling half of a frame: jitter, the one-way-delay trend and
    /// the state the timestamp echo reads.
    fn sample(&mut self, sender_timestamp_ms: u32, now_ms: u64) {
        // Jitter: compute transit time delta
        // Transit = recv_local - sender_timestamp (in µs for precision)
        // We use the injected monotonic ms clock for the local reference.
        let sender_us = (sender_timestamp_ms as i64) * 1000;
        // We compute the delta between consecutive transits using relative
        // millisecond differences (scaled to µs to match the estimator input).
        // Skip during post-rekey grace period to avoid drain-window spikes;
        // OWD sampling below skips it for the same reason.
        let in_grace = self
            .rekey_jitter_grace_until_ms
            .is_some_and(|deadline| now_ms < deadline);
        if !in_grace {
            self.rekey_jitter_grace_until_ms = None; // clear expired grace
            if let Some(prev_recv) = self.last_recv_ms {
                let recv_delta_us = (now_ms.saturating_sub(prev_recv) as i64) * 1000;
                let send_delta_us = sender_us - (self.last_sender_timestamp as i64 * 1000);
                let transit_delta = (recv_delta_us - send_delta_us) as i32;
                self.jitter.update(transit_delta);
            }
            self.sample_owd(sender_timestamp_ms, now_ms);
        }

        // Timestamp echo state
        self.last_sender_timestamp = sender_timestamp_ms;
        self.last_recv_ms = Some(now_ms);
    }

    /// Push one one-way delay sample, measured from the reference frame.
    ///
    /// The sample is receive time minus sender time, both taken from the
    /// reference, so the clocks' offset cancels and only the change in delay
    /// remains. It is pushed at its receive offset in ms, so the detector's
    /// slope is against receive time. The reference restarts, with the window
    /// cleared, once it is `OWD_REF_SPAN_MS` old.
    fn sample_owd(&mut self, sender_timestamp_ms: u32, now_ms: u64) {
        let (mut ref_recv, mut ref_ts) = *self.owd_ref.get_or_insert((now_ms, sender_timestamp_ms));
        if now_ms.saturating_sub(ref_recv) >= OWD_REF_SPAN_MS {
            self.owd_trend.clear();
            (ref_recv, ref_ts) = (now_ms, sender_timestamp_ms);
            self.owd_ref = Some((ref_recv, ref_ts));
        }
        let recv_ms = now_ms.saturating_sub(ref_recv);
        let sent_ms = i64::from(sender_timestamp_ms.wrapping_sub(ref_ts) as i32);
        let owd_us = (recv_ms as i64 - sent_ms) * 1000;
        self.owd_trend.push(recv_ms as u32, owd_us);
    }

    /// Build a ReceiverReport from current state and reset the interval.
    ///
    /// Returns `None` if no frames have been received since the last report.
    /// `now_ms` is the injected monotonic time in milliseconds.
    pub fn build_report(&mut self, now_ms: u64) -> Option<ReceiverReport> {
        if !self.interval_has_data {
            return None;
        }

        // Dwell time: ms between last frame reception and report generation.
        // If it no longer fits on the wire, the timestamp echo cannot produce
        // a valid RTT sample. Preserve the counters but suppress the echo.
        let (timestamp_echo, dwell_time) = self
            .last_recv_ms
            .map(|t| {
                let dwell_ms = now_ms.saturating_sub(t);
                if dwell_ms > u64::from(u16::MAX) {
                    (0, u16::MAX)
                } else {
                    (self.last_sender_timestamp, dwell_ms as u16)
                }
            })
            .unwrap_or((0, 0));

        let (burst_count, max_burst, mean_burst) = self.gap_tracker.take_interval_stats();

        let report = ReceiverReport {
            highest_counter: self.highest_counter,
            cumulative_packets_recv: self.cumulative_packets_recv,
            cumulative_bytes_recv: self.cumulative_bytes_recv,
            timestamp_echo,
            dwell_time,
            max_burst_loss: max_burst,
            mean_burst_loss: mean_burst,
            jitter: self.jitter.jitter_us(),
            ecn_ce_count: self.ecn_ce_count,
            owd_trend: self.owd_trend.trend_us_per_sec(),
            burst_loss_count: burst_count,
            // Saturates rather than wraps, so the peer never sees it fall.
            cumulative_reorder_count: u32::try_from(self.cumulative_reorder_count)
                .unwrap_or(u32::MAX),
            interval_packets_recv: self.interval_packets_recv,
            interval_bytes_recv: self.interval_bytes_recv,
        };

        // Reset interval
        self.interval_packets_recv = 0;
        self.interval_bytes_recv = 0;
        self.interval_has_data = false;
        self.last_report_ms = Some(now_ms);

        Some(report)
    }

    /// Check if it's time to send a report.
    pub fn should_send_report(&self, now_ms: u64) -> bool {
        if !self.interval_has_data {
            return false;
        }
        match self.last_report_ms {
            None => true,
            Some(last) => now_ms.saturating_sub(last) >= self.report_interval_ms,
        }
    }

    /// Update the report interval based on SRTT (link-layer defaults).
    ///
    /// Receiver reports at 1× SRTT clamped to [floor, MAX]. During cold-start
    /// (first `COLD_START_SAMPLES` updates), the floor is the cold-start
    /// interval (200ms) for fast SRTT convergence. After that, it rises to
    /// `MIN_REPORT_INTERVAL_MS` (1000ms) for steady-state efficiency.
    pub fn update_report_interval_from_srtt(&mut self, srtt_us: i64) {
        self.srtt_sample_count = self.srtt_sample_count.saturating_add(1);
        let floor = if self.srtt_sample_count <= COLD_START_SAMPLES {
            DEFAULT_COLD_START_INTERVAL_MS
        } else {
            MIN_REPORT_INTERVAL_MS
        };
        self.update_report_interval_with_bounds(srtt_us, floor, MAX_REPORT_INTERVAL_MS);
    }

    /// Update the report interval based on SRTT with custom bounds.
    ///
    /// Used by session-layer MMP which needs higher clamp values since
    /// each report consumes bandwidth on every transit link.
    pub fn update_report_interval_with_bounds(&mut self, srtt_us: i64, min_ms: u64, max_ms: u64) {
        if srtt_us <= 0 {
            return;
        }
        let interval_ms = ((srtt_us as u64) / 1000).clamp(min_ms, max_ms);
        self.report_interval_ms = interval_ms;
    }

    // --- Accessors ---

    pub fn cumulative_packets_recv(&self) -> u64 {
        self.cumulative_packets_recv
    }

    pub fn cumulative_bytes_recv(&self) -> u64 {
        self.cumulative_bytes_recv
    }

    pub fn highest_counter(&self) -> u64 {
        self.highest_counter
    }

    pub fn jitter_us(&self) -> u32 {
        self.jitter.jitter_us()
    }

    pub fn report_interval_ms(&self) -> u64 {
        self.report_interval_ms
    }

    /// Local monotonic time (injected `u64` ms) of the most recent sampled
    /// frame, or `None` if none has been received. On a link of one path
    /// that is the most recent frame.
    pub fn last_recv_ms(&self) -> Option<u64> {
        self.last_recv_ms
    }

    pub fn ecn_ce_count(&self) -> u32 {
        self.ecn_ce_count
    }

    /// Set the cumulative reorder count, to reach counts past `u32::MAX`
    /// without that many frames.
    #[cfg(test)]
    pub(super) fn set_reorder_count(&mut self, n: u64) {
        self.cumulative_reorder_count = n;
    }
}

impl Default for ReceiverState {
    fn default() -> Self {
        Self::new(DEFAULT_OWD_WINDOW_SIZE)
    }
}

/// What a gap tracker still carries, for tests: see `algorithms.rs`.
#[cfg(any(test, feature = "test-hooks"))]
impl GapTracker {
    /// The fields of `self` that differ from `fresh`'s.
    fn fresh_diff(&self, fresh: &Self) -> alloc::vec::Vec<&'static str> {
        use super::algorithms::note;
        let Self {
            expected_next,
            in_burst,
            current_burst_len,
            burst_count,
            max_burst_len,
            total_burst_len,
        } = self;
        let mut out = alloc::vec::Vec::new();
        note(
            &mut out,
            "expected_next",
            *expected_next == fresh.expected_next,
        );
        note(&mut out, "in_burst", *in_burst == fresh.in_burst);
        note(
            &mut out,
            "current_burst_len",
            *current_burst_len == fresh.current_burst_len,
        );
        note(&mut out, "burst_count", *burst_count == fresh.burst_count);
        note(
            &mut out,
            "max_burst_len",
            *max_burst_len == fresh.max_burst_len,
        );
        note(
            &mut out,
            "total_burst_len",
            *total_burst_len == fresh.total_burst_len,
        );
        out
    }

    /// A tracker with every field away from a new one's.
    fn dirtied() -> Self {
        Self {
            expected_next: Some(120),
            in_burst: true,
            current_burst_len: 2,
            burst_count: 3,
            max_burst_len: 4,
            total_burst_len: 9,
        }
    }
}

/// What a receiver state still carries, for tests: see `algorithms.rs`.
#[cfg(any(test, feature = "test-hooks"))]
impl ReceiverState {
    /// The fields of `self` that differ from `fresh`'s. A field of a nested
    /// state is named once, by the nested state's name.
    pub(super) fn fresh_diff(&self, fresh: &Self) -> alloc::vec::Vec<&'static str> {
        use super::algorithms::note;
        let Self {
            cumulative_packets_recv,
            cumulative_bytes_recv,
            cumulative_reorder_count,
            highest_counter,
            interval_packets_recv,
            interval_bytes_recv,
            jitter,
            owd_trend,
            owd_ref,
            gap_tracker,
            ecn_ce_count,
            last_sender_timestamp,
            last_recv_ms,
            rekey_jitter_grace_until_ms,
            last_report_ms,
            report_interval_ms,
            interval_has_data,
            srtt_sample_count,
        } = self;
        let mut out = alloc::vec::Vec::new();
        note(
            &mut out,
            "receiver.cumulative_packets_recv",
            *cumulative_packets_recv == fresh.cumulative_packets_recv,
        );
        note(
            &mut out,
            "receiver.cumulative_bytes_recv",
            *cumulative_bytes_recv == fresh.cumulative_bytes_recv,
        );
        note(
            &mut out,
            "receiver.cumulative_reorder_count",
            *cumulative_reorder_count == fresh.cumulative_reorder_count,
        );
        note(
            &mut out,
            "receiver.highest_counter",
            *highest_counter == fresh.highest_counter,
        );
        note(
            &mut out,
            "receiver.interval_packets_recv",
            *interval_packets_recv == fresh.interval_packets_recv,
        );
        note(
            &mut out,
            "receiver.interval_bytes_recv",
            *interval_bytes_recv == fresh.interval_bytes_recv,
        );
        note(
            &mut out,
            "receiver.jitter",
            jitter.fresh_diff(&fresh.jitter).is_empty(),
        );
        note(
            &mut out,
            "receiver.owd_trend",
            owd_trend.fresh_diff(&fresh.owd_trend).is_empty(),
        );
        note(&mut out, "receiver.owd_ref", *owd_ref == fresh.owd_ref);
        note(
            &mut out,
            "receiver.gap_tracker",
            gap_tracker.fresh_diff(&fresh.gap_tracker).is_empty(),
        );
        note(
            &mut out,
            "receiver.ecn_ce_count",
            *ecn_ce_count == fresh.ecn_ce_count,
        );
        note(
            &mut out,
            "receiver.last_sender_timestamp",
            *last_sender_timestamp == fresh.last_sender_timestamp,
        );
        note(
            &mut out,
            "receiver.last_recv_ms",
            *last_recv_ms == fresh.last_recv_ms,
        );
        note(
            &mut out,
            "receiver.rekey_jitter_grace_until_ms",
            *rekey_jitter_grace_until_ms == fresh.rekey_jitter_grace_until_ms,
        );
        note(
            &mut out,
            "receiver.last_report_ms",
            *last_report_ms == fresh.last_report_ms,
        );
        note(
            &mut out,
            "receiver.report_interval_ms",
            *report_interval_ms == fresh.report_interval_ms,
        );
        note(
            &mut out,
            "receiver.interval_has_data",
            *interval_has_data == fresh.interval_has_data,
        );
        note(
            &mut out,
            "receiver.srtt_sample_count",
            *srtt_sample_count == fresh.srtt_sample_count,
        );
        out
    }

    /// A receiver state with every field away from a new one's but the
    /// one-way-delay window's `owd_window_size`, which `new` takes.
    pub(super) fn dirtied(owd_window_size: usize) -> Self {
        Self {
            cumulative_packets_recv: 110,
            cumulative_bytes_recv: 88_000,
            cumulative_reorder_count: 2,
            highest_counter: 119,
            interval_packets_recv: 10,
            interval_bytes_recv: 8_000,
            jitter: JitterEstimator::dirtied(),
            owd_trend: OwdTrendDetector::dirtied(owd_window_size),
            owd_ref: Some((6_000, 5_800)),
            gap_tracker: GapTracker::dirtied(),
            ecn_ce_count: 1,
            last_sender_timestamp: 5_900,
            last_recv_ms: Some(6_100),
            rekey_jitter_grace_until_ms: Some(1),
            last_report_ms: Some(6_050),
            report_interval_ms: 1_500,
            interval_has_data: true,
            srtt_sample_count: 3,
        }
    }

    /// The gap tracker's fields that differ from a new tracker's.
    #[cfg(test)]
    pub(super) fn gap_diff(&self) -> alloc::vec::Vec<&'static str> {
        self.gap_tracker.fresh_diff(&GapTracker::new())
    }
}
