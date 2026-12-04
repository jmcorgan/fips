//! MMP algorithmic building blocks.
//!
//! Pure computational types with no dependency on peer or node state.
//! Each is independently testable. `no_std`+`alloc`-clean: the ring buffer
//! comes from `alloc`, all arithmetic is `core`, and the spin-bit RTT clock is
//! an injected `u64` millisecond value (never a `std::time` read).

use alloc::collections::VecDeque;

use super::{EWMA_LONG_ALPHA, EWMA_SHORT_ALPHA, MAX_OWD_WINDOW_SIZE, MIN_OWD_WINDOW_SIZE};

// ============================================================================
// Jitter Estimator (RFC 3550 §6.4.1)
// ============================================================================

/// Interarrival jitter estimator using RFC 3550 algorithm.
///
/// Maintains a smoothed jitter estimate (α = 1/16) from the absolute
/// difference in one-way transit times between consecutive frames.
/// Uses integer arithmetic scaled by 16 to avoid floating-point.
pub struct JitterEstimator {
    /// Scaled jitter estimate (×16 for integer arithmetic).
    jitter_q4: i64,
}

impl JitterEstimator {
    /// An estimator with no sample yet, reporting zero jitter.
    pub fn new() -> Self {
        Self { jitter_q4: 0 }
    }

    /// Update with transit time delta between consecutive frames.
    ///
    /// `transit_delta` = (R_i - R_{i-1}) - (S_i - S_{i-1}) in microseconds.
    pub fn update(&mut self, transit_delta: i32) {
        // RFC 3550: J = J + (1/16)(|D(i)| - J)
        // Scaled: J_q4 = J_q4 + (|D| - J_q4/16)
        //       = J_q4 + |D| - J_q4 >> 4
        let abs_d = (transit_delta as i64).unsigned_abs() as i64;
        self.jitter_q4 += abs_d - (self.jitter_q4 >> 4);
    }

    /// Current jitter estimate in microseconds.
    pub fn jitter_us(&self) -> u32 {
        (self.jitter_q4 >> 4) as u32
    }
}

impl Default for JitterEstimator {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// SRTT Estimator (Jacobson, RFC 6298)
// ============================================================================

/// Smoothed RTT estimator using Jacobson's algorithm.
///
/// SRTT and RTTVAR are maintained in microseconds using integer arithmetic.
pub struct SrttEstimator {
    /// Smoothed RTT (microseconds).
    srtt_us: i64,
    /// RTT variance (microseconds).
    rttvar_us: i64,
    /// Whether the first sample has been applied.
    initialized: bool,
}

impl SrttEstimator {
    pub fn new() -> Self {
        Self {
            srtt_us: 0,
            rttvar_us: 0,
            initialized: false,
        }
    }

    /// Feed an RTT sample in microseconds.
    pub fn update(&mut self, rtt_us: i64) {
        if !self.initialized {
            // RFC 6298 §2.2: first measurement
            self.srtt_us = rtt_us;
            self.rttvar_us = rtt_us / 2;
            self.initialized = true;
        } else {
            // RFC 6298 §2.3:
            // RTTVAR = (1 - β) * RTTVAR + β * |SRTT - R'|    β = 1/4
            // SRTT   = (1 - α) * SRTT   + α * R'             α = 1/8
            let err = (self.srtt_us - rtt_us).abs();
            self.rttvar_us = self.rttvar_us - (self.rttvar_us >> 2) + (err >> 2);
            self.srtt_us = self.srtt_us - (self.srtt_us >> 3) + (rtt_us >> 3);
        }
    }

    pub fn srtt_us(&self) -> i64 {
        self.srtt_us
    }

    pub fn rttvar_us(&self) -> i64 {
        self.rttvar_us
    }

    pub fn initialized(&self) -> bool {
        self.initialized
    }
}

impl Default for SrttEstimator {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Dual EWMA Trend Detector
// ============================================================================

/// Dual EWMA for trend detection on a single metric.
///
/// Short-term (α=1/4) tracks recent conditions; long-term (α=1/32)
/// establishes a stable baseline. Divergence indicates trend direction.
pub struct DualEwma {
    short: f64,
    long: f64,
    initialized: bool,
}

impl DualEwma {
    pub(crate) fn new() -> Self {
        Self {
            short: 0.0,
            long: 0.0,
            initialized: false,
        }
    }

    pub(crate) fn update(&mut self, sample: f64) {
        if !self.initialized {
            self.short = sample;
            self.long = sample;
            self.initialized = true;
        } else {
            self.short += EWMA_SHORT_ALPHA * (sample - self.short);
            self.long += EWMA_LONG_ALPHA * (sample - self.long);
        }
    }

    pub fn short(&self) -> f64 {
        self.short
    }

    pub fn long(&self) -> f64 {
        self.long
    }

    pub fn initialized(&self) -> bool {
        self.initialized
    }
}

impl Default for DualEwma {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// One-Way Delay Trend Detector
// ============================================================================

/// OWD trend detector using linear regression over a ring buffer.
///
/// Stores (receive ms, owd_us) samples and computes the slope via
/// least-squares regression. The slope (µs/s) says whether one-way delay is
/// rising, as a queue that builds up makes it, or steady. It is reported for
/// information: no node reads it.
pub(crate) struct OwdTrendDetector {
    samples: VecDeque<(u32, i64)>,
    capacity: usize,
}

impl OwdTrendDetector {
    /// Create a detector keeping the last `capacity` samples.
    ///
    /// The capacity is brought into `MIN_OWD_WINDOW_SIZE..=MAX_OWD_WINDOW_SIZE`
    /// here as well as in the config floors, for callers that do not load a
    /// config: below two samples no slope forms and zero would turn eviction
    /// off, and the ring is allocated up front.
    pub(crate) fn new(capacity: usize) -> Self {
        let capacity = capacity.clamp(MIN_OWD_WINDOW_SIZE, MAX_OWD_WINDOW_SIZE);
        Self {
            samples: VecDeque::with_capacity(capacity),
            capacity,
        }
    }

    /// Clear all samples, keeping the same capacity.
    pub(crate) fn clear(&mut self) {
        self.samples.clear();
    }

    /// Add an OWD sample.
    ///
    /// `at_ms` is the sample's receive time in ms from a fixed reference.
    /// `owd_us` is the one-way delay in microseconds relative to that
    /// reference's delay (receive offset minus sender-time offset).
    pub(crate) fn push(&mut self, at_ms: u32, owd_us: i64) {
        if self.samples.len() == self.capacity {
            self.samples.pop_front();
        }
        self.samples.push_back((at_ms, owd_us));
    }

    /// Compute the OWD trend as a slope in µs/second.
    ///
    /// Uses simple linear regression: slope = Σ((x-x̄)(y-ȳ)) / Σ((x-x̄)²)
    /// where x = receive time in ms and y = owd_us, so the slope is in µs
    /// per ms, scaled by 1000 to µs/s and clamped to the `i32` range.
    ///
    /// Returns 0 if fewer than 2 samples, or if every sample has the same
    /// receive time.
    pub(crate) fn trend_us_per_sec(&self) -> i32 {
        let n = self.samples.len();
        if n < 2 {
            return 0;
        }

        let n_f = n as f64;
        let sum_x: f64 = self.samples.iter().map(|(s, _)| *s as f64).sum();
        let sum_y: f64 = self.samples.iter().map(|(_, y)| *y as f64).sum();
        let mean_x = sum_x / n_f;
        let mean_y = sum_y / n_f;

        let mut num = 0.0;
        let mut den = 0.0;
        for &(x, y) in &self.samples {
            let dx = x as f64 - mean_x;
            let dy = y as f64 - mean_y;
            num += dx * dy;
            den += dx * dx;
        }

        // `den` is a sum of squares, so it is always non-negative; comparing it
        // directly against EPSILON is equivalent to the original `den.abs()`
        // guard while staying `core`-only (no `libm`).
        if den < f64::EPSILON {
            return 0;
        }

        let slope_us_per_ms = num / den;
        (slope_us_per_ms * 1000.0).clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32
    }
}

// ============================================================================
// ETX
// ============================================================================

/// Compute Expected Transmission Count from bidirectional delivery ratios.
///
/// ETX = 1 / (d_f × d_r) where d_f and d_r are forward and reverse
/// delivery probabilities (1.0 = perfect, 0.0 = no delivery).
///
/// Clamped to [1.0, 100.0].
pub fn compute_etx(d_forward: f64, d_reverse: f64) -> f64 {
    let product = d_forward * d_reverse;
    if product <= 0.0 {
        return 100.0;
    }
    (1.0 / product).clamp(1.0, 100.0)
}

/// The quality index of a link, path or session: `etx × (1 + rtt_ms / 100)`,
/// lower is better, `1.0` ideal.
///
/// The one place the RTT weighting lives. Path selection scores a path by
/// it, the tree costs a link by it, and the control socket reports it as
/// `lqi`/`sqi`; if they computed it apart they could disagree about which
/// of two links is better, and a path switch would then move traffic onto
/// a link the tree calls worse.
pub fn quality_index(etx: f64, rtt_ms: f64) -> f64 {
    etx * (1.0 + rtt_ms / 100.0)
}

// ============================================================================
// Spin Bit
// ============================================================================

/// Spin bit state for passive RTT estimation.
///
/// Uses asymmetric roles (initiator/responder) per the MMP design:
/// - **Initiator**: flips spin value on each received frame; measures RTT
///   from edge-to-edge intervals.
/// - **Responder**: copies received spin bit into outgoing frames, with a
///   counter guard to filter reordered frames.
pub struct SpinBitState {
    is_initiator: bool,
    current_value: bool,
    /// Highest counter observed with a spin edge (responder guard).
    highest_counter_for_spin: u64,
    /// Time of last spin edge in injected `u64` milliseconds (initiator only,
    /// for RTT measurement).
    last_edge_ms: Option<u64>,
}

impl SpinBitState {
    pub fn new(is_initiator: bool) -> Self {
        Self {
            is_initiator,
            current_value: false,
            highest_counter_for_spin: 0,
            last_edge_ms: None,
        }
    }

    /// Start again as a fresh state with the same role, for a session
    /// whose counters start again.
    pub fn restart(&mut self) {
        *self = Self::new(self.is_initiator);
    }

    /// Check if this is the spin bit initiator.
    pub fn is_initiator(&self) -> bool {
        self.is_initiator
    }

    /// Get the spin bit value to set on an outgoing frame.
    pub fn tx_bit(&self) -> bool {
        self.current_value
    }

    /// Process a received frame's spin bit.
    ///
    /// `now_ms` is the injected monotonic time in milliseconds. Returns an RTT
    /// sample in milliseconds if an edge was detected (initiator only).
    pub fn rx_observe(&mut self, received_bit: bool, counter: u64, now_ms: u64) -> Option<u64> {
        if self.is_initiator {
            // Initiator: when the reflected bit matches what we sent,
            // that completes a round trip. Record the edge time, then
            // flip for the next cycle.
            if received_bit == self.current_value {
                let rtt = self.last_edge_ms.map(|t| now_ms.saturating_sub(t));
                self.last_edge_ms = Some(now_ms);
                self.current_value = !self.current_value;
                rtt
            } else {
                None
            }
        } else {
            // Responder: copy received bit, but only if counter is higher
            // (reordering guard)
            if counter > self.highest_counter_for_spin {
                self.highest_counter_for_spin = counter;
                self.current_value = received_bit;
            }
            None
        }
    }
}

// ============================================================================
// What a state still carries, for tests
// ============================================================================

/// Add `name` to `out` unless `same`: one step of a `fresh_diff`.
#[cfg(any(test, feature = "test-hooks"))]
pub(super) fn note(out: &mut alloc::vec::Vec<&'static str>, name: &'static str, same: bool) {
    if !same {
        out.push(name);
    }
}

/// Whether two floats hold the same value, bit for bit.
#[cfg(any(test, feature = "test-hooks"))]
pub(super) fn same_float(a: f64, b: f64) -> bool {
    a.to_bits() == b.to_bits()
}

// Each `fresh_diff` below names the fields of `self` that differ from
// `fresh`'s, and each `dirtied` builds a state whose every field is away from
// a new one's but those `new` takes as arguments. Both name every field with
// no `..`, so a new field does not compile until it takes a side.

#[cfg(any(test, feature = "test-hooks"))]
impl JitterEstimator {
    /// The fields of `self` that differ from `fresh`'s.
    pub(super) fn fresh_diff(&self, fresh: &Self) -> alloc::vec::Vec<&'static str> {
        let Self { jitter_q4 } = self;
        let mut out = alloc::vec::Vec::new();
        note(&mut out, "jitter_q4", *jitter_q4 == fresh.jitter_q4);
        out
    }

    /// An estimator with every field away from a new one's.
    pub(super) fn dirtied() -> Self {
        Self { jitter_q4: 1600 }
    }
}

#[cfg(any(test, feature = "test-hooks"))]
impl SrttEstimator {
    /// The fields of `self` that differ from `fresh`'s.
    pub(super) fn fresh_diff(&self, fresh: &Self) -> alloc::vec::Vec<&'static str> {
        let Self {
            srtt_us,
            rttvar_us,
            initialized,
        } = self;
        let mut out = alloc::vec::Vec::new();
        note(&mut out, "srtt_us", *srtt_us == fresh.srtt_us);
        note(&mut out, "rttvar_us", *rttvar_us == fresh.rttvar_us);
        note(&mut out, "initialized", *initialized == fresh.initialized);
        out
    }

    /// An estimator with every field away from a new one's.
    pub(super) fn dirtied() -> Self {
        Self {
            srtt_us: 40_000,
            rttvar_us: 5_000,
            initialized: true,
        }
    }
}

#[cfg(any(test, feature = "test-hooks"))]
impl DualEwma {
    /// The fields of `self` that differ from `fresh`'s.
    pub(super) fn fresh_diff(&self, fresh: &Self) -> alloc::vec::Vec<&'static str> {
        let Self {
            short,
            long,
            initialized,
        } = self;
        let mut out = alloc::vec::Vec::new();
        note(&mut out, "short", same_float(*short, fresh.short));
        note(&mut out, "long", same_float(*long, fresh.long));
        note(&mut out, "initialized", *initialized == fresh.initialized);
        out
    }

    /// A detector with every field away from a new one's.
    pub(super) fn dirtied() -> Self {
        Self {
            short: 3.5,
            long: 2.5,
            initialized: true,
        }
    }
}

#[cfg(any(test, feature = "test-hooks"))]
impl OwdTrendDetector {
    /// The fields of `self` that differ from `fresh`'s.
    pub(super) fn fresh_diff(&self, fresh: &Self) -> alloc::vec::Vec<&'static str> {
        let Self { samples, capacity } = self;
        let mut out = alloc::vec::Vec::new();
        note(&mut out, "samples", *samples == fresh.samples);
        note(&mut out, "capacity", *capacity == fresh.capacity);
        out
    }

    /// A detector of `capacity` holding samples, which a new one does not.
    pub(super) fn dirtied(capacity: usize) -> Self {
        let mut detector = Self::new(capacity);
        detector.push(7, 1_200);
        detector.push(8, 1_350);
        detector
    }
}

#[cfg(any(test, feature = "test-hooks"))]
impl SpinBitState {
    /// The fields of `self` that differ from `fresh`'s.
    pub(super) fn fresh_diff(&self, fresh: &Self) -> alloc::vec::Vec<&'static str> {
        let Self {
            is_initiator,
            current_value,
            highest_counter_for_spin,
            last_edge_ms,
        } = self;
        let mut out = alloc::vec::Vec::new();
        note(
            &mut out,
            "is_initiator",
            *is_initiator == fresh.is_initiator,
        );
        note(
            &mut out,
            "current_value",
            *current_value == fresh.current_value,
        );
        note(
            &mut out,
            "highest_counter_for_spin",
            *highest_counter_for_spin == fresh.highest_counter_for_spin,
        );
        note(
            &mut out,
            "last_edge_ms",
            *last_edge_ms == fresh.last_edge_ms,
        );
        out
    }

    /// A spin state of the role `is_initiator` with every other field away
    /// from a new one's.
    pub(super) fn dirtied(is_initiator: bool) -> Self {
        Self {
            is_initiator,
            current_value: true,
            highest_counter_for_spin: 4_000,
            last_edge_ms: Some(9_000),
        }
    }
}
