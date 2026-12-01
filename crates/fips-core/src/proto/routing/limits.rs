//! Routing error signal rate limiting.
//!
//! Prevents routing error floods (CoordsRequired / PathBroken) by
//! rate-limiting error signals per destination address at transit nodes.
//!
//! Runtime-agnostic: the clock is injected as `now`, an instant of the
//! caller's monotonic clock, rather than read internally, and per-destination
//! state lives in an `alloc` `BTreeMap` for `no_std` portability and
//! deterministic ordering. Only differences between two instants are
//! compared, and the intervals are milliseconds.

use crate::identity::NodeAddr;
use crate::proto::rate_limit::{PerAddrRateLimiter, RecordOutcome};
use crate::time::Instant;

/// Default minimum interval between error signals: 100 ms (max 10 errors/sec
/// per destination).
const DEFAULT_MIN_INTERVAL_MS: u64 = 100;

/// Maximum age of a per-destination entry before cleanup: 10 s.
const MAX_AGE_MS: u64 = 10_000;

/// Rate limiter for routing error signals (CoordsRequired / PathBroken).
///
/// Tracks the last time a routing error was sent for each destination
/// address and enforces a minimum interval to prevent floods.
/// What the limiter decided about one candidate routing-error signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitVerdict {
    /// Send it; the destination was recorded.
    Admit,
    /// Send it, but the destination map was full so the destination was not
    /// recorded and the interval will not suppress its successor. Emission
    /// stays bounded by the per-peer error budget in this state.
    AdmitAtCapacity,
    /// Suppress it; an error for this destination went out within the interval.
    Suppress,
}

pub struct RoutingErrorRateLimiter<I>(PerAddrRateLimiter<I>);

impl<I: Instant> RoutingErrorRateLimiter<I> {
    /// Create a new rate limiter.
    ///
    /// Default: max 10 errors/sec per destination (100ms interval).
    pub fn new() -> Self {
        Self(PerAddrRateLimiter::new(DEFAULT_MIN_INTERVAL_MS, MAX_AGE_MS))
    }

    /// Create a rate limiter with a custom minimum interval in milliseconds.
    pub fn with_interval_ms(min_interval_ms: u64) -> Self {
        Self(PerAddrRateLimiter::new(min_interval_ms, MAX_AGE_MS))
    }

    /// Check if we should send a routing error for this destination at
    /// `now`.
    ///
    /// Returns true if enough time has passed since the last error for
    /// this destination, or if this is the first error. Updates internal
    /// state when returning true.
    pub fn should_send(&mut self, dest_addr: &NodeAddr, now: I) -> bool {
        self.check(dest_addr, now) != LimitVerdict::Suppress
    }

    /// Decide one candidate error signal, distinguishing an ordinary admit
    /// from one made only because the destination map was full.
    ///
    /// The caller needs the difference because the two say different things
    /// about the node: `AdmitAtCapacity` means the interval gate is no longer
    /// suppressing anything for this destination, and only the per-peer budget
    /// is bounding emission.
    pub fn check(&mut self, dest_addr: &NodeAddr, now: I) -> LimitVerdict {
        match self.0.check_and_record(dest_addr, now) {
            RecordOutcome::Admit => LimitVerdict::Admit,
            RecordOutcome::AdmitAtCapacity => LimitVerdict::AdmitAtCapacity,
            RecordOutcome::Suppress => LimitVerdict::Suppress,
        }
    }

    /// Remove entries older than max_age.
    #[cfg(test)]
    pub fn cleanup(&mut self, now: I) {
        self.0.cleanup(now);
    }

    #[cfg(any(test, feature = "test-hooks"))]
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Sweeps the inner map has run since construction. Read by the test
    /// holding the amortization property.
    #[cfg(test)]
    pub fn sweeps(&self) -> u64 {
        self.0.sweeps()
    }
}

impl<I: Instant> Default for RoutingErrorRateLimiter<I> {
    fn default() -> Self {
        Self::new()
    }
}
