//! The latch that holds the log of a table at its bound to two lines.

use crate::time::{Duration, Instant};

/// How long a bounded table must stay below its bound before its log latch
/// clears.
const BOUND_LOG_HOLD: Duration = Duration::from_secs(60);

/// Holds the log for one bounded table to two lines a minute.
///
/// The first refusal at the bound sets the latch, and the caller logs one
/// `warn!`. While latched, refusals are only counted. The latch clears once
/// the table has stayed below its bound for `BOUND_LOG_HOLD`, and the caller
/// logs one `info!` carrying the count. It decides and returns; it never logs.
pub struct BoundLog<I> {
    latched: bool,
    refused: u64,
    below_since: Option<I>,
}

impl<I: Instant> Default for BoundLog<I> {
    /// A latch not set.
    fn default() -> Self {
        Self {
            latched: false,
            refused: 0,
            below_since: None,
        }
    }
}

impl<I: Instant> BoundLog<I> {
    /// Note `n` refusals; true when this note sets the latch, and the caller
    /// logs one `warn!`.
    pub fn refused(&mut self, n: u64) -> bool {
        if n == 0 {
            return false;
        }
        self.refused = self.refused.saturating_add(n);
        self.below_since = None;
        let newly = !self.latched;
        self.latched = true;
        newly
    }

    /// Note the table's state on a tick; `Some(refused)` when the latch
    /// clears, and the caller logs one `info!`.
    pub fn tick(&mut self, at_bound: bool, now: I) -> Option<u64> {
        if !self.latched {
            return None;
        }
        if at_bound {
            self.below_since = None;
            return None;
        }
        let since = *self.below_since.get_or_insert(now);
        if now.saturating_duration_since(since) < BOUND_LOG_HOLD {
            return None;
        }
        self.latched = false;
        self.below_since = None;
        Some(core::mem::take(&mut self.refused))
    }
}

#[cfg(test)]
#[path = "tests/bound_log.rs"]
mod tests;
