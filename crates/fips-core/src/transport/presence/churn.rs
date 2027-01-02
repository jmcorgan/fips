//! Damping for bindings that keep succeeding and then dying young.

use super::bind_backoff;
use crate::time::{Duration, Instant};

/// Minimum lifetime for a binding to count as a real recovery.
///
/// A socket that dies sooner than this never really came back.
pub const MIN_STABLE_BINDING: Duration = Duration::from_secs(10);

/// Consecutive short-lived bindings before a successful bind is no longer
/// taken for a recovery.
pub const CHURN_THRESHOLD: u32 = 3;

/// Damping for the rebind loop.
///
/// Backoff covers *failed* binds; this covers the opposite and nastier case —
/// binds that keep **succeeding** into a socket that dies moments later. A
/// receive loop that gives up on a persistent error while the interface stays
/// `UP` produces exactly that: tear down, rebind, succeed, fail again, once
/// per second, forever. Undamped it is an `error!`/`info!` pair and a
/// `Degraded`→`Running` health flap every cycle, which defeats both the
/// "log edges, not attempts" rule and the meaning of `Degraded`.
///
/// So: count consecutive bindings that die young, back off between them on
/// the same 1 s → 30 s curve, and once the streak reaches
/// [`CHURN_THRESHOLD`] stop announcing each bind as a recovery — hold the
/// node at its degraded reading until a binding actually survives
/// [`MIN_STABLE_BINDING`]. A binding that holds ends the streak.
#[derive(Debug)]
pub struct ChurnGuard<I> {
    /// Consecutive bindings that died younger than [`MIN_STABLE_BINDING`].
    streak: u32,
    /// When the current binding was established.
    bound_at: Option<I>,
    /// Whether the current binding was announced as a recovery.
    announced: bool,
}

/// What to do about a detach.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DetachOutcome {
    /// Publish absence. `false` when the binding that just died was never
    /// announced, so there is nothing to retract.
    pub retract: bool,
    /// Log the detach edge. `false` once churning — the fact has been said.
    pub log_edge: bool,
    /// This detach is the one that crossed [`CHURN_THRESHOLD`]; say so once.
    pub entered_churn: bool,
    /// Wait this long before trying to bind again.
    pub backoff: Option<Duration>,
}

impl<I> Default for ChurnGuard<I> {
    /// A guard with no history.
    fn default() -> Self {
        Self {
            streak: 0,
            bound_at: None,
            announced: false,
        }
    }
}

impl<I: Instant> ChurnGuard<I> {
    /// Consecutive short-lived bindings, for the log.
    pub fn streak(&self) -> u32 {
        self.streak
    }

    /// Record a successful bind. Returns whether to log the recovery and
    /// publish presence now: `false` while churning, when the bind is held back
    /// until it proves it will last.
    pub fn bound(&mut self, now: I) -> bool {
        self.bound_at = Some(now);
        let announce = self.streak < CHURN_THRESHOLD;
        if announce {
            self.announced = true;
        }
        announce
    }

    /// Called at every look while bound. Returns `true` exactly once, at the
    /// moment a held-back binding has proved stable and should be announced.
    pub fn stabilized(&mut self, now: I) -> bool {
        let Some(bound_at) = self.bound_at else {
            return false;
        };
        if now.saturating_duration_since(bound_at) < MIN_STABLE_BINDING {
            return false;
        }
        let newly_announced = !self.announced;
        self.streak = 0;
        self.announced = true;
        newly_announced
    }

    /// Record a detach.
    pub fn detached(&mut self, now: I) -> DetachOutcome {
        let young = self
            .bound_at
            .is_some_and(|t| now.saturating_duration_since(t) < MIN_STABLE_BINDING);
        self.bound_at = None;

        if young {
            self.streak = self.streak.saturating_add(1);
        } else {
            self.streak = 0;
        }

        DetachOutcome {
            retract: core::mem::take(&mut self.announced),
            log_edge: self.streak < CHURN_THRESHOLD,
            entered_churn: self.streak == CHURN_THRESHOLD,
            backoff: (self.streak > 0).then(|| bind_backoff(self.streak)),
        }
    }
}

#[cfg(test)]
#[path = "tests/churn.rs"]
mod tests;
