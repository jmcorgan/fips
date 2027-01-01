//! The clock that Tokio's timers run on, for the parts of a transport that
//! decide by time and take their instants as arguments.

use fips_core::time::Instant;
use std::time::Duration;

/// An instant of the clock Tokio's timers run on. Outside tests it is the
/// monotonic clock that [`HostInstant`](super::HostInstant) reads as well. A
/// test that pauses Tokio's time stops this one and not that one, so an instant
/// that is held against a Tokio timer is taken here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TimerInstant(tokio::time::Instant);

impl TimerInstant {
    /// Now.
    pub(crate) fn now() -> Self {
        Self(tokio::time::Instant::now())
    }
}

impl Instant for TimerInstant {
    fn saturating_duration_since(self, earlier: Self) -> Duration {
        self.0.saturating_duration_since(earlier.0)
    }

    fn checked_add(self, d: Duration) -> Option<Self> {
        self.0.checked_add(d).map(Self)
    }

    fn checked_sub(self, d: Duration) -> Option<Self> {
        self.0.checked_sub(d).map(Self)
    }
}
