//! Shell-side time seam: the host's clocks, read here and passed into the
//! sans-IO cores as arguments.
//!
//! - [`HostClock`] is the process's monotonic clock, as the core's
//!   [`fips_core::time::Clock`]; [`mono_ms`] reads the same clock as `u64`
//!   milliseconds for the cores that still take them.
//! - [`TimerInstant`] is the clock Tokio's timers run on.
//! - [`wall_ms`] is Unix time in milliseconds, for wire timestamps and for
//!   what the control API reports.

use std::sync::LazyLock;
use std::time::{Duration, Instant as StdInstant};

use fips_core::time::{Clock, Instant};

mod timer;
pub(crate) use timer::TimerInstant;

/// `now + d` that never overflows, from the core, for the shell's timers.
pub(crate) use fips_core::time::deadline;

/// The process's monotonic epoch: the first read of [`mono_ms`] or of the
/// test epoch.
static START: LazyLock<StdInstant> = LazyLock::new(StdInstant::now);

/// Monotonic millisecond clock for the MMP time seam.
///
/// The owned `proto::mmp` state takes injected `u64` milliseconds rather than
/// reading a clock. The shell reads this process-monotonic clock at each edge
/// and passes the value in; only deltas between two `mono_ms()` reads are ever
/// compared, so the (process-relative) epoch is immaterial. It reads
/// [`HostClock`], so the two agree.
pub(crate) fn mono_ms() -> u64 {
    let start = *START;
    HostClock
        .now()
        .0
        .saturating_duration_since(start)
        .as_millis() as u64
}

/// The [`mono_ms`] reading of `instant`: its milliseconds from the same
/// epoch, truncated the same way, so it compares exactly with a `mono_ms`
/// value. An instant before the epoch reads 0.
pub(crate) fn mono_ms_at(instant: HostInstant) -> u64 {
    instant.0.saturating_duration_since(*START).as_millis() as u64
}

/// The instant [`mono_ms_at`] reads as `ms`: `ms` milliseconds after the
/// epoch, so a clock kept in whole milliseconds is read as instants that
/// compare exactly as its readings do.
pub(crate) fn mono_at(ms: u64) -> HostInstant {
    deadline(HostInstant(*START), Duration::from_millis(ms))
}

/// Now on [`HostClock`], as the `std::time::Instant` that code holding std
/// instants stores and measures from. Outside test builds it is exactly
/// `std::time::Instant::now()`; in a test it moves with [`advance`] and stops
/// with [`freeze`], as [`mono_ms`] does.
pub(crate) fn mono_now() -> StdInstant {
    HostClock.now().into()
}

/// Current Unix time in milliseconds, or 0 if the system clock reads before
/// the epoch.
pub(crate) fn wall_ms() -> u64 {
    let ms = system_ms();
    #[cfg(test)]
    let ms = ms.saturating_add_signed(hooks::WALL_STEP.with(|s| s.get()));
    ms
}

/// The system clock in Unix milliseconds, without a test's step: what
/// [`wall_ms`] reads outside tests.
pub(crate) fn system_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Unix milliseconds of a routing-table or native-flow instant, as the
/// control socket and its snapshots show it: [`WallStamp::wall_ms`].
pub(crate) fn shown_ms(instant: HostInstant) -> u64 {
    if node_fault!(ShownOnMonoScale) {
        return mono_ms_at(instant);
    }
    if node_fault!(ShownAgeOnSystemClock) {
        return wall_at(system_ms(), instant);
    }
    instant.wall_ms()
}

/// `wall`, a reading of the wall clock taken now, less the monotonic time
/// since `instant` (or plus the time until it).
fn wall_at(wall: u64, instant: HostInstant) -> u64 {
    let now = HostClock.now();
    if instant <= now {
        wall.saturating_sub(now.saturating_duration_since(instant).as_millis() as u64)
    } else {
        wall.saturating_add(instant.saturating_duration_since(now).as_millis() as u64)
    }
}

/// The host's monotonic clock: the clock the library's types that take
/// instants are measured on, such as the coordinate cache. A step of the
/// system clock does not move it. It reads the core's
/// [`fips_core::time::Clock`].
#[derive(Clone, Copy, Debug, Default)]
pub struct HostClock;

impl Clock for HostClock {
    type Instant = HostInstant;

    fn now(&self) -> HostInstant {
        #[cfg(not(test))]
        let now = StdInstant::now();
        #[cfg(test)]
        let now = hooks::FROZEN
            .with(|f| f.get())
            .unwrap_or_else(StdInstant::now)
            + hooks::MONO_ADVANCE.with(|a| a.get());
        HostInstant(now)
    }
}

/// An instant of [`HostClock`]: a `std::time::Instant`, wrapped so it can
/// implement the core's trait. A caller builds one from a
/// `std::time::Instant` with `From`, which outside tests is the value
/// `HostClock` reads at the same moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostInstant(StdInstant);

impl Instant for HostInstant {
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

impl From<StdInstant> for HostInstant {
    fn from(instant: StdInstant) -> Self {
        Self(instant)
    }
}

impl From<HostInstant> for StdInstant {
    fn from(instant: HostInstant) -> Self {
        instant.0
    }
}

/// Unix milliseconds of an instant, for the control API and logs, which
/// report times as wall-clock stamps.
pub(crate) trait WallStamp {
    /// The instant as Unix time in milliseconds.
    fn wall_ms(self) -> u64;
}

impl WallStamp for HostInstant {
    /// The wall clock now, less the monotonic time since `self` (or plus the
    /// time until it). Two clock reads, so the value can be off by the time
    /// between them.
    fn wall_ms(self) -> u64 {
        wall_at(wall_ms(), self)
    }
}

/// Test hooks: per-thread offsets on the two clocks, so a test can step the
/// wall clock or advance the monotonic one without waiting.
///
/// Each `#[test]` runs on its own thread, so an offset reaches only the test
/// that set it. It does not reach the worker threads of a multi-thread
/// runtime.
#[cfg(test)]
mod hooks {
    use std::cell::Cell;
    use std::time::Duration;

    thread_local! {
        /// Signed milliseconds added to `wall_ms`.
        pub(super) static WALL_STEP: Cell<i64> = const { Cell::new(0) };
        /// Time added to `HostClock` and `mono_ms`.
        pub(super) static MONO_ADVANCE: Cell<Duration> = const { Cell::new(Duration::ZERO) };
        /// The instant this thread's monotonic clock was stopped at, if it was.
        pub(super) static FROZEN: Cell<Option<std::time::Instant>> = const { Cell::new(None) };
    }
}

/// Step this thread's wall clock by `ms` milliseconds, either way. Moves
/// [`wall_ms`], and not [`HostClock`] or [`mono_ms`].
#[cfg(test)]
pub(crate) fn step_wall(ms: i64) {
    hooks::WALL_STEP.with(|s| s.set(s.get() + ms));
}

/// Advance this thread's monotonic clock by `d`. Moves [`HostClock`] and
/// [`mono_ms`], and not [`wall_ms`].
#[cfg(test)]
pub(crate) fn advance(d: Duration) {
    hooks::MONO_ADVANCE.with(|a| a.set(a.get() + d));
}

/// Stop this thread's monotonic clock where it reads now, so that from here
/// on [`HostClock`] and [`mono_ms`] move only by [`advance`], however long the
/// test takes to run. Moves nothing on other threads, nor [`wall_ms`].
///
/// The process's epoch is started first, so the frozen instant is never
/// before it: otherwise, in a process whose first read comes after this,
/// [`mono_ms`] would read 0 until an advance passed the gap.
#[cfg(test)]
pub(crate) fn freeze() {
    LazyLock::force(&START);
    hooks::FROZEN.with(|f| f.set(Some(StdInstant::now())));
}

/// Whether this thread's monotonic clock is stopped by [`freeze`].
#[cfg(test)]
pub(crate) fn is_frozen() -> bool {
    hooks::FROZEN.with(|f| f.get().is_some())
}

/// A clock with a fixed instant to count test times from, so a test can name
/// an instant in milliseconds whichever clock the code under test runs on.
#[cfg(test)]
pub(crate) trait TestEpoch: Clock {
    /// The instant that [`at`] counts from.
    fn epoch() -> Self::Instant;
}

#[cfg(test)]
impl TestEpoch for HostClock {
    fn epoch() -> HostInstant {
        HostInstant(*START)
    }
}

/// The instant `ms` milliseconds after `C`'s test epoch.
#[cfg(test)]
pub(crate) fn at<C: TestEpoch>(ms: u64) -> C::Instant {
    C::epoch()
        .checked_add(Duration::from_millis(ms))
        .expect("a test instant fits the clock's range")
}

#[cfg(test)]
mod tests;
