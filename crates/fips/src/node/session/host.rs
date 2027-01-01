//! What of a session is the host's: the clock its timers run on, the process's
//! epoch tags, the thread's randomness, the node's configuration, and the line
//! logged when that does not fit.
//!
//! The rest of this directory only decides and is given these. A scan holds it
//! to that (`node/settle/tests/owners.rs`), with this file left out.

use crate::identity::OsEntropy;
use fips_core::proto::fsp::rekey::{FspProfile, SessionLocal};
use fips_core::proto::rekey::{
    Config, Env, EpochTag, JitterSource, MAX_AFTER, Params, TagSource, Tags,
};
use fips_core::time::Clock;
use rand::RngExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// The target of the lines here: this directory's module, whichever file a line
/// is in, since log filters name it.
const LINES: &str = "fips::node::session";

/// The clock the session table measures its timers on: the host's monotonic
/// clock, so a step of the system clock neither fires nor holds a session
/// timer. Times the control API reports are converted to Unix milliseconds at
/// the edge, through `WallStamp`.
pub(crate) type SessionClock = crate::time::HostClock;

/// An instant on [`SessionClock`].
pub(crate) type SessionInstant = <SessionClock as Clock>::Instant;

/// `at` in the milliseconds the session MMP counts in, as
/// `crate::time::mono_ms` reads them.
pub(super) fn millis(at: SessionInstant) -> u64 {
    crate::time::mono_ms_at(at)
}

/// The session clock's instant `ms` milliseconds after its test epoch.
#[cfg(test)]
pub(crate) fn session_at(ms: u64) -> SessionInstant {
    crate::time::at::<SessionClock>(ms)
}

/// `ms` milliseconds after `t`, for tests that name an instant relative to
/// another.
#[cfg(test)]
pub(crate) fn session_after(t: SessionInstant, ms: u64) -> SessionInstant {
    use fips_core::time::Instant as _;
    t.checked_add(Duration::from_millis(ms))
        .expect("a test instant fits the clock's range")
}

// The session machines draw their rekey jitter over the range the deployed
// trigger has always used.
const _: () = assert!(Config::fsp().jitter as i64 == crate::node::REKEY_JITTER_SECS);

/// The epoch tags of every session and link machine in the process, so no
/// tag is reused while the process runs.
static TAGS: Mutex<TagSource> = Mutex::new(TagSource::new());

/// The process's epoch tag source as a machine's `Env` borrows it: each
/// draw takes the lock for that draw alone, so a step that draws no tag
/// (every frame a machine opens in steady state) never touches it.
pub(crate) struct GlobalTags;

impl Tags for GlobalTags {
    /// The next tag of the process's source.
    fn draw(&mut self) -> EpochTag {
        TAGS.lock().unwrap_or_else(PoisonError::into_inner).draw()
    }
}

/// Rekey jitter drawn from the thread's random generator.
pub(crate) struct ThreadJitter;

impl JitterSource for ThreadJitter {
    /// A value drawn uniformly from `[0, bound]`.
    fn draw(&mut self, bound: u16) -> u16 {
        rand::rng().random_range(0..=bound)
    }
}

/// The parameters a session's rekey machine runs with, from the node's
/// configuration: the rekey thresholds (`node.rekey.after_secs` and
/// `after_messages`) start the machine's own rekeys; the handshake timeout,
/// the tick and the resend count bound the first handshake's setup resends
/// and shape its retained msg3's ladder, the confirmation window and the
/// rekey msg3 ladder; everything else is the session defaults. A timeout
/// below the default never shortens the 41 s for which a responder answers
/// frames under the previous keys: the machine holds that at its minimum.
///
/// A threshold above what the machine accepts (the configuration idiom for
/// switching that trigger off) is taken as the largest it accepts, which
/// never falls due in practice. A session has no link age, and its machine
/// never reads the IK msg1 eligibility rule the link-age setting serves, so
/// that setting is zero and the time trigger is bounded below only by the
/// jitter, as the configuration's own validation bounds it. A session responder
/// holds no pending epoch, so the pending hold bounds nothing here (the
/// abandon backoff has a cap of its own); it is still raised above the
/// confirmation window when a long handshake timeout would otherwise put it
/// below, which the machine refuses. Timers the machine still refuses (a
/// handshake timeout under 4 s, the tick plus 3 s) fall back to the session
/// defaults, with a warning the first time.
pub(crate) fn session_params(node: &crate::config::NodeConfig) -> Params {
    static TIMERS_WARNED: AtomicBool = AtomicBool::new(false);
    let base = Config {
        link_age: Duration::ZERO,
        ..Config::fsp()
    };
    let handshake = Duration::from_secs(node.rate_limit.handshake_timeout_secs);
    let check = crate::node::TICK;
    let confirm = handshake.saturating_add(check);
    let configured = Config {
        handshake,
        check,
        resends: u8::try_from(node.rate_limit.handshake_max_resends).unwrap_or(u8::MAX),
        hold: base
            .hold
            .max(confirm.saturating_add(Duration::from_secs(1))),
        ..base
    };
    let timers = match Params::new(configured) {
        Ok(_) => configured,
        Err(e) => {
            if !TIMERS_WARNED.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    target: LINES,
                    error = %e,
                    handshake_timeout_secs = node.rate_limit.handshake_timeout_secs,
                    "Session rekey timers use the defaults: the configured handshake timeout does not fit the 1 s tick"
                );
            }
            base
        }
    };
    let triggered = Config {
        after: Duration::from_secs(node.rekey.after_secs.min(MAX_AFTER)),
        messages: node.rekey.after_messages.min(base.soft),
        ..timers
    };
    // The configuration's validation refuses an interval at or below the
    // jitter and a message trigger of zero, so only a configuration built
    // without it reaches the fallback.
    Params::new(triggered).unwrap_or_else(|e| {
        tracing::warn!(target: LINES, error = %e, "Session rekeys use the default thresholds");
        Params::new(timers).expect("the session defaults are valid")
    })
}

/// Run `f` with the environment a session call borrows: no session
/// indices, no transport, the process's epoch tags, no decrypt workers, the
/// thread's jitter and this node's keys for the call, `local`.
pub(super) fn with_env<R>(
    local: &SessionLocal,
    f: impl FnOnce(&mut Env<'_, FspProfile<OsEntropy>>) -> R,
) -> R {
    with_scratch(local, &mut Vec::new(), f)
}

/// As [`with_env`], with the trial opens writing into `scratch`, a buffer
/// the caller keeps across frames.
pub(super) fn with_scratch<R>(
    local: &SessionLocal,
    scratch: &mut Vec<u8>,
    f: impl FnOnce(&mut Env<'_, FspProfile<OsEntropy>>) -> R,
) -> R {
    let mut env = Env {
        indices: &mut (),
        transport: (),
        tags: &mut GlobalTags,
        workers: false,
        jitter: &mut ThreadJitter,
        local,
        scratch,
    };
    f(&mut env)
}
