//! MMP tuning constants (EWMA parameters, report-interval bounds, defaults).
//!
//! The plain values the owned sender/receiver/metrics state machines and the
//! shell config clamp against. Re-exported from the module root so external
//! callers keep the `crate::proto::mmp::<CONST>` path.

// --- EWMA parameters ---

/// Dual EWMA short-term: α = 1/4.
pub(crate) const EWMA_SHORT_ALPHA: f64 = 0.25;

/// Dual EWMA long-term: α = 1/32.
pub(crate) const EWMA_LONG_ALPHA: f64 = 1.0 / 32.0;

// --- Timing defaults (milliseconds) ---

/// Default report interval before SRTT is available (cold start).
pub const DEFAULT_COLD_START_INTERVAL_MS: u64 = 200;

/// Minimum report interval (SRTT clamp floor).
///
/// Raised from 100ms to 1000ms: parent re-evaluation runs every 60s,
/// so 60 samples/cycle is more than sufficient for EWMA convergence (~10).
/// The cold-start phase uses `DEFAULT_COLD_START_INTERVAL_MS` (200ms) for
/// fast initial SRTT convergence before transitioning to this floor.
pub const MIN_REPORT_INTERVAL_MS: u64 = 1_000;

/// Maximum report interval (SRTT clamp ceiling).
pub const MAX_REPORT_INTERVAL_MS: u64 = 5_000;

/// Number of SRTT samples before transitioning from cold-start to normal floor.
///
/// During cold-start, report intervals use `DEFAULT_COLD_START_INTERVAL_MS` as
/// the floor to gather SRTT samples quickly. After this many updates, the floor
/// switches to `MIN_REPORT_INTERVAL_MS`.
pub(crate) const COLD_START_SAMPLES: u32 = 5;

/// Default OWD ring buffer capacity.
pub const DEFAULT_OWD_WINDOW_SIZE: usize = 32;

/// Least OWD ring buffer capacity: a slope needs two samples.
pub const MIN_OWD_WINDOW_SIZE: usize = 2;

/// Greatest OWD ring buffer capacity. The ring is allocated up front, once
/// per peer and per session, and nothing reads the trend beyond display.
pub const MAX_OWD_WINDOW_SIZE: usize = 4096;

/// Greatest number of counters one session's metrics hold as used for
/// frames that never left the node and not yet covered by a report. A
/// counter recorded past it is still counted, but reads as loss.
pub(crate) const MAX_UNSENT_HELD: usize = 4096;

/// Default operator log interval in seconds.
pub const DEFAULT_LOG_INTERVAL_SECS: u64 = 30;

// --- Session-layer timing defaults ---
// Session reports are routed end-to-end (bandwidth cost on every transit link),
// so intervals are higher than link-layer.

/// Session-layer minimum report interval.
pub const MIN_SESSION_REPORT_INTERVAL_MS: u64 = 500;

/// Session-layer maximum report interval.
pub const MAX_SESSION_REPORT_INTERVAL_MS: u64 = 10_000;

/// Session-layer cold-start report interval (before SRTT is available).
pub const SESSION_COLD_START_INTERVAL_MS: u64 = 1_000;

// --- Path MTU ---

/// Smallest remote-supplied transport path MTU this node will act on.
///
/// The `path_mtu` field is an unsigned per-hop transit annotation carried
/// outside `proof_bytes`, and the `MtuExceeded` and `PathBroken` signals
/// arrive unencrypted, so any forwarder on the path can lower it. Below this
/// value the quantities derived from it degenerate: at a transport MTU of 137
/// or less, `mss_ceiling` saturates to a TCP MSS of zero, at 138 it is a
/// single byte, and the derived MSS stays under a hundred all the way to 236.
/// At the floor itself the derived inner IPv6 MTU is 179 and the TCP MSS is
/// 119, clear of both the zero cliff and that band.
///
/// A candidate below the floor is ignored — treated as no information at all,
/// never applied and never stored — rather than clamped, because clamping
/// would fabricate an estimate the node has no basis for. Locally derived link
/// MTUs are not subject to the floor; it applies only to values a remote party
/// supplied. A local value is exact, so the SYN-time clamp honours it however
/// small and refuses only the zero cliff, which no provenance makes usable.
///
/// It lives here rather than beside the arithmetic that consumes it because it
/// is a protocol policy decision — how little a remote party may claim before
/// this node stops believing it — and the path-MTU state machine that owns
/// that rule is in this module.
pub const MIN_ACTIONABLE_PATH_MTU: u16 = 256;

/// Smallest path MTU this node will act on when the claim arrives on the
/// unauthenticated reactive carrier, `MtuExceeded`.
///
/// Held equal to [`MIN_ACTIONABLE_PATH_MTU`] so no hop legitimately configured
/// with a small transport MTU loses reactive feedback. It is a separate
/// constant because the carriers differ in what stands behind them. An
/// authenticated `PathMtuNotification` comes from a party this node has
/// verified. A discovery response counts only when it answers this node's own
/// lookup with a valid proof, although the proof does not cover its
/// `path_mtu`. This one comes from whoever could route a datagram here. What
/// keeps a legal-but-forged claim from pinning a session is corroboration
/// against what this node has actually sent, not this floor. Raising it (576
/// is the value the original path-MTU floor design proposed, and derives an
/// inner IPv6 MTU of 499) bounds the outcome of an uncorroborated claim
/// further, at the cost of ignoring an honest report from any hop configured
/// between the two values.
pub const MIN_REACTIVE_PATH_MTU: u16 = MIN_ACTIONABLE_PATH_MTU;
