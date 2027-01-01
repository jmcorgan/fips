//! Sans-IO diagnostic-probe state.
//!
//! Pure, runtime-agnostic decisions for the `probe` diagnostic: a four-stage
//! machine (resolve, path, session, rtt) driven one step per rx-loop tick.
//! fips-mesh steps it in `node::probes` and carries its actions out in
//! `node::handlers::probe`; the control-socket projection lives in
//! `control::probe`.
//!
//! - `core.rs` — the [`Probe`] stage machine, its [`Observation`] input and
//!   [`ProbeAction`] output, and the pure [`describe_path`] LCA arithmetic.
//! - `state.rs` — the stage/verdict/reason vocabulary and the plain-data
//!   preflight and report snapshots.
//! - `limits.rs` — budget floors, latch counts, and the registry cap.

mod core;
mod limits;
mod state;

#[cfg(test)]
mod tests;

pub use core::{Budgets, Observation, Probe, ProbeAction, describe_path};
pub use limits::{MAX_CONCURRENT_PROBES, REAP_MS};
pub use state::{
    FailKind, LeftIntact, LookupOutcomeKind, NextHopFacts, NoHopReason, Overall, PathFacts,
    Preflight, ProbeSnapshot, ResolveSource, RttCounters, StageRecord, StageVerdict,
};
