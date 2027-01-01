//! Sans-IO mesh lookup protocol state.
//!
//! Pure, runtime-agnostic mesh lookup state and rate limiting, migrated out
//! of the async node shell. The async I/O handlers remain in
//! `node::handlers::lookup`. The mesh lookup wire codec now lives here in
//! `wire.rs` (the `LookupRequest` / `LookupResponse` structs), per the
//! wire-migrates-with-subsystem policy.
//!
//! The sans-IO decision core lives in `core.rs`: it defines the `RoutingView`
//! read-seam trait plus the `plan_forward` / `plan_initiate` LookupRequest
//! planners and their `LookupAction` / `ForwardOutcome` types. The async
//! shell decodes wire
//! bytes, calls the planner, and drives the returned actions.

mod core;
mod limits;
mod state;
mod wire;

#[cfg(test)]
mod tests;

#[doc(hidden)]
pub use core::{
    Classification, ForwardOutcome, Ineligibility, InitiateDecision, LookupAction, PollOutcome,
    RequestOutcome, ResponseRoute, RoutingView, classify_request, classify_response,
    initiate_failed, initiate_gate, on_response_accepted, plan_initiate, plan_transit_forward,
    poll_pending,
};
// The shell forwards through `plan_transit_forward`; the planner it wraps is
// named directly only by the tests of its peer selection.
#[cfg(test)]
pub(crate) use core::plan_forward;
#[doc(hidden)]
pub use limits::{
    BackoffEntry, LookupBackoff, LookupForwardRateLimiter, LookupSignRateLimiter,
    MAX_BACKOFF_ENTRIES, MAX_FORWARD_ENTRIES, MAX_RECENT_LOOKUP_REQUESTS,
};
#[cfg(test)]
pub(crate) use state::MAX_RELAYED_DIGESTS;
#[doc(hidden)]
pub use state::{Lookup, PendingLookup, RecentRequest};
// The eviction policy reads the share floor through `Lookup::peer_share`;
// only the node-level regression tests name the constant itself.
#[cfg(any(test, feature = "test-hooks"))]
pub use state::MIN_RECENT_PER_PEER;
pub use wire::{LookupRequest, LookupResponse};
