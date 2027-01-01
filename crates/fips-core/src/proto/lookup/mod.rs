//! Mesh lookups, without I/O.
//!
//! [`Lookups`], in `core.rs`, is the owner of a node's lookups: the ones it
//! started, the ones it passes on or answers for others, and the limits on
//! both. It decides and changes this state, and asks the shell for the rest by
//! the types of `effect.rs`: it reads the node through [`LookupView`] and
//! returns [`LookupEffect`]s. In fips-mesh, `node::handlers::lookup` does the
//! I/O. The wire codec of the two messages is `wire.rs`.

mod core;
mod effect;
mod limits;
mod state;
mod wire;

#[cfg(test)]
mod tests;

#[doc(hidden)]
pub use core::Lookups;
// The lookups lower an answer's path MTU themselves; only the node-level tests
// ask for it alone.
#[cfg(any(test, feature = "test-hooks"))]
pub use core::fold_mtu;
#[doc(hidden)]
pub use effect::{
    Eviction, Ineligibility, LookupCount, LookupEffect, LookupNote, LookupParams, LookupRefusal,
    LookupReject, LookupSend, LookupStep, LookupView, Seen,
};
#[doc(hidden)]
pub use limits::{
    BackoffEntry, LookupBackoff, LookupForwardRateLimiter, MAX_BACKOFF_ENTRIES, MAX_FORWARD_ENTRIES,
};
#[cfg(test)]
pub(crate) use state::MAX_RELAYED_DIGESTS;
#[doc(hidden)]
pub use state::PendingLookup;
pub use wire::{LookupRequest, LookupResponse};

// The tables and their bounds are the lookups' own; only the node-level
// regression tests name them.
#[cfg(any(test, feature = "test-hooks"))]
pub use {
    limits::MAX_RECENT_LOOKUP_REQUESTS,
    state::{MIN_RECENT_PER_PEER, RecentRequest, RecentRequests},
};
