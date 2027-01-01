//! Node-level bookkeeping that is not a protocol layer: the keys the node
//! knows, the path MTU of each destination, what is held for a destination
//! until its session opens, the handshake and session-setup
//! rate limiters, and the time-series stats history. The limiters and the
//! history measure time on the host's clock, taken as a type parameter bounded
//! by [`crate::time::Clock`], with instants passed in.

#[doc(hidden)]
pub mod hold;
#[doc(hidden)]
pub mod identities;
#[doc(hidden)]
pub mod path_mtus;
#[doc(hidden)]
pub mod rate_limit;
#[doc(hidden)]
pub mod stats_history;
