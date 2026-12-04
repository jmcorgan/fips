//! Sans-IO (runtime-agnostic) protocol state machines.
//!
//! A module here has been migrated out of the async node shell; the async
//! I/O adapters remain in `node::handlers`.

mod error;
pub use error::Error;

pub mod bloom;
pub(crate) mod codec;
pub mod coord;
pub mod fmp;
pub mod framing;
pub mod fsp;
pub mod link;
pub mod lookup;
#[cfg(any(test, feature = "test-hooks"))]
pub mod math;
#[cfg(not(any(test, feature = "test-hooks")))]
pub(crate) mod math;
pub mod mmp;
pub mod path;
#[doc(hidden)]
pub mod probe;
#[doc(hidden)]
pub mod rate_limit;
#[doc(hidden)]
pub mod rekey;
pub mod routing;
#[doc(hidden)]
pub mod settle;
pub mod stp;
