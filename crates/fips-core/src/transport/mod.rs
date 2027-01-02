//! Transport value types, and what the transports decide without a socket.
//!
//! The identifiers, address and statistics types a transport and the
//! protocol cores both name. The transports themselves, which own sockets
//! and devices, stay in fips-mesh, which names these types by their
//! paths here.
//!
//! The modules hold the rules a transport of a host follows, the same for each
//! host. They may use the rest of this crate. The rest of this crate names only
//! the types re-exported below, never a module here; a test holds that.

#[doc(hidden)]
pub mod ethernet;
#[doc(hidden)]
pub mod framing;
#[doc(hidden)]
pub mod mtu;
#[doc(hidden)]
pub mod presence;
#[doc(hidden)]
pub mod stream;
mod types;
#[doc(hidden)]
pub mod udp;

pub use types::{Lane, LinkDirection, LinkId, LinkStats, TransportAddr, TransportId};
