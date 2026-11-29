//! FIPS: Free Internetworking Peering System
//!
//! A distributed, decentralized network routing protocol for mesh nodes
//! connecting over arbitrary transports.

// Name the `alloc` crate directly so the sans-IO protocol cores can spell their
// heap-type imports in `no_std`-forward form (`alloc::sync::Arc`,
// `alloc::collections::BTreeMap`). The crate remains `std`; this only reduces the
// distance to extracting the pure cores into a `no_std` crate later.
extern crate alloc;

/// Whether the mutation lane's switch `$f` is on (`fips_core::faults`, read
/// from `FIPS_NODE_FAULTS`). Outside test builds and the `test-hooks`
/// feature it is the literal `false`, so production code has no switch to
/// turn and the branch it guards compiles away. The feature is for the chaos
/// break image alone. Defined before the modules so every one of them sees
/// it.
#[cfg(any(test, feature = "test-hooks"))]
macro_rules! node_fault {
    ($f:ident) => {
        fips_core::faults::on(fips_core::faults::Fault::$f)
    };
}

/// Outside test builds and the `test-hooks` feature no break can be
/// switched on.
#[cfg(not(any(test, feature = "test-hooks")))]
macro_rules! node_fault {
    ($f:ident) => {
        false
    };
}

pub mod cache;
pub mod config;
pub mod control;
pub(crate) mod dnsmsg;
#[cfg(target_os = "linux")]
pub mod gateway;
pub mod hosts;
pub mod identity;
// Declared before `node` (and named to sort there) because it carries
// `#[macro_use]`: the tick instrumentation macro must be in scope for the
// modules that follow.
#[macro_use]
pub(crate) mod instr;
pub mod ipv6tun;
pub mod mdns;
pub mod native;
pub mod node;
pub mod noise;
pub mod nostr;
#[cfg(test)]
mod packaging_tests;
pub mod peer;
pub mod perf_profile;
pub(crate) use fips_core::proto;
#[cfg(test)]
pub(crate) mod testutil;
mod time;
pub mod transport;
pub mod utils;
pub mod version;

// The core crate, so an embedder reaches its types as `fips::fips_core::...`
// without a second dependency. Each core type has this one public home; the
// modules below export only what this crate defines.
pub use fips_core;

// Re-export identity types
pub use identity::{AuthChallenge, Identity};

// Re-export config types
pub use config::{Config, ConfigError, IdentityConfig, NymConfig, TorConfig, UdpConfig};
pub use ipv6tun::config::{DnsConfig, TunConfig};

// Re-export the hand-over of an externally established link, and the
// Nostr punch-packet test
pub use node::handoff::{BootstrapHandoffResult, EstablishedTraversal};
pub use nostr::is_punch_packet;

// Re-export transport types
pub use transport::udp::UdpTransport;
pub use transport::{
    DiscoveredPeer, Link, LinkState, PacketRx, PacketTx, ReceivedPacket, Transport, TransportError,
    TransportHandle, TransportState, TransportType, packet_channel,
};

// Re-export cache types
pub use cache::CoordCache;

// The host's monotonic clock and its instant, which the library's
// time-taking types are measured on.
pub use time::{HostClock, HostInstant};

// Re-export peer types
pub use peer::{ActivePeer, ConnectivityState, PeerError};

// Re-export node types
#[cfg(unix)]
pub use node::AppOwnedUdpSocket;
pub use node::{NetmonTrigger, Node, NodeError, NodeState, UpdatePeersOutcome};
