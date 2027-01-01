//! Shared SOCKS5 / proxied-transport building blocks.
//!
//! The Tor and Nym transports both dial outbound through a local SOCKS5
//! proxy and share the same dialer, the same loops for each connection and
//! the same base counters. That shared surface lives here so it is written
//! once rather than copied into each transport.

mod conn;
mod dialer;
mod stats;

pub(crate) use conn::{Proxied, send};
pub use dialer::{DialError, Socks5Auth, Socks5Dialer, SocksTarget};
pub(crate) use stats::{ProxiedStats, ProxiedStatsBase};

#[cfg(test)]
pub(crate) mod mock;

#[cfg(test)]
#[path = "tests/lane.rs"]
mod lane_tests;

#[cfg(test)]
#[path = "tests/both.rs"]
mod both_tests;
