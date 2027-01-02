//! The `no_std` core of FIPS.
//!
//! Code in this crate builds for any target with an allocator. The rule that
//! keeps it so: no `std`, no async runtime, no OS calls, and no target `cfg`.
//! Anything that needs one of those belongs in fips-mesh (library `fips`), which
//! supplies it to the core rather than the core reaching for it.
//!
//! # Stability
//!
//! The public items fall in two tiers.
//!
//! The stable tier is the items these docs show: the protocol's
//! identifiers, wire formats and their codecs, its constants, and the state
//! and decision logic a driver of the core reads and calls. The crate's
//! semver promise covers them.
//!
//! Two kinds of public item are outside that promise, and may change or go
//! in any release:
//!
//! - Items hidden from the docs with `#[doc(hidden)]`: mechanism a driver
//!   may need, but whose shape may still change. That covers the lifecycle
//!   and state machines a driver steps (`proto::rekey`, `proto::settle` and
//!   `proto::probe`, the non-wire parts of `proto::lookup`, `proto::mmp` and
//!   `proto::path` other than the `PATH_` constants the docs show, the FMP
//!   and FSP lifecycle cores, the spanning tree's state and
//!   `proto::bloom::BloomState`), the node's identity cache, path MTUs, held
//!   datagrams, rate limiters and statistics history (`node`), the
//!   per-address limiter (`proto::rate_limit`), `transport::ethernet`,
//!   `transport::framing`, `transport::mtu`, `transport::presence`,
//!   `transport::stream`, `transport::udp`, `utils::bound_log`, `utils::counts`,
//!   `utils::hash`, `utils::onlink`, `utils::punch`, `utils::routable` and
//!   `utils::verdict`, and single items elsewhere, such as the Noise
//!   session's worker hand-outs. The compiler does not stop another crate
//!   from using them, so a crate that does takes on that risk.
//! - Items compiled only with the `test-hooks` feature, which exists for
//!   fips-mesh's tests and its chaos test image. No package build enables
//!   it.
//!
//! `noise::aead::AeadKey` is an alias whose type depends on the `ring`
//! feature: `ring::aead::LessSafeKey` with it and
//! `chacha20poly1305::ChaCha20Poly1305` without it. That makes both crates
//! public dependencies, so a major release of either is a breaking release
//! of this one.

#![no_std]

extern crate alloc;

// Tests run on the host, where the standard library is available. So do
// the builds that enable `test-hooks`, fips-mesh's tests and its chaos
// break image; the per-thread DH counter it exposes (`noise::dh_ops`) needs
// `std`.
#[cfg(any(test, feature = "test-hooks"))]
extern crate std;

/// Whether the mutation lane's switch `$f` is on (see `faults.rs`). Outside
/// test builds and the `test-hooks` feature it is the literal `false`, so
/// production code has no switch to turn and the branch it guards compiles
/// away. Defined before the modules so every one of them sees it.
#[cfg(any(test, feature = "test-hooks"))]
macro_rules! node_fault {
    ($f:ident) => {
        $crate::faults::on($crate::faults::Fault::$f)
    };
}

/// Outside test builds no break can be switched on.
#[cfg(not(any(test, feature = "test-hooks")))]
macro_rules! node_fault {
    ($f:ident) => {
        false
    };
}

pub mod cache;
pub mod entropy;
#[doc(hidden)]
#[cfg(any(test, feature = "test-hooks"))]
pub mod faults;
pub mod identity;
pub mod node;
pub mod noise;
pub mod proto;
#[doc(hidden)]
#[cfg(any(test, feature = "test-hooks"))]
pub mod scan;
pub mod time;
pub mod transport;
pub mod utils;

#[cfg(test)]
mod testutil;
