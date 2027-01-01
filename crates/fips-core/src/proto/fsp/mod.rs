//! Sans-IO FSP (end-to-end session) protocol.
//!
//! The FSP session **wire** — the message types
//! (`SessionSetup`/`SessionAck`/`SessionMsg3`), the packet flags, the
//! `SessionMessageType` inner-message catalog, and the prefix/header/
//! inner-header codec — migrated out of the async node shell (`protocol::session`
//! + `node::session_wire`) per the wire-migrates-with-subsystem policy.
//!
//! The `SessionEntry` session state machine stays shell-side in
//! `node::session`; the keys it holds live in a rekey machine on this
//! layer's profile in `rekey/`, the one part of this module that names
//! Noise. The rest of `proto::fsp` carries no crypto. It imports the shared
//! [`crate::proto::Error`] and the address-only coordinate helpers downward
//! from `crate::proto::stp`.
//!
//! - `core.rs` — the stateless [`Fsp`] anchor + [`FspAction`]: the
//!   reaction to a `CoordsRequired`. No clock/crypto/I/O/tracing. The bounded
//!   queue of what waits for a session is `crate::node::hold`'s. The first
//!   handshake and every rekey, cutover and drain belong to the session
//!   rekey machine.
//! - `rekey/` — the session profile of the shared rekey machine (Noise XK),
//!   the one part of this module that holds keys; hidden. The fips-mesh crate's
//!   session table holds one machine per session, from its first handshake.
//! - `quorum.rs` — what a `PathBroken` does to a destination's cached
//!   coordinates: the distinct-link quorum that gates demoting verified ones.
//!   Clock injected.
//! - `wire.rs` — the FSP session wire codec and message types. Clock-free,
//!   crypto-free.

mod core;
#[doc(hidden)]
pub mod quorum;
#[doc(hidden)]
pub mod rekey;
pub mod wire;

#[cfg(test)]
mod tests;

#[doc(hidden)]
pub use core::{Fsp, FspAction};
pub use wire::{
    FspInnerFlags, SessionAck, SessionFlags, SessionMessageType, SessionMsg3, SessionSetup,
};
