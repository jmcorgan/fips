//! The FMP link layer: the values of a link handshake and its bookkeeping, and
//! the framing of every frame on a link.
//!
//! Plain data and arithmetic, with no I/O and no clock. Each handshake is
//! classified, timed out and given up by the settlement core
//! (`proto::settle`), and link rekeys are decided by each link's rekey machine
//! on the `rekey/` profile; the node's handlers
//! (`node::handlers::{handshake,timeout,rekey}`) do the I/O. Handshake message
//! bytes are opaque blobs throughout: the Noise wire construction and the
//! promotion's effects stay in `node/`.
//!
//! - `core.rs` — what the node's Noise read of a msg1 yields, the refusals a
//!   msg1 is counted under, the msg1 digests, a promotion's result, and the
//!   [`cross_connection_winner`] tie-break helper.
//! - `limits.rs` — the pure connection-retry backoff math.
//! - `rekey/` — the link profile of the shared rekey machine (Noise IK) and
//!   the node-level msg1 read; hidden from the docs.
//! - `silent.rs` — [`ActiveBackoff`], the refusal in force for an identity
//!   whose link sessions ended without an authenticated frame, as the msg1
//!   refusal's log reads it.
//! - `state.rs` — [`ConnectionState`], the pure handshake-phase connection
//!   bookkeeping (held by the node's entry for the handshake beside its
//!   Noise crypto carrier), and its two-clock activity stamp [`LegStamp`].
//! - `wire.rs` — the FMP link-framing codec: handshake message types,
//!   disconnect reasons, and the orderly disconnect message. Also carries the
//!   FMP link wire framing relocated from `node/wire.rs` — the common prefix,
//!   encrypted/msg1/msg2 headers, and the `build_*`/inner-header codec fns.

mod core;
mod limits;
#[doc(hidden)]
pub mod rekey;
mod silent;
mod state;
pub mod wire;

#[cfg(test)]
mod tests;

#[doc(hidden)]
pub use core::PromotionResult;
pub use core::cross_connection_winner;
#[doc(hidden)]
pub use core::{EphemeralDigest, InboundReject, Msg1Digest, WireOutcome};
#[doc(hidden)]
pub use limits::backoff_ms;
#[doc(hidden)]
pub use silent::ActiveBackoff;
#[doc(hidden)]
pub use state::{ConnectionState, LegStamp};
pub use wire::HandshakeMessageType;
pub use wire::{Disconnect, DisconnectReason};
