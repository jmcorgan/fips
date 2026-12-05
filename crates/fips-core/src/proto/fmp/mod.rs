//! Sans-IO FMP connection-lifecycle state machine.
//!
//! Pure, runtime-agnostic maintain/teardown decisions for the FMP peer
//! connection lifecycle, migrated out of the async node shell. The async I/O
//! adapters remain in `node::handlers::{timeout,rekey}`.
//!
//! This covers the two tick-poll maintain/teardown drivers (handshake
//! timeout/teardown and msg1 resend); the XX handshake's establish decisions
//! are the settlement core's XX flow's (`flow/`); link rekeys are decided by
//! each link's rekey machine on the `rekey/` profile, and a declared rekey at
//! `msg3` is handed to that machine. Handshake message bytes are opaque blobs
//! throughout — the establish leaf's Noise wire construction and
//! `install_handshake` effects are born-on-next and stay in `node/`.
//!
//! - `core.rs` — the [`LifecycleView`] read-seam trait, the [`ConnAction`]
//!   effect vocabulary, the snapshot types, the [`DialMsg2Decision`]
//!   initiator-side initial `msg2` dial-identity classification, the pure
//!   `poll_*`/`dial_outbound` decisions, the [`cross_connection_winner`] tie-break helper, and the FMP
//!   negotiation decision logic (version agreement, profile validation).
//! - `flow/` — the XX handshake flow of the settlement core
//!   (`proto::settle`): a profile of its table that classifies next's msg1,
//!   msg2 and msg3, whose decisions the node carries out; hidden from the
//!   docs.
//! - `limits.rs` — the pure connection-retry backoff math.
//! - `rekey/` — the link profile of the shared rekey machine (Noise XX) and
//!   the node-level msg3 read of an inbound leg; hidden from the docs.
//! - `silent.rs` — [`SilentSessions`], the per-identity record of link
//!   sessions that ended without an authenticated frame, and the msg1
//!   refusal it drives.
//! - `state.rs` — [`ConnectionState`], the pure handshake-phase connection
//!   bookkeeping (owned by the per-peer control machine beside its Noise
//!   crypto carrier), its two-clock activity stamp [`LegStamp`], plus
//!   [`Fmp`], the (stateless) lifecycle anchor owned by `Node`.
//!   The handshake phase itself lives on the per-peer control machine.
//! - `wire.rs` — the FMP wire codec: XX handshake message types, disconnect
//!   reasons, the orderly disconnect message, and the negotiation payload.
//!   Also carries the relocated FMP link wire framing (moved from
//!   `node/wire.rs`): the common prefix, encrypted/established headers, and
//!   the msg1/msg2/msg3 handshake framing.

mod core;
#[doc(hidden)]
pub mod flow;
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
pub use core::{
    ConnAction, ConnSnapshot, DialMsg2Decision, DialMsg2Reject, DialMsg2Snapshot,
    EPOCH_RESTART_MIN_INTERVAL_SECS, EphemeralDigest, LifecycleView, Msg1Digest, RekeyClaim,
    decide_fmp_negotiation,
};
#[doc(hidden)]
pub use limits::backoff_ms;
#[doc(hidden)]
pub use silent::{ActiveBackoff, SilentSessions};
#[doc(hidden)]
pub use state::{ConnectionState, Fmp, LegStamp};
pub use wire::{Disconnect, DisconnectReason};
pub use wire::{HandshakeMessageType, NegotiationPayload, NodeProfile, TlvEntry};
