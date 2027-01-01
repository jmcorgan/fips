//! Sans-IO FSP session decision core.
//!
//! Pure, runtime-agnostic decisions for the FSP end-to-end session lifecycle:
//! the coordinate reaction to a `CoordsRequired`. The async session handlers in
//! `node::handlers::session` pass in the fact it reads, call it, and drive the
//! returned effect, a lookup. No I/O, no clock, no crypto, no metrics, no
//! logging here.
//!
//! A session's handshakes, keys and epochs are held by its rekey machine
//! (`proto::rekey` on the profile in `fsp::rekey`), which `SessionEntry` owns
//! shell-side and which runs the first handshake and decides every rekey,
//! cutover and drain; this core carries no `proto -> noise` and no
//! `proto -> node` dependency.

use crate::identity::NodeAddr;
use alloc::vec;
use alloc::vec::Vec;

/// FSP session-lifecycle subsystem anchor owned by `Node`.
///
/// Like [`Fmp`](crate::proto::fmp::Fmp), the FSP core owns **no** mutable state:
/// every `SessionEntry` and coord-cache mutation stays shell-side, driven
/// by the [`FspAction`]s (and outcome enums) the pure decisions emit. `Fsp` is a
/// stateless namespace anchor so the decisions can hang off a `Node` field
/// (`self.fsp`) in the same shape the other migrated subsystems use.
pub struct Fsp;

/// The same as `Fsp::new`.
impl Default for Fsp {
    fn default() -> Self {
        Self::new()
    }
}

impl Fsp {
    /// Create the (stateless) FSP lifecycle anchor.
    pub fn new() -> Self {
        Self
    }
}

/// A discovery effect the async shell performs on the core's behalf.
#[derive(Debug, PartialEq, Eq)]
pub enum FspAction {
    /// Trigger discovery toward `dest` (`maybe_initiate_lookup`), which the
    /// `CoordsRequired` decision asks for only when the target's identity is
    /// cached.
    InitiateLookup { dest: NodeAddr },
}

impl Fsp {
    /// Decide the discovery reaction to a `CoordsRequired` signal: trigger a
    /// lookup toward `dest` only when the target's identity is cached (else the
    /// `LookupResponse` proof cannot be verified). The rate-limited warmup send
    /// and warmup-counter reset stay shell-side.
    pub fn plan_coords_required_lookup(
        &self,
        dest: NodeAddr,
        has_cached_identity: bool,
    ) -> Vec<FspAction> {
        if has_cached_identity {
            vec![FspAction::InitiateLookup { dest }]
        } else {
            Vec::new()
        }
    }
}
