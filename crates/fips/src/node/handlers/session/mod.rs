//! End-to-end session message handlers.
//!
//! Handles locally-delivered session payloads from SessionDatagram envelopes.
//! Dispatches based on FSP common prefix phase to specific handlers for
//! SessionSetup (Noise XK msg1), SessionAck (msg2), SessionMsg3 (msg3),
//! encrypted data, and error signals (CoordsRequired, PathBroken).
//!
//! This file has the dispatch and the node's clocks and keys; each other file
//! has one subject. They all log through the macros below.

/// The target every line of this directory is logged under: the module this
/// file is, whichever file the line is in. Log filters and the checks that read
/// a node's log name it, so it stays the same when code moves between files.
macro_rules! target {
    () => {
        "fips::node::handlers::session"
    };
}

// `tracing`'s macros, with that target. The files below see them because they
// are declared after them, and none of the files imports `tracing`.
macro_rules! trace {
    ($($line:tt)*) => { tracing::trace!(target: target!(), $($line)*) };
}
macro_rules! debug {
    ($($line:tt)*) => { tracing::debug!(target: target!(), $($line)*) };
}
macro_rules! info {
    ($($line:tt)*) => { tracing::info!(target: target!(), $($line)*) };
}
macro_rules! warn {
    ($($line:tt)*) => { tracing::warn!(target: target!(), $($line)*) };
}

mod admit;
mod handshake;
mod hold;
mod open;
mod receive;
mod reports;
mod send;
mod signals;
#[cfg(test)]
mod tests;

pub(in crate::node) use hold::{HeldStamp, HeldTun, RoutingHold};
pub(in crate::node) use signals::PATH_MTU_RELEASE_MIN_INTERVAL;

use crate::node::Node;
use crate::node::session::{SessionClock, SessionInstant, session_params};
use crate::proto::fsp::wire::{
    FSP_COMMON_PREFIX_SIZE, FSP_PHASE_ESTABLISHED, FSP_PHASE_MSG1, FSP_PHASE_MSG2, FSP_PHASE_MSG3,
    FspCommonPrefix, check_prefix,
};
use crate::proto::routing::RoutingSignalType;
use fips_core::identity::NodeAddr;
use fips_core::proto::rekey::{NodeKeys, Params};
use fips_core::time::Clock as _;

impl Node {
    /// Handle a locally-delivered session datagram payload.
    ///
    /// Called from `handle_session_datagram()` when `dest_addr == self.node_addr()`.
    /// Dispatches based on the 4-byte FSP common prefix:
    ///
    /// - Phase 0x1 → SessionSetup (handshake msg1)
    /// - Phase 0x2 → SessionAck (handshake msg2)
    /// - Phase 0x3 → SessionMsg3 (XK handshake msg3)
    /// - Phase 0x0 + U flag → plaintext error signal (CoordsRequired/PathBroken)
    /// - Phase 0x0 + !U → encrypted session message (data, reports, etc.)
    ///
    /// `src_addr` is the datagram's claimed source, an envelope field the
    /// sender chooses. `link_peer` is the authenticated FMP peer the datagram
    /// arrived over, and is the only identity on this path worth keying a
    /// limiter on.
    pub(in crate::node) async fn handle_session_payload(
        &mut self,
        src_addr: &NodeAddr,
        link_peer: &NodeAddr,
        payload: &[u8],
        path_mtu: u16,
        ce_flag: bool,
    ) {
        let prefix = match FspCommonPrefix::parse(payload) {
            Some(p) => p,
            None => {
                debug!(
                    len = payload.len(),
                    "Session payload too short for FSP prefix"
                );
                return;
            }
        };

        let inner = &payload[FSP_COMMON_PREFIX_SIZE..];

        // FRC-1501: a handshake message or routing signal whose
        // payload_len is not the bytes after its prefix, or whose prefix sets
        // a reserved bit, is discarded before it is read. A transit has
        // already read its coordinates, as it may.
        if let Err(e) = check_prefix(&prefix, inner.len()) {
            debug!(phase = prefix.phase, error = %e, "Session payload discarded");
            return;
        }

        match prefix.phase {
            FSP_PHASE_MSG1 => {
                self.handle_session_setup(src_addr, link_peer, inner).await;
            }
            FSP_PHASE_MSG2 => {
                self.handle_session_ack(src_addr, inner).await;
            }
            FSP_PHASE_MSG3 => {
                self.handle_session_msg3(src_addr, inner).await;
            }
            FSP_PHASE_ESTABLISHED if prefix.is_unencrypted() => {
                // Plaintext error signals: read msg_type from first byte after prefix
                if inner.is_empty() {
                    debug!("Empty plaintext error signal");
                    return;
                }
                let error_type = inner[0];
                let error_body = &inner[1..];
                match RoutingSignalType::from_byte(error_type) {
                    Some(RoutingSignalType::CoordsRequired) => {
                        self.handle_coords_required(src_addr, error_body).await;
                    }
                    Some(RoutingSignalType::PathBroken) => {
                        self.handle_path_broken(src_addr, link_peer, error_body)
                            .await;
                    }
                    Some(RoutingSignalType::MtuExceeded) => {
                        self.handle_mtu_exceeded(src_addr, error_body).await;
                    }
                    _ => {
                        debug!(error_type, "Unknown plaintext error signal type");
                    }
                }
            }
            FSP_PHASE_ESTABLISHED => {
                self.handle_encrypted_session_msg(src_addr, link_peer, payload, path_mtu, ce_flag)
                    .await;
            }
            _ => {
                debug!(phase = prefix.phase, "Unknown FSP phase");
            }
        }
    }

    /// Count one end-to-end session frame from the held peer `src` on its
    /// entry: `readable` when it authenticated, and otherwise as having come
    /// over the peer's own link when `link_peer` is `src`. Only a frame the
    /// peer sent over its own authenticated link is evidence of a split the
    /// redial-loop rule reads; a transit node could forge any other.
    fn note_session(&mut self, src: &NodeAddr, link_peer: &NodeAddr, readable: bool) {
        if !readable && src == link_peer && node_fault!(SplitUnmeasured) {
            return;
        }
        let now = Self::settle_now();
        if let Some(p) = self.peers.get_mut(src) {
            let own = src == link_peer || node_fault!(RelayedCountsAsOwn);
            p.note_session_frame(readable, own, now);
        }
    }

    /// Current Unix time in milliseconds.
    pub(in crate::node) fn now_ms() -> u64 {
        crate::time::wall_ms()
    }

    /// Now on the session table's clock, [`SessionClock`].
    pub(crate) fn session_now() -> SessionInstant {
        SessionClock::default().now()
    }

    /// Now on the clock link handshake intervals are measured on: the
    /// process's monotonic clock, in milliseconds (`crate::time::mono_ms`).
    /// A step of the system clock does not move it.
    pub(in crate::node) fn interval_ms() -> u64 {
        if node_fault!(IntervalOnWall) {
            crate::time::wall_ms()
        } else {
            crate::time::mono_ms()
        }
    }

    /// Now on the interval clock, as the instant the settlement core's
    /// handshake legs take: [`Self::interval_ms`]'s reading, so the legs run
    /// on the clock and in the whole milliseconds the node's handshake
    /// timers have always run on, and a step of the wall clock moves them
    /// only when the mutation lane's `IntervalOnWall` moves that clock. The
    /// rekey timers, the path bundles and everything else that reads
    /// `crate::peer::peer_now` do not take it.
    pub(crate) fn settle_now() -> crate::peer::PeerInstant {
        crate::time::mono_at(Self::interval_ms())
    }

    /// Now on both clocks a handshake leg keeps, read together: the wall
    /// clock for what operators are shown, the interval clock for timeouts.
    pub(in crate::node) fn leg_stamp() -> crate::proto::fmp::LegStamp {
        crate::proto::fmp::LegStamp {
            wall_ms: Self::now_ms(),
            interval_ms: Self::interval_ms(),
        }
    }

    /// The parameters of this node's session rekey machines.
    pub(in crate::node) fn session_params(&self) -> Params {
        session_params(&self.config().node)
    }

    /// This node's static keypair and startup epoch, as the session rekey
    /// machines take them. The copy erases itself when dropped.
    pub(in crate::node) fn session_node_keys(&self) -> NodeKeys {
        NodeKeys::new(self.identity().keypair(), self.startup_epoch())
    }

    /// The time the session-setup limiter is charged at: the host's
    /// monotonic clock, or in tests the clock a test set in `setup_clock`.
    fn setup_now(&self) -> crate::time::HostInstant {
        #[cfg(test)]
        if let Some(clock) = self.setup_clock {
            return clock();
        }
        crate::time::HostClock.now()
    }
}
