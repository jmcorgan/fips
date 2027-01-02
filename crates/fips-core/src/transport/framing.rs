//! Where a frame on a byte stream ends.
//!
//! A stream does not keep the boundaries of what was sent on it, and FIPS adds
//! no framing of its own: the 4-byte FMP common prefix
//! `[ver+phase:1][flags:1][payload_len:2 LE]` that every frame starts with says
//! how long the frame is. Each transport that carries frames over a stream uses
//! this one rule. Reading the bytes is the host's.

use crate::proto::fmp::wire::{
    COMMON_PREFIX_SIZE, ENCRYPTED_MIN_SIZE, FMP_VERSION, FrameSize, PHASE_ESTABLISHED, frame_size,
};
use core::fmt;

/// The largest established frame a stream receive loop accepts: the largest
/// `mtu` any peer can be configured with, since `mtu` is a `u16`, and so the
/// largest frame any peer sends ([`fits`](super::mtu::fits)).
///
/// Nothing tells a stream sender its peer's configured `mtu`, so bounding
/// receives by the local value closes the connection on every frame
/// between two peers' differing values. The bound guards allocation only:
/// a stream does not tie a frame to a segment or to the local `mtu`.
pub const RECV_CEILING: u16 = u16::MAX;

/// Why the bytes of a stream are not a frame this node reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Unknown FMP version — not a FIPS connection (e.g., TLS ClientHello).
    UnknownVersion(u8),
    /// Unknown FMP phase byte — protocol error, close connection.
    UnknownPhase(u8),
    /// Payload length exceeds the caller's bound, so the frame is corrupted or malicious.
    PayloadTooLarge {
        /// The length the prefix gives.
        payload_len: u16,
        /// The most the caller's bound allows.
        max_payload_len: u16,
    },
    /// Handshake packet has unexpected payload_len for its phase.
    HandshakeSizeMismatch {
        /// The handshake message's phase.
        phase: u8,
        /// The length it has to have, or the least where its size varies.
        expected: u16,
        /// The length the prefix gives.
        got: u16,
    },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::UnknownVersion(v) => write!(f, "unknown FMP version: {}", v),
            FrameError::UnknownPhase(p) => write!(f, "unknown FMP phase: 0x{:02x}", p),
            FrameError::PayloadTooLarge {
                payload_len,
                max_payload_len,
            } => {
                write!(
                    f,
                    "payload_len {} exceeds max {}",
                    payload_len, max_payload_len
                )
            }
            FrameError::HandshakeSizeMismatch {
                phase,
                expected,
                got,
            } => {
                write!(
                    f,
                    "handshake phase 0x{:x}: expected payload_len {}, got {}",
                    phase, expected, got
                )
            }
        }
    }
}

impl core::error::Error for FrameError {}

/// How many bytes follow `prefix` in the frame that starts with it.
///
/// The one rule for where a frame on a stream ends, and for what is no frame at
/// all. `ceiling` is the largest established frame to accept, in bytes. The
/// size of each kind of frame comes from the wire module.
///
/// # Errors
///
/// * `UnknownVersion` - not this node's version nibble (not a FIPS connection)
/// * `UnknownPhase` - unrecognized phase nibble (protocol error)
/// * `PayloadTooLarge` - established frame larger than `ceiling`
/// * `HandshakeSizeMismatch` - handshake packet has wrong payload_len
#[inline]
pub fn remaining(prefix: &[u8; COMMON_PREFIX_SIZE], ceiling: u16) -> Result<usize, FrameError> {
    let version = prefix[0] >> 4;
    let phase = prefix[0] & 0x0F;

    if version != FMP_VERSION {
        return Err(FrameError::UnknownVersion(version));
    }

    let payload_len = u16::from_le_bytes([prefix[2], prefix[3]]);

    if phase == PHASE_ESTABLISHED {
        // payload_len counts neither the rest of the header nor the AEAD tag.
        let max_payload_len = ceiling.saturating_sub(ENCRYPTED_MIN_SIZE as u16);
        if payload_len > max_payload_len {
            return Err(FrameError::PayloadTooLarge {
                payload_len,
                max_payload_len,
            });
        }
        return Ok(ENCRYPTED_MIN_SIZE - COMMON_PREFIX_SIZE + usize::from(payload_len));
    }

    // A handshake frame's payload_len counts everything after the prefix.
    let total = COMMON_PREFIX_SIZE + usize::from(payload_len);
    let (fits, size) = match frame_size(phase) {
        FrameSize::Exactly(size) => (total == size, size),
        FrameSize::AtLeast(size) => (total >= size, size),
        FrameSize::Unknown => return Err(FrameError::UnknownPhase(phase)),
    };
    if !fits {
        return Err(FrameError::HandshakeSizeMismatch {
            phase,
            expected: (size - COMMON_PREFIX_SIZE) as u16,
            got: payload_len,
        });
    }
    Ok(usize::from(payload_len))
}

#[cfg(test)]
#[path = "tests/framing.rs"]
mod tests;
