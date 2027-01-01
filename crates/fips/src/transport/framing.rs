//! FMP-Aware Stream Reader
//!
//! Reads whole FIPS frames from a byte stream. Where a frame ends, and what is
//! no frame, is decided by [`fips_core::transport::framing`] from the frame's
//! first four bytes; this module does the reading.
//!
//! This module is deliberately separate from any single transport so it can
//! be shared by the stream-oriented transports (TCP, Tor, Nym).

use crate::proto::fmp::wire::COMMON_PREFIX_SIZE;
pub(crate) use fips_core::transport::framing::RECV_CEILING;
use fips_core::transport::framing::{FrameError, remaining};
use tokio::io::{AsyncRead, AsyncReadExt};

#[cfg(test)]
use crate::proto::fmp::wire::{
    ENCRYPTED_MIN_SIZE, FMP_VERSION, FrameSize, PHASE_MSG1, PHASE_MSG2, PHASE_MSG3, frame_size,
};

/// Errors from the FMP stream reader.
#[derive(Debug)]
pub enum StreamError {
    /// The bytes are not a frame this node reads.
    Frame(FrameError),
    /// I/O error (including EOF).
    Io(std::io::Error),
}

impl std::fmt::Display for StreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StreamError::Frame(e) => e.fmt(f),
            StreamError::Io(e) => write!(f, "io: {}", e),
        }
    }
}

impl std::error::Error for StreamError {}

impl From<FrameError> for StreamError {
    fn from(e: FrameError) -> Self {
        StreamError::Frame(e)
    }
}

impl From<std::io::Error> for StreamError {
    fn from(e: std::io::Error) -> Self {
        StreamError::Io(e)
    }
}

/// Read one complete FMP packet from an async reader.
///
/// Reads the 4-byte FMP common prefix, asks [`remaining`] how many bytes
/// follow it, and reads those. Returns the complete packet as a `Vec<u8>`.
///
/// # Arguments
///
/// * `reader` - Any async reader (typically an `OwnedReadHalf`)
/// * `mtu` - The largest established frame to accept, in bytes
///
/// # Errors
///
/// * `Frame` - the prefix starts no frame this node reads
/// * `Io` - underlying read error (including EOF)
pub async fn read_fmp_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
    mtu: u16,
) -> Result<Vec<u8>, StreamError> {
    let mut prefix = [0u8; COMMON_PREFIX_SIZE];
    reader.read_exact(&mut prefix).await?;

    let mut packet = vec![0u8; COMMON_PREFIX_SIZE + remaining(&prefix, mtu)?];
    packet[..COMMON_PREFIX_SIZE].copy_from_slice(&prefix);
    reader.read_exact(&mut packet[COMMON_PREFIX_SIZE..]).await?;

    Ok(packet)
}

// ============================================================================
// Test Frame Builders
// ============================================================================

/// Build a minimal established frame with the given payload_len.
/// Layout: [ver+phase:1][flags:1][payload_len:2 LE][12 bytes header][payload_len bytes][16 bytes tag]
///
/// Lives at module scope so the transport modules that share this reader
/// (tcp, tor, nym) can build wire-shaped frames in their own tests.
#[cfg(test)]
pub(crate) fn build_established_frame(payload_len: u16) -> Vec<u8> {
    let total = ENCRYPTED_MIN_SIZE + payload_len as usize;
    let mut frame = vec![0u8; total];
    frame[0] = FMP_VERSION << 4; // ver=1, phase=0 (established)
    frame[1] = 0x00; // flags
    frame[2..4].copy_from_slice(&payload_len.to_le_bytes());
    // Fill remaining with pattern for verification
    for (i, byte) in frame[COMMON_PREFIX_SIZE..total].iter_mut().enumerate() {
        *byte = ((COMMON_PREFIX_SIZE + i) & 0xFF) as u8;
    }
    frame
}

/// Build a msg1 frame (41 bytes total).
#[cfg(test)]
pub(crate) fn build_msg1_frame() -> Vec<u8> {
    build_handshake_frame(PHASE_MSG1, 0xAA)
}

/// Build a msg2 frame of its least size (118 bytes total).
#[cfg(test)]
pub(crate) fn build_msg2_frame() -> Vec<u8> {
    build_handshake_frame(PHASE_MSG2, 0xBB)
}

/// Build a msg3 frame of its least size (85 bytes total).
#[cfg(test)]
pub(crate) fn build_msg3_frame() -> Vec<u8> {
    build_handshake_frame(PHASE_MSG3, 0xCC)
}

/// Build a handshake frame of `phase` of the least size it can have, filled
/// with `fill`.
#[cfg(test)]
fn build_handshake_frame(phase: u8, fill: u8) -> Vec<u8> {
    let (FrameSize::Exactly(size) | FrameSize::AtLeast(size)) = frame_size(phase) else {
        panic!("precondition: no frame of phase {phase}");
    };
    let mut frame = vec![fill; size];
    frame[0] = FMP_VERSION << 4 | phase;
    frame[1] = 0x00; // flags
    frame[2..4].copy_from_slice(&((size - COMMON_PREFIX_SIZE) as u16).to_le_bytes());
    frame
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
#[path = "tests/framing.rs"]
mod tests;
