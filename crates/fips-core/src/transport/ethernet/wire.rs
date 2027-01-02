//! The bytes of the two kinds of frame, and nothing else that knows them.
//!
//! - Data: `[0x00][length:2 LE][payload:N][padding]`
//! - Beacon: `[0x01][version 0x01][x-only public key:32]`

use alloc::vec::Vec;
use core::fmt;
use secp256k1::XOnlyPublicKey;

/// The header of a data frame, which takes its room inside the interface MTU:
/// 1 byte frame type, 2 bytes LE payload length.
pub const HEADER_LEN: usize = 3;

/// The first byte of a data frame.
pub(super) const FRAME_TYPE_DATA: u8 = 0x00;

/// The first byte of a beacon.
pub(super) const FRAME_TYPE_BEACON: u8 = 0x01;

/// The beacon version this node sends and reads.
const BEACON_VERSION: u8 = 0x01;

/// The size of a beacon: type(1) + version(1) + public key(32).
pub const BEACON_SIZE: usize = 34;

/// What a node says of itself to everyone on its segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Beacon {
    /// The sender's identity.
    key: XOnlyPublicKey,
}

impl Beacon {
    /// The beacon of the node with this key.
    pub fn new(key: XOnlyPublicKey) -> Self {
        Self { key }
    }

    /// The frame to broadcast.
    pub fn bytes(&self) -> [u8; BEACON_SIZE] {
        let mut frame = [0u8; BEACON_SIZE];
        frame[0] = FRAME_TYPE_BEACON;
        frame[1] = BEACON_VERSION;
        frame[2..].copy_from_slice(&self.key.serialize());
        frame
    }

    /// The beacon in `frame`, or `None` if it is not one this node reads.
    /// Padding after it does not matter.
    pub fn read(frame: &[u8]) -> Option<Self> {
        let (beacon, _padding) = frame.split_first_chunk::<BEACON_SIZE>()?;
        if beacon[0] != FRAME_TYPE_BEACON || beacon[1] != BEACON_VERSION {
            return None;
        }
        XOnlyPublicKey::from_slice(&beacon[2..]).ok().map(Self::new)
    }

    /// Who the sender says it is. Nothing proves that before a handshake.
    pub fn hint(&self) -> Option<XOnlyPublicKey> {
        Some(self.key)
    }
}

/// The data frame that carries `payload`, which must be no longer than the
/// transport's MTU.
///
/// The length lets the receiver cut off the zeros a network card pads a short
/// frame with (to 46 bytes). They would otherwise be taken for ciphertext, and
/// the packet would not verify.
#[inline]
pub fn data_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
    frame.push(FRAME_TYPE_DATA);
    frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Why a data frame carries no packet. The text is what a host logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataFrameError {
    /// It is shorter than the header.
    TooShort {
        /// The bytes there are.
        len: usize,
    },
    /// The length field names more payload than the frame carries.
    LengthExceeds {
        /// The length the header gives.
        payload_len: usize,
        /// The bytes there are after the header.
        available: usize,
    },
}

impl fmt::Display for DataFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len } => write!(f, "Data frame too short ({len} bytes)"),
            Self::LengthExceeds {
                payload_len,
                available,
            } => write!(
                f,
                "Data frame length field ({payload_len}) exceeds available bytes ({available})"
            ),
        }
    }
}

impl core::error::Error for DataFrameError {}

/// The payload of `frame`, which the caller knows by its type for a data frame,
/// without the padding.
#[inline]
pub(super) fn data_payload(frame: &[u8]) -> Result<&[u8], DataFrameError> {
    let Some((header, rest)) = frame.split_first_chunk::<HEADER_LEN>() else {
        return Err(DataFrameError::TooShort { len: frame.len() });
    };
    let payload_len = usize::from(u16::from_le_bytes([header[1], header[2]]));
    rest.get(..payload_len)
        .ok_or(DataFrameError::LengthExceeds {
            payload_len,
            available: rest.len(),
        })
}

#[cfg(test)]
#[path = "tests/wire.rs"]
mod tests;
