//! The punch packet's codec. Its two reserved prefixes, and the check a
//! receive path makes for them before FMP sees a datagram, are
//! `fips_core::utils::punch`'s, which the UDP transport reads too.

use alloc::string::ToString;

use fips_core::utils::punch::{PUNCH_ACK_MAGIC, PUNCH_MAGIC};

use super::error::Error;
use super::types::{PunchPacket, PunchPacketKind};

pub mod attempt;
pub mod plan;
pub mod refusal;

pub fn session_hash(session_id: &str) -> [u8; 16] {
    use sha2::{Digest, Sha256};

    let digest = Sha256::digest(session_id.as_bytes());
    let mut output = [0u8; 16];
    output.copy_from_slice(&digest[..16]);
    output
}

pub fn build_punch_packet(kind: PunchPacketKind, sequence: u32, session_id: &str) -> [u8; 24] {
    let magic = match kind {
        PunchPacketKind::Probe => PUNCH_MAGIC,
        PunchPacketKind::Ack => PUNCH_ACK_MAGIC,
    };
    let mut packet = [0u8; 24];
    packet[..4].copy_from_slice(&magic.to_be_bytes());
    packet[4..8].copy_from_slice(&sequence.to_be_bytes());
    packet[8..24].copy_from_slice(&session_hash(session_id));
    packet
}

pub fn parse_punch_packet(bytes: &[u8]) -> Result<PunchPacket, Error> {
    if bytes.len() < 24 {
        return Err(Error::Protocol("invalid-punch-packet-length".to_string()));
    }
    let magic = u32::from_be_bytes(
        bytes[..4]
            .try_into()
            .map_err(|_| Error::Protocol("invalid-punch-magic".to_string()))?,
    );
    let kind = match magic {
        PUNCH_MAGIC => PunchPacketKind::Probe,
        PUNCH_ACK_MAGIC => PunchPacketKind::Ack,
        _ => {
            return Err(Error::Protocol("invalid-punch-magic".to_string()));
        }
    };
    let sequence = u32::from_be_bytes(
        bytes[4..8]
            .try_into()
            .map_err(|_| Error::Protocol("invalid-punch-seq".to_string()))?,
    );
    let mut hash = [0u8; 16];
    hash.copy_from_slice(&bytes[8..24]);
    Ok(PunchPacket {
        kind,
        sequence,
        session_hash: hash,
    })
}

/// Classification of a received UDP datagram on the punch socket. Returned
/// by [`classify_punch_packet`]; the timing loop performs the actual ack
/// send / break described by the variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PunchAction {
    /// Not a valid punch packet for this session — keep listening.
    Ignore,
    /// A matching probe: the driver builds and sends an ack for `sequence`,
    /// then treats the peer as reached.
    Ack { sequence: u32 },
    /// A matching non-probe (ack) packet: the peer is reached, no ack to send.
    Matched,
}

/// Pure classification of a received datagram against the expected session
/// hash. No I/O: the caller sends any ack and decides control flow.
pub fn classify_punch_packet(bytes: &[u8], expected_hash: [u8; 16]) -> PunchAction {
    let Ok(packet) = parse_punch_packet(bytes) else {
        return PunchAction::Ignore;
    };
    if packet.session_hash != expected_hash {
        return PunchAction::Ignore;
    }
    if packet.kind == PunchPacketKind::Probe {
        PunchAction::Ack {
            sequence: packet.sequence,
        }
    } else {
        PunchAction::Matched
    }
}

#[cfg(test)]
mod tests;
