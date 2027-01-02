//! What a received frame is, where a frame may be sent, and how large one may
//! be.

use super::wire::{
    Beacon, DataFrameError, FRAME_TYPE_BEACON, FRAME_TYPE_DATA, HEADER_LEN, data_payload,
};
use crate::transport::TransportAddr;
use crate::transport::mtu::MTU_FLOOR;
use core::fmt;

/// What a received frame is.
///
/// A host counts every frame but [`Nothing`](Self::Nothing) as received, and
/// every [`Beacon`](Self::Beacon) as a beacon too, whether it can be read or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heard<'a> {
    /// No bytes at all.
    Nothing,
    /// A frame that names a group address as its sender, to be dropped.
    ///
    /// A group address is never a sender. Taking one for a peer's address would
    /// keep it for dialing, or send link traffic back to it, which reaches every
    /// host on the segment.
    Group,
    /// The packet a data frame carries.
    Data(&'a [u8]),
    /// A data frame that carries none.
    Malformed(DataFrameError),
    /// A beacon, or `None` if this transport does not listen for them or this
    /// one is not of a kind it reads.
    Beacon(Option<Beacon>),
    /// A frame of another type, to be dropped.
    Unknown(u8),
}

/// What the `frame` received from the MAC address `from` is, on a transport that
/// listens for beacons or does not.
#[inline]
pub fn hear(frame: &[u8], from: [u8; 6], listen: bool) -> Heard<'_> {
    let Some(&kind) = frame.first() else {
        return Heard::Nothing;
    };
    if is_group(&from) {
        return Heard::Group;
    }
    match kind {
        FRAME_TYPE_DATA => data_payload(frame).map_or_else(Heard::Malformed, Heard::Data),
        // A beacon is read only when it is wanted: checking its key takes
        // arithmetic on the curve, and anyone on the segment can send one.
        FRAME_TYPE_BEACON => Heard::Beacon(if listen { Beacon::read(frame) } else { None }),
        other => Heard::Unknown(other),
    }
}

/// Why an address cannot be sent to. The text is what the sender is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadMac {
    /// It has this many bytes, and a MAC address has 6.
    Length(usize),
    /// It is all zeros.
    Zero,
    /// It is a group address.
    Group([u8; 6]),
}

impl fmt::Display for BadMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length(len) => write!(f, "expected 6-byte MAC, got {len} bytes"),
            Self::Zero => f.write_str("destination MAC is all zeros"),
            Self::Group(mac) => {
                let mac = TransportAddr::from_mac(*mac);
                write!(f, "destination MAC {mac} is a group address")
            }
        }
    }
}

impl core::error::Error for BadMac {}

/// The MAC address of one host that `addr` names.
///
/// The beacon is the only frame that goes to a group address, and a host sends
/// it to the broadcast address without asking here.
#[inline]
pub fn destination(addr: &[u8]) -> Result<[u8; 6], BadMac> {
    let mac = <[u8; 6]>::try_from(addr).map_err(|_| BadMac::Length(addr.len()))?;
    if mac == [0; 6] {
        return Err(BadMac::Zero);
    }
    if is_group(&mac) {
        return Err(BadMac::Group(mac));
    }
    Ok(mac)
}

/// Whether `mac` is a group (multicast or broadcast) address: the low bit of
/// its first octet is set.
#[inline]
fn is_group(mac: &[u8; 6]) -> bool {
    mac[0] & 0x01 != 0
}

/// The MTU of a transport that has not been bound yet: what an interface of the
/// common 1500 bytes leaves for a packet.
pub const UNBOUND_MTU: u16 = 1500 - HEADER_LEN as u16;

/// An interface whose MTU leaves less than [`MTU_FLOOR`] for a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooSmall {
    /// The least interface MTU that would do.
    pub least: u16,
}

/// The MTU of a transport on an interface whose own MTU is `interface`: that
/// less the frame header, or `configured` when it is smaller.
///
/// An interface that leaves less than [`MTU_FLOOR`] is refused. That is a
/// fault and not absence: the interface is there, and stays unusable until
/// its MTU is raised.
pub fn payload_mtu(interface: u16, configured: Option<u16>) -> Result<u16, TooSmall> {
    const HEADER: u16 = HEADER_LEN as u16;
    let most = interface.saturating_sub(HEADER);
    if most < MTU_FLOOR {
        return Err(TooSmall {
            least: MTU_FLOOR + HEADER,
        });
    }
    Ok(configured.map_or(most, |mtu| mtu.min(most)))
}

/// The size of the buffer to receive frames into on a transport of this MTU:
/// room for the frame header, and some to spare.
pub fn buffer_len(mtu: u16) -> usize {
    usize::from(mtu) + 100
}

#[cfg(test)]
#[path = "tests/frame.rs"]
mod tests;
