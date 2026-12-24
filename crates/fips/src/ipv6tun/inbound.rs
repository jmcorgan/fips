//! Host-side half of delivering what a peer sent to the IPv6 port.
//!
//! The node hands the adapter each such datagram as a [`Deliver`]: the
//! sender's key, the packet with its header compressed, and whether it
//! arrived marked Congestion Experienced. The adapter rebuilds the packet
//! with the sender's address as its source and ours as its destination,
//! marks it CE when the datagram was, so the host's transport sees the
//! congestion the mesh signalled, and queues it for the host, unless it is an
//! ICMPv6 error about traffic that is none of the sender's.
//!
//! [`rebuild`], [`mark_ce`] and [`stray_error`] are the synchronous
//! decisions; they read only what they are given. [`with_room`] is how the
//! node copies a payload into a [`Deliver`], with room for the header to grow
//! back in place.

use super::exthdr::{Chain, upper};
use super::icmp::IPPROTO_ICMPV6;
use super::ipv6_shim::{HEADER_SAVING, decompress_owned};
use super::link::Deliver;

/// The IPv6 packet `deliver` carries, from `source` to `dest`, marked CE
/// when the datagram arrived marked, or `None` if its payload is not a
/// compressed IPv6 packet.
///
/// The packet is rebuilt in the payload's own buffer, without a second one
/// when the payload was made by [`with_room`].
pub(crate) fn rebuild(deliver: Deliver, source: [u8; 16], dest: [u8; 16]) -> Option<Vec<u8>> {
    let mut packet = decompress_owned(deliver.payload, source, dest)?;
    if deliver.ce {
        mark_ce(&mut packet);
    }
    Some(packet)
}

/// Where an ICMPv6 error's quoted packet starts, from the ICMPv6 header.
const QUOTE: usize = 8;

/// Whether the rebuilt `packet` is an ICMPv6 error (types 1 to 4) that does
/// not show it is about a packet the host sent to the error's sender, so the
/// host must not see it.
///
/// The host takes an error's word for the flow its quote names, and a peer
/// can quote anything: an error about our traffic with another node would
/// have the host refuse a connection to that node or lower its path MTU. The
/// quote's source must be the packet's own destination, which is us, and its
/// destination the packet's own source, which the session proves. A quote too
/// short to hold both shows nothing.
///
/// The ICMPv6 header is looked for past any extension headers. A packet cut
/// off before it, or before the type, is refused too: sent as a first
/// fragment, it would leave the error to a later one. A later fragment is let
/// through, since it shows nothing of the message it belongs to and the host
/// cannot use it without the first.
pub(crate) fn stray_error(packet: &[u8]) -> bool {
    let at = match upper(packet) {
        Chain::Upper {
            proto: IPPROTO_ICMPV6,
            at,
            ..
        } => at,
        Chain::Upper { .. } | Chain::LaterFragment { .. } => return false,
        Chain::Truncated => return true,
    };
    let message = &packet[at..];
    match message.first() {
        None => true,
        Some(1..=4) => {
            message.get(QUOTE + 8..QUOTE + 24) != Some(&packet[24..40])
                || message.get(QUOTE + 24..QUOTE + 40) != Some(&packet[8..24])
        }
        Some(_) => false,
    }
}

/// A copy of `payload` for a [`Deliver`], with room for [`rebuild`] to
/// restore the full IPv6 header without reallocating.
pub(crate) fn with_room(payload: &[u8]) -> Vec<u8> {
    let mut copy = Vec::with_capacity(payload.len() + usize::from(HEADER_SAVING));
    copy.extend_from_slice(payload);
    copy
}

/// Mark ECN-CE in an IPv6 packet's Traffic Class field.
///
/// IPv6 Traffic Class occupies bits across bytes 0 and 1:
///   byte\[0\] bits\[3:0\] = TC\[7:4\]
///   byte\[1\] bits\[7:4\] = TC\[3:0\]
/// ECN is TC\[1:0\]. Only marks CE (0b11) if the packet is ECN-capable (ECT(0) or
/// ECT(1)). Packets with ECN=0b00 (Not-ECT) are never marked per RFC 3168.
///
/// No checksum update needed: IPv6 has no header checksum, and the Traffic Class
/// field is not part of the TCP/UDP pseudo-header.
pub(crate) fn mark_ce(packet: &mut [u8]) {
    if packet.len() < 2 {
        return;
    }
    // Extract 8-bit Traffic Class from IPv6 header bytes 0-1
    let tc = ((packet[0] & 0x0F) << 4) | (packet[1] >> 4);
    let ecn = tc & 0x03;
    // Only mark CE on ECN-capable packets (ECT(0)=0b10 or ECT(1)=0b01)
    if ecn == 0 {
        return;
    }
    // Set both ECN bits to 1 (CE = 0b11)
    let new_tc = tc | 0x03;
    packet[0] = (packet[0] & 0xF0) | (new_tc >> 4);
    packet[1] = (new_tc << 4) | (packet[1] & 0x0F);
}

#[cfg(test)]
#[path = "tests/inbound.rs"]
mod tests;
