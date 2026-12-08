//! Tests of the host-side half of delivering a peer's datagram.

use super::*;
use crate::ipv6tun::ipv6_shim::{compress_ipv6, decompress_ipv6};
use crate::ipv6tun::link::any_key;

/// What the adapter delivers for `deliver`, from `source` to `dest`: the
/// production rebuild run on a copy, so a test can deliver one datagram
/// more than once.
fn unpack(deliver: &Deliver, source: [u8; 16], dest: [u8; 16]) -> Option<Vec<u8>> {
    rebuild(deliver.clone(), source, dest)
}

#[test]
fn mark_ce_marks_only_ect() {
    // ECT(0): TC low bits 0b10. Byte1 high nibble carries TC[3:0].
    let mut ect0 = [0x60, 0x20, 0, 0];
    mark_ce(&mut ect0);
    assert_eq!(ect0[1] & 0x30, 0x30, "ECN bits set to CE");

    // Not-ECT (ECN 0b00) is never marked.
    let mut not_ect = [0x60, 0x00, 0, 0];
    mark_ce(&mut not_ect);
    assert_eq!(not_ect[1] & 0x30, 0x00, "Not-ECT stays unmarked");

    // Too short → no panic, no change.
    let mut short = [0x60];
    mark_ce(&mut short);
    assert_eq!(short, [0x60]);
}

/// An ECT(0) UDP packet of `len` bytes between two placeholder addresses.
fn ect_packet(len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x60;
    p[1] = 0x20;
    p[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
    p[6] = 17;
    p[7] = 64;
    for (i, byte) in p[40..].iter_mut().enumerate() {
        *byte = i as u8;
    }
    p
}

#[test]
fn a_delivered_packet_is_rebuilt_between_the_sender_and_us_and_marked_only_when_the_datagram_was() {
    let source = [0xfd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let dest = [0xfd, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9];
    let payload = compress_ipv6(&ect_packet(100)).unwrap();
    let mut deliver = Deliver {
        peer: any_key(),
        payload,
        ce: false,
    };

    let plain = unpack(&deliver, source, dest).unwrap();
    assert_eq!(&plain[8..24], &source);
    assert_eq!(&plain[24..40], &dest);
    assert_eq!(plain[1] & 0x30, 0x20, "unmarked datagram stays ECT(0)");
    assert_eq!(&plain[40..], &ect_packet(100)[40..]);

    deliver.ce = true;
    let marked = unpack(&deliver, source, dest).unwrap();
    assert_eq!(marked[1] & 0x30, 0x30, "CE datagram is marked CE");
    assert_eq!(&marked[2..], &plain[2..]);
}

#[test]
fn a_payload_that_is_not_a_compressed_packet_is_not_delivered() {
    let deliver = Deliver {
        peer: any_key(),
        payload: vec![0x60; 3],
        ce: true,
    };
    assert_eq!(unpack(&deliver, [0xfd; 16], [0xfd; 16]), None);
}

/// The packet `decompress_ipv6` makes of `payload`, marked CE when `ce`
/// is set: what delivery made before it rebuilt in place.
fn copied(payload: &[u8], ce: bool, source: [u8; 16], dest: [u8; 16]) -> Option<Vec<u8>> {
    let mut packet = decompress_ipv6(payload, source, dest)?;
    if ce {
        mark_ce(&mut packet);
    }
    Some(packet)
}

/// A shim payload of `len` bytes with format byte `format` and ECN field
/// `ecn` in its residual Traffic Class, its other bytes counting up.
fn shim(len: usize, format: u8, ecn: u8) -> Vec<u8> {
    let mut payload: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
    if let Some(first) = payload.first_mut() {
        *first = format;
    }
    if len > 2 {
        // The residual's byte 1 is the IPv6 header's byte 1, whose high
        // nibble holds Traffic Class bits 3 to 0; ECN is the low two.
        payload[2] = (payload[2] & 0xCF) | (ecn << 4);
    }
    payload
}

#[test]
fn rebuilding_in_place_gives_the_bytes_decompressing_a_copy_and_marking_it_gave() {
    let source = [0xfd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let dest = [0xfd, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 8];
    let lens = [0, 1, 2, 3, 4, 5, 6, 7, 8, 40, 41, 1280, 1400, 7 + 65536];
    for len in lens {
        for format in [0x00, 0x01, 0xff] {
            for ecn in 0..4 {
                for ce in [false, true] {
                    let payload = shim(len, format, ecn);
                    let expected = copied(&payload, ce, source, dest);
                    for roomy in [false, true] {
                        let held = if roomy {
                            with_room(&payload)
                        } else {
                            let mut tight = Vec::with_capacity(payload.len());
                            tight.extend_from_slice(&payload);
                            tight
                        };
                        let deliver = Deliver {
                            peer: any_key(),
                            payload: held,
                            ce,
                        };
                        assert_eq!(
                            rebuild(deliver, source, dest),
                            expected,
                            "len {len} format {format:#04x} ecn {ecn} ce {ce} room {roomy}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn a_payload_copied_with_room_is_rebuilt_without_reallocating() {
    let payload = compress_ipv6(&ect_packet(1300)).unwrap();
    let held = with_room(&payload);
    let before = held.as_ptr();
    let deliver = Deliver {
        peer: any_key(),
        payload: held,
        ce: true,
    };
    let packet = rebuild(deliver, [0xfd; 16], [0xfd; 16]).unwrap();
    assert_eq!(packet.as_ptr(), before, "rebuilt in the payload's buffer");
    assert_eq!(packet.len(), 1300);
}
