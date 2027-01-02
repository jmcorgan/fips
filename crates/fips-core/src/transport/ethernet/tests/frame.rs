//! What a received frame is taken for, where a frame may be sent, and the MTU
//! of a transport on its interface.

use super::*;
use crate::testutil::SplitMix64;
use crate::transport::ethernet::data_frame;
use alloc::string::ToString;
use alloc::vec::Vec;

/// A unicast source: the low bit of the first octet is clear.
const UNICAST: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
/// An IPv4 multicast group address.
const MULTICAST: [u8; 6] = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];
/// The broadcast address.
const BROADCAST: [u8; 6] = [0xff; 6];

/// The least size of the payload of an Ethernet frame, to which a network card
/// pads.
const PADDED: usize = 46;

#[test]
fn a_data_frame_gives_its_payload_without_the_padding() {
    let long: Vec<u8> = (0..200).collect();
    for payload in [&[0xAA, 0xBB, 0xCC, 0xDD][..], &[], &long] {
        let mut frame = data_frame(payload);
        assert_eq!(hear(&frame, UNICAST, true), Heard::Data(payload));
        frame.resize(frame.len().max(PADDED), 0);
        assert_eq!(hear(&frame, UNICAST, true), Heard::Data(payload), "padded");
    }
}

#[test]
fn a_data_frame_shorter_than_its_header_or_its_length_is_malformed_and_says_how() {
    let frame = data_frame(&[0xAA, 0xBB, 0xCC, 0xDD]);
    for (cut, error, text) in [
        (
            HEADER_LEN - 1,
            DataFrameError::TooShort {
                len: HEADER_LEN - 1,
            },
            alloc::format!("Data frame too short ({} bytes)", HEADER_LEN - 1),
        ),
        (
            HEADER_LEN + 3,
            DataFrameError::LengthExceeds {
                payload_len: 4,
                available: 3,
            },
            "Data frame length field (4) exceeds available bytes (3)".to_string(),
        ),
    ] {
        assert_eq!(
            hear(&frame[..cut], UNICAST, true),
            Heard::Malformed(error),
            "{cut} bytes"
        );
        assert_eq!(error.to_string(), text);
    }
}

#[test]
fn a_beacon_is_told_from_a_data_frame_and_read_only_by_who_listens() {
    let beacon = Beacon::sample(1);
    let good = beacon.bytes();
    let bad = &good[..good.len() - 1];
    for (frame, listen, want) in [
        (&good[..], true, Some(beacon)),
        (&good, false, None),
        (bad, true, None),
        (bad, false, None),
    ] {
        assert_eq!(hear(frame, UNICAST, listen), Heard::Beacon(want));
    }
}

#[test]
fn a_frame_from_a_group_address_is_dropped_whatever_it_holds_and_one_with_no_bytes_is_nothing() {
    let data = data_frame(b"payload");
    for from in [MULTICAST, BROADCAST] {
        for frame in [&data[..], &data[..1], &Beacon::sample(1).bytes(), &[0x7f]] {
            assert_eq!(hear(frame, from, true), Heard::Group);
        }
        assert_eq!(hear(&[], from, true), Heard::Nothing);
    }
    assert_eq!(hear(&[], UNICAST, true), Heard::Nothing);
}

#[test]
fn a_frame_of_another_type_is_unknown() {
    for kind in 2..=u8::MAX {
        assert_eq!(hear(&[kind, 1, 2], UNICAST, true), Heard::Unknown(kind));
    }
}

/// Anyone on the segment can send any bytes.
#[test]
fn whatever_the_bytes_a_payload_lies_within_the_frame_and_nothing_panics() {
    let mut rng = SplitMix64::new(0x0e7e_12e7);
    let mut payloads = 0;
    for round in 0..20_000 {
        let mut frame: Vec<u8> = (0..rng.below(60)).map(|_| rng.next_u64() as u8).collect();
        if let Some(kind) = frame.first_mut() {
            *kind &= 0x01;
        }
        // Mostly lengths that may fit.
        if let Some(high) = frame.get_mut(HEADER_LEN - 1) {
            *high &= 0x01;
        }
        if let Heard::Data(payload) = hear(&frame, UNICAST, true) {
            payloads += 1;
            let end = HEADER_LEN + payload.len();
            assert_eq!(frame.get(HEADER_LEN..end), Some(payload), "round {round}");
        }
    }
    assert!(payloads > 500, "only {payloads} rounds had a payload");
}

#[test]
fn a_frame_may_go_to_one_hosts_address_and_to_nothing_else() {
    assert_eq!(destination(&UNICAST), Ok(UNICAST));
    let host = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    assert_eq!(destination(&host), Ok(host));
    for (addr, error, text) in [
        (
            &[0xaa, 0xbb, 0xcc][..],
            BadMac::Length(3),
            "expected 6-byte MAC, got 3 bytes",
        ),
        (
            b"192.168.1.1:2121",
            BadMac::Length(16),
            "expected 6-byte MAC, got 16 bytes",
        ),
        (&[0; 6], BadMac::Zero, "destination MAC is all zeros"),
        (
            &MULTICAST,
            BadMac::Group(MULTICAST),
            "destination MAC 01:00:5e:00:00:01 is a group address",
        ),
        (
            &BROADCAST,
            BadMac::Group(BROADCAST),
            "destination MAC ff:ff:ff:ff:ff:ff is a group address",
        ),
    ] {
        assert_eq!(destination(addr), Err(error));
        assert_eq!(error.to_string(), text);
    }
}

/// The header's length in the type the MTUs are in.
const HEADER: u16 = HEADER_LEN as u16;

#[test]
fn a_binding_takes_the_interface_mtu_less_the_frame_header_or_a_smaller_configured_mtu() {
    assert_eq!(payload_mtu(1500, None), Ok(1500 - HEADER));
    assert_eq!(payload_mtu(65535, None), Ok(65535 - HEADER));
    assert_eq!(payload_mtu(1500, Some(1400)), Ok(1400));
    assert_eq!(payload_mtu(1500, Some(9000)), Ok(1500 - HEADER));
    assert_eq!(payload_mtu(1500, None), Ok(UNBOUND_MTU));
}

#[test]
fn an_interface_whose_mtu_leaves_256_bytes_binds_and_a_smaller_one_is_refused() {
    let least = 256 + HEADER;
    for configured in [None, Some(256), Some(1400)] {
        assert_eq!(payload_mtu(least, configured), Ok(256), "{configured:?}");
        for interface in [least - 1, 200, HEADER, 0] {
            assert_eq!(
                payload_mtu(interface, configured),
                Err(TooSmall { least }),
                "{interface}, {configured:?}"
            );
        }
    }
}

#[test]
fn a_receive_buffer_has_room_for_the_largest_frame_a_neighbour_with_the_same_mtu_sends() {
    for mtu in [256, UNBOUND_MTU, u16::MAX] {
        assert!(buffer_len(mtu) >= data_frame(&alloc::vec![0; usize::from(mtu)]).len());
    }
}
