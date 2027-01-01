use super::*;
use alloc::vec;

#[test]
fn test_common_prefix_parse() {
    let data = [0x10, 0x02, 0x20, 0x00]; // ver=1, phase=0, flags=CE, payload_len=32
    let prefix = CommonPrefix::parse(&data).unwrap();
    assert_eq!(prefix.version, 1);
    assert_eq!(prefix.phase, 0);
    assert_eq!(prefix.flags, FLAG_CE);
    assert_eq!(prefix.payload_len, 32);
}

#[test]
fn test_common_prefix_too_short() {
    assert!(CommonPrefix::parse(&[0, 0, 0]).is_none());
}

#[test]
fn test_encrypted_header_parse() {
    let receiver_idx = SessionIndex::new(0x12345678);
    let counter = 42u64;
    let flags = 0u8;
    let payload_len = 32u16; // 16 plaintext + 16 tag
    let ciphertext = vec![0xaa; 48]; // payload_len + TAG_SIZE

    let header = build_established_header(receiver_idx, counter, flags, payload_len);
    let packet = build_encrypted(&header, &ciphertext);

    assert_eq!(packet.len(), ESTABLISHED_HEADER_SIZE + 48);
    assert_eq!(packet[0], 0x10); // ver=1, phase=0

    let parsed = EncryptedHeader::parse(&packet).expect("should parse");
    assert_eq!(parsed.receiver_idx, receiver_idx);
    assert_eq!(parsed.counter, 42);
    assert_eq!(parsed.flags, 0);
    assert_eq!(parsed.payload_len, 32);
    assert_eq!(parsed.header_bytes, header);
    assert_eq!(parsed.ciphertext(&packet), &ciphertext[..]);
}

#[test]
fn test_encrypted_header_too_short() {
    let packet = vec![0x00; ENCRYPTED_MIN_SIZE - 1];
    assert!(EncryptedHeader::parse(&packet).is_none());
}

#[test]
fn test_encrypted_header_wrong_phase() {
    let mut packet = vec![0x00; ENCRYPTED_MIN_SIZE];
    packet[0] = 0x11; // ver=1, phase 1 (msg1), not established
    assert!(EncryptedHeader::parse(&packet).is_none());
}

#[test]
fn test_encrypted_header_wrong_version() {
    let mut packet = vec![0x00; ENCRYPTED_MIN_SIZE];
    packet[0] = 0x00; // version 0 (old), phase 0
    assert!(EncryptedHeader::parse(&packet).is_none());
}

#[test]
fn test_msg1_header_parse() {
    let sender_idx = SessionIndex::new(0xABCDEF01);
    let noise_msg1 = vec![0xbb; HANDSHAKE_MSG1_SIZE];

    let packet = build_msg1(sender_idx, &noise_msg1);

    assert_eq!(packet.len(), MSG1_WIRE_SIZE);
    assert_eq!(packet[0], 0x11); // ver=1, phase=1

    let header = Msg1Header::parse(&packet).expect("should parse");
    assert_eq!(header.sender_idx, sender_idx);
    assert_eq!(header.noise_msg1_offset, 8);
    assert_eq!(header.noise_msg1(&packet), &noise_msg1[..]);
}

#[test]
fn test_msg1_header_wrong_size() {
    let packet = vec![0x11; MSG1_WIRE_SIZE - 1];
    assert!(Msg1Header::parse(&packet).is_none());

    let packet = vec![0x11; MSG1_WIRE_SIZE + 1];
    assert!(Msg1Header::parse(&packet).is_none());
}

#[test]
fn test_msg1_header_wrong_phase() {
    let mut packet = vec![0x00; MSG1_WIRE_SIZE];
    packet[0] = 0x12; // ver=1, phase 2, not phase 1
    assert!(Msg1Header::parse(&packet).is_none());
}

#[test]
fn test_msg1_header_nonzero_flags() {
    let mut packet = build_msg1(SessionIndex::new(1), &[0u8; HANDSHAKE_MSG1_SIZE]);
    packet[1] = 0x01; // flags must be zero during handshake
    assert!(Msg1Header::parse(&packet).is_none());
}

#[test]
fn test_msg2_header_parse() {
    let sender_idx = SessionIndex::new(0x11223344);
    let receiver_idx = SessionIndex::new(0x55667788);
    let noise_msg2 = vec![0xcc; HANDSHAKE_MSG2_SIZE];

    let packet = build_msg2(sender_idx, receiver_idx, &noise_msg2);

    assert_eq!(packet.len(), MSG2_WIRE_SIZE);
    assert_eq!(packet[0], 0x12); // ver=1, phase=2

    let header = Msg2Header::parse(&packet).expect("should parse");
    assert_eq!(header.sender_idx, sender_idx);
    assert_eq!(header.receiver_idx, receiver_idx);
    assert_eq!(header.noise_msg2_offset, 12);
    assert_eq!(header.noise_msg2(&packet), &noise_msg2[..]);
}

#[test]
fn test_msg2_header_wrong_size() {
    let packet = vec![0x12; MSG2_WIRE_SIZE - 1];
    assert!(Msg2Header::parse(&packet).is_none());

    // Larger than minimum is now accepted (variable-length negotiation payload)
    let mut packet = vec![0x12; MSG2_WIRE_SIZE + 10];
    packet[0] = 0x12; // ver=1, phase=2
    packet[1] = 0x00;
    let header = Msg2Header::parse(&packet);
    assert!(header.is_some());
}

#[test]
fn test_msg2_header_wrong_phase() {
    let mut packet = vec![0x00; MSG2_WIRE_SIZE];
    packet[0] = 0x10; // ver=1, phase 0, not phase 2
    assert!(Msg2Header::parse(&packet).is_none());
}

#[test]
fn test_wire_sizes() {
    assert_eq!(MSG1_WIRE_SIZE, 41); // 4 + 4 + 33 (XX msg1)
    assert_eq!(MSG2_WIRE_SIZE, 118); // 4 + 4 + 4 + 106 (XX msg2 minimum)
    assert_eq!(MSG3_WIRE_SIZE, 85); // 4 + 4 + 4 + 73 (XX msg3 minimum)
    assert_eq!(ENCRYPTED_MIN_SIZE, 32); // 16 + 16
    assert_eq!(COMMON_PREFIX_SIZE, 4);
    assert_eq!(ESTABLISHED_HEADER_SIZE, 16);
    assert_eq!(INNER_HEADER_SIZE, 5);
}

#[test]
fn test_roundtrip_indices() {
    let idx = SessionIndex::new(0xDEADBEEF);

    let msg1 = build_msg1(idx, &[0u8; HANDSHAKE_MSG1_SIZE]);
    let parsed = Msg1Header::parse(&msg1).unwrap();
    assert_eq!(parsed.sender_idx.as_u32(), 0xDEADBEEF);

    // Verify little-endian encoding (sender_idx starts at offset 4)
    assert_eq!(msg1[4], 0xEF);
    assert_eq!(msg1[5], 0xBE);
    assert_eq!(msg1[6], 0xAD);
    assert_eq!(msg1[7], 0xDE);
}

#[test]
fn test_inner_header_prepend_strip() {
    let timestamp: u32 = 12345;
    let original = vec![0x10, 0xAA, 0xBB]; // msg_type + payload

    let with_header = prepend_inner_header(timestamp, &original);
    assert_eq!(with_header.len(), 4 + 3); // timestamp + original

    let (ts, rest) = strip_inner_header(&with_header).unwrap();
    assert_eq!(ts, 12345);
    assert_eq!(rest, &original[..]);
}

#[test]
fn test_inner_header_too_short() {
    assert!(strip_inner_header(&[0, 0, 0, 0]).is_none()); // needs 5 bytes minimum
}

#[test]
fn test_flags_byte() {
    let header = build_established_header(SessionIndex::new(1), 0, FLAG_KEY_EPOCH | FLAG_CE, 100);
    assert_eq!(header[1], 0x03); // bits 0 and 1 set

    let parsed = EncryptedHeader::parse(&[
        header[0], header[1], header[2], header[3], header[4], header[5], header[6], header[7],
        header[8], header[9], header[10], header[11], header[12], header[13], header[14],
        header[15], // minimum: TAG_SIZE bytes of ciphertext
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ])
    .unwrap();
    assert_eq!(parsed.flags & FLAG_KEY_EPOCH, FLAG_KEY_EPOCH);
    assert_eq!(parsed.flags & FLAG_CE, FLAG_CE);
}

#[test]
fn test_payload_len_in_msg1() {
    let packet = build_msg1(SessionIndex::new(1), &[0u8; HANDSHAKE_MSG1_SIZE]);
    let prefix = CommonPrefix::parse(&packet).unwrap();
    // payload_len = sender_idx(4) + noise_msg1(33) = 37
    assert_eq!(prefix.payload_len, 37);
}

#[test]
fn test_payload_len_in_msg2() {
    let packet = build_msg2(
        SessionIndex::new(1),
        SessionIndex::new(2),
        &[0u8; HANDSHAKE_MSG2_SIZE],
    );
    let prefix = CommonPrefix::parse(&packet).unwrap();
    // payload_len = sender_idx(4) + receiver_idx(4) + noise_msg2(106) = 114
    assert_eq!(prefix.payload_len, 114);
}

#[test]
fn test_msg3_header_parse() {
    let sender_idx = SessionIndex::new(0xAABBCCDD);
    let receiver_idx = SessionIndex::new(0x11223344);
    let noise_msg3 = vec![0xdd; HANDSHAKE_MSG3_SIZE];

    let packet = build_msg3(sender_idx, receiver_idx, &noise_msg3);

    assert_eq!(packet.len(), MSG3_WIRE_SIZE);
    assert_eq!(packet[0], 0x13); // ver=1, phase=3

    let header = Msg3Header::parse(&packet).expect("should parse");
    assert_eq!(header.sender_idx, sender_idx);
    assert_eq!(header.receiver_idx, receiver_idx);
    assert_eq!(header.noise_msg3_offset, 12);
    assert_eq!(header.noise_msg3(&packet), &noise_msg3[..]);
}

#[test]
fn test_msg3_header_wrong_size() {
    let packet = vec![0x13; MSG3_WIRE_SIZE - 1];
    assert!(Msg3Header::parse(&packet).is_none());

    // Larger than minimum is now accepted (variable-length negotiation payload)
    let mut packet = vec![0x13; MSG3_WIRE_SIZE + 10];
    packet[0] = 0x13; // ver=1, phase=3
    packet[1] = 0x00;
    let header = Msg3Header::parse(&packet);
    assert!(header.is_some());
}

#[test]
fn test_msg3_header_wrong_phase() {
    let mut packet = vec![0x00; MSG3_WIRE_SIZE];
    packet[0] = 0x12; // ver=1, phase 2, not phase 3
    assert!(Msg3Header::parse(&packet).is_none());
}

#[test]
fn test_msg3_header_nonzero_flags() {
    let mut packet = build_msg3(
        SessionIndex::new(1),
        SessionIndex::new(2),
        &[0u8; HANDSHAKE_MSG3_SIZE],
    );
    packet[1] = 0x01; // flags must be zero during handshake
    assert!(Msg3Header::parse(&packet).is_none());
}

#[test]
fn test_payload_len_in_msg3() {
    let packet = build_msg3(
        SessionIndex::new(1),
        SessionIndex::new(2),
        &[0u8; HANDSHAKE_MSG3_SIZE],
    );
    let prefix = CommonPrefix::parse(&packet).unwrap();
    // payload_len = sender_idx(4) + receiver_idx(4) + noise_msg3(73) = 81
    assert_eq!(prefix.payload_len, 81);
}

/// The phase says how long each frame is that the builders make.
#[test]
fn frame_size_matches_what_the_builders_emit_and_knows_no_other_phase() {
    let index = SessionIndex::new(1);
    let msg1 = build_msg1(index, &[0; HANDSHAKE_MSG1_SIZE]);
    let msg2 = build_msg2(index, index, &[0; HANDSHAKE_MSG2_SIZE]);
    let msg3 = build_msg3(index, index, &[0; HANDSHAKE_MSG3_SIZE]);
    let header = build_established_header(index, 0, 0, 0);
    let empty = build_encrypted(&header, &[0; TAG_SIZE]);
    for (frame, size) in [
        (&msg1, FrameSize::Exactly(41)),
        (&msg2, FrameSize::AtLeast(118)),
        (&msg3, FrameSize::AtLeast(85)),
        (&empty, FrameSize::AtLeast(32)),
    ] {
        let phase = frame[0] & 0x0F;
        assert_eq!(frame_size(phase), size, "defect: the size of phase {phase}");
        let (FrameSize::Exactly(n) | FrameSize::AtLeast(n)) = size else {
            unreachable!("a known size")
        };
        assert_eq!(frame.len(), n, "defect: a built frame of phase {phase}");
    }
    for phase in 0x4..=0xF {
        assert_eq!(
            frame_size(phase),
            FrameSize::Unknown,
            "defect: a size for phase {phase}, which is no frame"
        );
    }
}
