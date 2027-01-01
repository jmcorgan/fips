use super::*;
use crate::proto::fmp::wire::{MSG1_WIRE_SIZE, MSG2_WIRE_SIZE, MSG3_WIRE_SIZE};
use std::io::Cursor;

#[tokio::test]
async fn test_read_established_frame() {
    let payload_len = 64u16;
    let frame = build_established_frame(payload_len);
    let expected = frame.clone();

    let mut cursor = Cursor::new(frame);
    let packet = read_fmp_packet(&mut cursor, 1400).await.unwrap();
    assert_eq!(packet, expected);
}

#[tokio::test]
async fn test_read_msg1_frame() {
    let frame = build_msg1_frame();
    let expected = frame.clone();

    let mut cursor = Cursor::new(frame);
    let packet = read_fmp_packet(&mut cursor, 1400).await.unwrap();
    assert_eq!(packet.len(), MSG1_WIRE_SIZE);
    assert_eq!(packet, expected);
}

#[tokio::test]
async fn test_read_msg2_frame() {
    let frame = build_msg2_frame();
    let expected = frame.clone();

    let mut cursor = Cursor::new(frame);
    let packet = read_fmp_packet(&mut cursor, 1400).await.unwrap();
    assert_eq!(packet.len(), MSG2_WIRE_SIZE);
    assert_eq!(packet, expected);
}

#[tokio::test]
async fn test_read_msg3_frame() {
    let frame = build_msg3_frame();
    let expected = frame.clone();

    let mut cursor = Cursor::new(frame);
    let packet = read_fmp_packet(&mut cursor, 1400).await.unwrap();
    assert_eq!(packet.len(), MSG3_WIRE_SIZE);
    assert_eq!(packet, expected);
}

/// msg2 and msg3 carry a negotiation payload, so one longer than its least size
/// is read to its own end and no further.
#[tokio::test]
async fn a_msg2_and_a_msg3_with_a_payload_are_read_whole() {
    let grown = |mut frame: Vec<u8>, by: usize| {
        frame.resize(frame.len() + by, 0xDD);
        let payload_len = (frame.len() - COMMON_PREFIX_SIZE) as u16;
        frame[2..4].copy_from_slice(&payload_len.to_le_bytes());
        frame
    };
    let (msg2, msg3) = (grown(build_msg2_frame(), 40), grown(build_msg3_frame(), 7));
    let mut cursor = Cursor::new([msg2.clone(), msg3.clone()].concat());
    for frame in [msg2, msg3] {
        let packet = read_fmp_packet(&mut cursor, 1400).await.unwrap();
        assert_eq!(packet, frame);
    }
}

#[tokio::test]
async fn test_read_multiple_packets() {
    let mut data = Vec::new();
    let msg1 = build_msg1_frame();
    let est = build_established_frame(32);
    let msg2 = build_msg2_frame();
    data.extend_from_slice(&msg1);
    data.extend_from_slice(&est);
    data.extend_from_slice(&msg2);

    let mut cursor = Cursor::new(data);
    let p1 = read_fmp_packet(&mut cursor, 1400).await.unwrap();
    assert_eq!(p1.len(), MSG1_WIRE_SIZE);

    let p2 = read_fmp_packet(&mut cursor, 1400).await.unwrap();
    assert_eq!(p2, est);

    let p3 = read_fmp_packet(&mut cursor, 1400).await.unwrap();
    assert_eq!(p3.len(), MSG2_WIRE_SIZE);
}

#[tokio::test]
async fn test_eof_on_prefix() {
    // Only 2 bytes available (need 4 for prefix)
    let data = vec![0u8; 2];
    let mut cursor = Cursor::new(data);
    let err = read_fmp_packet(&mut cursor, 1400).await.unwrap_err();
    assert!(matches!(err, StreamError::Io(_)));
}

#[tokio::test]
async fn test_eof_on_body() {
    // Valid msg1 prefix but truncated body
    let mut data = vec![0u8; 10]; // need 41 total
    data[0] = 0x11; // ver=1, msg1
    data[2..4].copy_from_slice(&37u16.to_le_bytes());

    let mut cursor = Cursor::new(data);
    let err = read_fmp_packet(&mut cursor, 1400).await.unwrap_err();
    assert!(matches!(err, StreamError::Io(_)));
}

#[tokio::test]
async fn test_zero_payload_established() {
    // payload_len = 0 is valid (header-only encrypted frame with tag)
    let frame = build_established_frame(0);
    let expected_len = ENCRYPTED_MIN_SIZE;
    assert_eq!(frame.len(), expected_len);

    let mut cursor = Cursor::new(frame.clone());
    let packet = read_fmp_packet(&mut cursor, 1400).await.unwrap();
    assert_eq!(packet.len(), expected_len);
    assert_eq!(packet, frame);
}

#[tokio::test]
async fn test_max_payload_at_mtu_boundary() {
    // mtu=1400, max_payload_len = 1400 - 32 = 1368
    let max_payload = 1400u16 - 32;
    let frame = build_established_frame(max_payload);

    let mut cursor = Cursor::new(frame.clone());
    let packet = read_fmp_packet(&mut cursor, 1400).await.unwrap();
    assert_eq!(packet, frame);
}

/// The bytes after a refused prefix are nobody's: the read ends with the refusal
/// and takes no more of them.
#[tokio::test]
async fn a_refused_prefix_ends_the_read_with_the_refusal_and_reads_no_further() {
    let mut frame = build_established_frame(69);
    let mut cursor = Cursor::new(frame.clone());
    let err = read_fmp_packet(&mut cursor, 100).await.unwrap_err();
    let too_large = FrameError::PayloadTooLarge {
        payload_len: 69,
        max_payload_len: 68,
    };
    assert!(
        matches!(&err, StreamError::Frame(e) if *e == too_large),
        "defect: {err:?}"
    );
    assert_eq!(cursor.position(), 4, "defect: bytes read past the prefix");

    frame[0] = 0x00; // version 0
    let err = read_fmp_packet(&mut Cursor::new(frame), 1400)
        .await
        .unwrap_err();
    assert!(
        matches!(err, StreamError::Frame(FrameError::UnknownVersion(0))),
        "defect: {err:?}"
    );
}

/// A log line of a receive that failed shows this text.
#[test]
fn a_stream_error_reads_as_the_refusal_or_the_io_error_it_carries() {
    let refusal = FrameError::UnknownVersion(1);
    assert_eq!(
        StreamError::from(refusal).to_string(),
        refusal.to_string(),
        "defect: the text of a refusal"
    );
    let eof = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "early eof");
    assert_eq!(
        StreamError::from(eof).to_string(),
        "io: early eof",
        "defect: the text of an I/O error"
    );
}
