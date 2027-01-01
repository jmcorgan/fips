use super::*;
use crate::proto::fmp::wire;
use alloc::string::ToString;

/// The prefix `[first][0][payload_len]`.
fn prefix(first: u8, payload_len: u16) -> [u8; COMMON_PREFIX_SIZE] {
    let [low, high] = payload_len.to_le_bytes();
    [first, 0, low, high]
}

/// The reader's sizes are the wire module's: a frame of each kind ends where
/// the size there says, for a prefix written here by hand.
#[test]
fn stream_reader_constants_are_sourced_from_the_fmp_wire_module() {
    let whole = |first: u8, payload_len: u16| {
        COMMON_PREFIX_SIZE + remaining(&prefix(first, payload_len), 1400).expect("a frame")
    };
    assert_eq!(COMMON_PREFIX_SIZE, 4);
    assert_eq!(whole(0x11, 37), wire::MSG1_WIRE_SIZE);
    assert_eq!(whole(0x12, 114), wire::MSG2_WIRE_SIZE);
    assert_eq!(whole(0x13, 81), wire::MSG3_WIRE_SIZE);
    assert_eq!(whole(0x10, 0), wire::ENCRYPTED_MIN_SIZE);
}

#[test]
fn test_unknown_version_error() {
    // Version 0, the protocol before this one, phase 0.
    assert_eq!(
        remaining(&prefix(0x00, 0), 1400),
        Err(FrameError::UnknownVersion(0))
    );
}

#[test]
fn test_unknown_version_tls() {
    // TLS ClientHello starts with 0x16 (record type "Handshake"), which parses
    // as FMP version=1, phase=6. Version 1 is this node's, so the phase is what
    // refuses it.
    assert_eq!(
        remaining(&prefix(0x16, 10), 1400),
        Err(FrameError::UnknownPhase(0x6))
    );
}

#[test]
fn test_unknown_phase_error() {
    assert_eq!(
        remaining(&prefix(0x15, 10), 1400),
        Err(FrameError::UnknownPhase(0x5))
    );
}

#[test]
fn test_payload_too_large() {
    // ceiling=100, max_payload_len = 100 - 32 = 68
    assert_eq!(
        remaining(&prefix(0x10, 100), 100),
        Err(FrameError::PayloadTooLarge {
            payload_len: 100,
            max_payload_len: 68
        })
    );
}

#[test]
fn test_handshake_size_mismatch_msg1() {
    // Wrong payload_len (should be 37)
    assert_eq!(
        remaining(&prefix(0x11, 50), 1400),
        Err(FrameError::HandshakeSizeMismatch {
            phase: 0x1,
            expected: 37,
            got: 50
        })
    );
}

#[test]
fn test_handshake_size_mismatch_msg2() {
    // Wrong payload_len (should be >= 114)
    assert_eq!(
        remaining(&prefix(0x12, 50), 1400),
        Err(FrameError::HandshakeSizeMismatch {
            phase: 0x2,
            expected: 114,
            got: 50
        })
    );
}

#[test]
fn test_handshake_size_mismatch_msg3() {
    // Wrong payload_len (should be >= 81)
    assert_eq!(
        remaining(&prefix(0x13, 50), 1400),
        Err(FrameError::HandshakeSizeMismatch {
            phase: 0x3,
            expected: 81,
            got: 50
        })
    );
}

#[test]
fn test_payload_one_over_mtu() {
    // ceiling=1400, max_payload_len = 1368: that fits, one more does not
    assert_eq!(remaining(&prefix(0x10, 1368), 1400), Ok(1396));
    assert!(matches!(
        remaining(&prefix(0x10, 1369), 1400),
        Err(FrameError::PayloadTooLarge { .. })
    ));
}

/// A handshake message that is one byte short is no frame, and one that is a
/// byte longer is one only where its size varies, as it does for msg2 and msg3,
/// which carry a negotiation payload.
#[test]
fn a_handshake_frame_is_refused_one_byte_off_the_size_its_phase_has() {
    for (phase, varies) in [
        (wire::PHASE_MSG1, false),
        (wire::PHASE_MSG2, true),
        (wire::PHASE_MSG3, true),
    ] {
        let size = match frame_size(phase) {
            FrameSize::Exactly(size) | FrameSize::AtLeast(size) => size,
            FrameSize::Unknown => panic!("precondition: phase {phase} has a size"),
        };
        let payload_len = (size - COMMON_PREFIX_SIZE) as u16;
        let read = |len: u16| remaining(&prefix(FMP_VERSION << 4 | phase, len), 1400).is_ok();
        assert_eq!(
            [payload_len - 1, payload_len, payload_len + 1].map(read),
            [false, true, varies],
            "defect: which lengths about {payload_len} phase {phase} may have"
        );
    }
}

/// A log line of a receive that failed shows these texts.
#[test]
fn each_refusal_says_what_was_wrong_with_the_prefix() {
    for (refusal, want) in [
        (FrameError::UnknownVersion(1), "unknown FMP version: 1"),
        (FrameError::UnknownPhase(5), "unknown FMP phase: 0x05"),
        (
            FrameError::PayloadTooLarge {
                payload_len: 69,
                max_payload_len: 68,
            },
            "payload_len 69 exceeds max 68",
        ),
        (
            FrameError::HandshakeSizeMismatch {
                phase: 1,
                expected: 37,
                got: 50,
            },
            "handshake phase 0x1: expected payload_len 37, got 50",
        ),
    ] {
        assert_eq!(refusal.to_string(), want, "defect: the text of {refusal:?}");
    }
}
