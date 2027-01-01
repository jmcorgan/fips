//! The size a session handshake message must have before anything is spent on
//! it. A setup carries exactly its handshake message; an ack and a msg3 may
//! carry a payload as well, so they have only a least size. One of a wrong size
//! is dropped with a line and nothing else: it is not looked for in the session
//! table, so it is not counted as one for an unknown session.

use super::*;
use crate::proto::fsp::{SessionAck, SessionMsg3, SessionSetup};
use crate::testutil::{capture_logs_scoped, log_field};
use fips_core::noise::{HANDSHAKE_MSG1_SIZE, HANDSHAKE_MSG2_SIZE, HANDSHAKE_MSG3_SIZE};

/// Give `message` to a node without sessions, and return the length each `line`
/// it logs names and how many messages it counts as for an unknown session.
async fn take(message: Vec<u8>, line: &str) -> (Vec<String>, u64) {
    let mut node = make_node();
    let (logs, _guard) = capture_logs_scoped();
    let (from, link) = (make_node_addr(0xAA), make_node_addr(0xFE));
    node.handle_session_payload(&from, &link, &message, 1280, false)
        .await;
    assert_eq!(node.session_count(), 0, "no such message opens a session");
    let lines = logs.lines_with(line);
    let len = |line: &String| log_field(line, "len").unwrap_or("none").to_string();
    let unknown = node.sessions.stats().unknown_session;
    (lines.iter().map(len).collect(), unknown)
}

#[tokio::test]
async fn a_setup_whose_handshake_message_is_a_byte_short_or_long_is_dropped_for_its_size() {
    let line = "Invalid handshake payload size in SessionSetup";
    let setup = |len| {
        let coords = TreeCoordinate::root(make_node_addr(0xAA));
        SessionSetup::new(coords.clone(), coords)
            .with_handshake(vec![0; len])
            .encode()
    };
    let size = HANDSHAKE_MSG1_SIZE;
    assert_eq!(take(setup(size), line).await.0, [""; 0], "control");
    for len in [size - 1, size + 1] {
        let (lines, _) = take(setup(len), line).await;
        assert_eq!(lines, [len.to_string()], "defect: {len} bytes");
    }
}

#[tokio::test]
async fn an_ack_whose_handshake_message_is_a_byte_short_is_dropped_for_its_size() {
    let line = "Handshake payload too short in SessionAck";
    let ack = |len| {
        let coords = TreeCoordinate::root(make_node_addr(0xAA));
        SessionAck::new(coords.clone(), coords)
            .with_handshake(vec![0; len])
            .encode()
    };
    let size = HANDSHAKE_MSG2_SIZE;
    for len in [size, size + 1] {
        assert_eq!(take(ack(len), line).await, (vec![], 1), "control: {len}");
    }
    let short = vec![(size - 1).to_string()];
    assert_eq!(take(ack(size - 1), line).await, (short, 0), "defect");
}

#[tokio::test]
async fn a_msg3_whose_handshake_message_is_a_byte_short_is_dropped_for_its_size() {
    let line = "Handshake payload too short in SessionMsg3";
    let msg3 = |len| SessionMsg3::new(vec![0; len]).encode();
    let size = HANDSHAKE_MSG3_SIZE;
    for len in [size, size + 1] {
        assert_eq!(take(msg3(len), line).await, (vec![], 1), "control: {len}");
    }
    let short = vec![(size - 1).to_string()];
    assert_eq!(take(msg3(size - 1), line).await, (short, 0), "defect");
}
