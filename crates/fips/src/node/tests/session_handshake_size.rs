//! The size a session handshake message must have before anything is spent on
//! it. Each carries exactly its Noise message, and one a byte short or long is
//! dropped with a line and nothing else: it is not looked for in the session
//! table, so it is not counted as one for an unknown session.

use super::*;
use crate::proto::fsp::{SessionAck, SessionMsg3, SessionSetup};
use crate::testutil::{capture_logs_scoped, log_field};
use fips_core::noise::{XK_HANDSHAKE_MSG1_SIZE, XK_HANDSHAKE_MSG2_SIZE, XK_HANDSHAKE_MSG3_SIZE};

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

/// Hold the message `made` of a Noise message's length to `size` exactly:
/// `line` for one a byte off, and for the right one what `right` says is
/// counted.
async fn assert_exact(made: impl Fn(usize) -> Vec<u8>, size: usize, line: &str, right: u64) {
    let control = take(made(size), line).await;
    assert_eq!(control, (vec![], right), "control: {size} bytes");
    for len in [size - 1, size + 1] {
        let dropped = take(made(len), line).await;
        assert_eq!(dropped, (vec![len.to_string()], 0), "defect: {len} bytes");
    }
}

fn coords() -> TreeCoordinate {
    TreeCoordinate::root(make_node_addr(0xAA))
}

#[tokio::test]
async fn a_setup_whose_handshake_message_is_a_byte_short_or_long_is_dropped_for_its_size() {
    let setup = |len| {
        let setup = SessionSetup::new(coords(), coords());
        setup.with_handshake(vec![0; len]).encode()
    };
    let line = "Invalid handshake payload size in SessionSetup";
    assert_exact(setup, XK_HANDSHAKE_MSG1_SIZE, line, 0).await;
}

#[tokio::test]
async fn an_ack_whose_handshake_message_is_a_byte_short_or_long_is_dropped_for_its_size() {
    let ack = |len| {
        let ack = SessionAck::new(coords(), coords());
        ack.with_handshake(vec![0; len]).encode()
    };
    let line = "Invalid handshake payload size in SessionAck";
    assert_exact(ack, XK_HANDSHAKE_MSG2_SIZE, line, 1).await;
}

#[tokio::test]
async fn a_msg3_whose_handshake_message_is_a_byte_short_or_long_is_dropped_for_its_size() {
    let msg3 = |len| SessionMsg3::new(vec![0; len]).encode();
    let line = "Invalid handshake payload size in SessionMsg3";
    assert_exact(msg3, XK_HANDSHAKE_MSG3_SIZE, line, 1).await;
}
