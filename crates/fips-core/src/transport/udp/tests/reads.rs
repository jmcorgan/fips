//! The waits after failed reads, and the size of a receive buffer.

use super::*;

/// The wait after each failure in a row, in milliseconds, past the longest.
const WAITS: [Option<u128>; 8] = [
    None,
    Some(100),
    Some(200),
    Some(400),
    Some(800),
    Some(1000),
    Some(1000),
    Some(1000),
];

#[test]
fn the_first_failed_read_costs_no_wait_and_the_next_ones_up_to_a_second() {
    let mut reads = Reads::default();
    for (n, want) in WAITS.into_iter().enumerate() {
        assert_eq!(
            reads.failed().map(|wait| wait.as_millis()),
            want,
            "failure {n}"
        );
    }
}

#[test]
fn a_read_that_gives_a_datagram_starts_the_waits_again_wherever_they_stand() {
    let mut reads = Reads::default();
    for failures in 0..WAITS.len() {
        for want in &WAITS[..failures] {
            assert_eq!(reads.failed().map(|wait| wait.as_millis()), *want);
        }
        reads.came();
        assert_eq!(reads.failed(), None, "after {failures} failures");
        reads.came();
    }
}

#[test]
fn a_buffer_has_room_for_a_hundred_bytes_more_than_the_mtu() {
    assert_eq!(buffer_len(1280), 1380);
    assert_eq!(buffer_len(u16::MAX), 65_635);
}
