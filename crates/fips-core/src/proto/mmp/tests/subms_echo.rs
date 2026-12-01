//! An honest receiver report on a sub-millisecond path can yield an RTT
//! sample of -1 ms, because the echo, the dwell and our clock are each
//! truncated to whole ms. That sample is a sub-millisecond path, not a bad
//! echo: it must count in `rtt_zero`, never in `rtt_arith_fail`.

use crate::proto::mmp::receiver::ReceiverState;
use crate::proto::mmp::{MmpMetrics, ReceiverReport};

/// A report carrying only the counters and the timestamp echo under test.
fn report(timestamp_echo: u32, dwell_time: u16) -> ReceiverReport {
    ReceiverReport {
        highest_counter: 10,
        cumulative_packets_recv: 10,
        cumulative_bytes_recv: 5_000,
        timestamp_echo,
        dwell_time,
        max_burst_loss: 0,
        mean_burst_loss: 0,
        jitter: 0,
        ecn_ce_count: 0,
        owd_trend: 0,
        burst_loss_count: 0,
        cumulative_reorder_count: 0,
        interval_packets_recv: 10,
        interval_bytes_recv: 5_000,
    }
}

#[test]
fn an_echo_one_millisecond_ahead_of_our_clock_counts_as_sub_millisecond() {
    // echo 1000 + dwell 5 == our 1004 + 1: the sample is -1 ms.
    let mut m = MmpMetrics::new();
    m.process_receiver_report(&report(1_000, 5), u64::MAX, 1_004, 0);
    assert_eq!(
        (m.rtt_zero(), m.rtt_arith_fail()),
        (1, 0),
        "defect: a -1 ms sample from truncation must count as sub-millisecond"
    );
    assert_eq!(m.rtt_samples(), 0);
    assert!(m.srtt_ms().is_none(), "a -1 ms sample must not reach SRTT");
}

#[test]
fn an_echo_two_milliseconds_ahead_of_our_clock_still_counts_as_a_bad_echo() {
    // echo 1000 + dwell 5 == our 1003 + 2: truncation cannot produce -2 ms.
    let mut m = MmpMetrics::new();
    m.process_receiver_report(&report(1_000, 5), u64::MAX, 1_003, 0);
    assert_eq!((m.rtt_zero(), m.rtt_arith_fail()), (0, 1));
}

#[test]
fn an_honest_report_on_a_sub_millisecond_path_counts_as_sub_millisecond() {
    // The peer receives our frame stamped 100 at its 10.8 ms (read as 10) and
    // reports at its 11.0 ms (read as 11): dwell 1 for a true dwell of about
    // 0.2 ms. We sent at our 100.0 and receive the report at our 100.9 (read
    // as 100), so the sample is 100 - (100 + 1) = -1.
    let mut peer = ReceiverState::new(32);
    peer.record_recv(1, 100, 500, false, 10);
    let rr = peer
        .build_report(11)
        .expect("precondition: a frame was received, so a report is due");
    assert_eq!((rr.timestamp_echo, rr.dwell_time), (100, 1));

    let mut m = MmpMetrics::new();
    m.process_receiver_report(&rr, u64::MAX, 100, 0);
    assert_eq!(
        (m.rtt_zero(), m.rtt_arith_fail()),
        (1, 0),
        "defect: an honest sub-millisecond report must count as sub-millisecond"
    );
}
