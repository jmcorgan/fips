//! Tests for the owned MMP protocol state machines.

use crate::proto::mmp::receiver::ReceiverState;
use crate::proto::mmp::sender::SenderState;
use crate::proto::mmp::{
    COLD_START_SAMPLES, DEFAULT_LOG_INTERVAL_SECS, DEFAULT_OWD_WINDOW_SIZE, MAX_REPORT_INTERVAL_MS,
    MIN_REPORT_INTERVAL_MS, MmpMetrics, MmpMode, MmpPeerState, ReceiverReport, RrLog,
};
use alloc::string::ToString;
use alloc::vec::Vec;

// ===========================================================================
// MmpMode
// ===========================================================================

#[test]
fn test_mode_default() {
    assert_eq!(MmpMode::default(), MmpMode::Full);
}

#[test]
fn test_mode_display() {
    assert_eq!(MmpMode::Full.to_string(), "full");
    assert_eq!(MmpMode::Lightweight.to_string(), "lightweight");
    assert_eq!(MmpMode::Minimal.to_string(), "minimal");
}

#[test]
fn test_mode_serde_roundtrip() {
    let yaml = "full";
    let mode: MmpMode = serde_yaml::from_str(yaml).unwrap();
    assert_eq!(mode, MmpMode::Full);

    let yaml = "lightweight";
    let mode: MmpMode = serde_yaml::from_str(yaml).unwrap();
    assert_eq!(mode, MmpMode::Lightweight);

    let yaml = "minimal";
    let mode: MmpMode = serde_yaml::from_str(yaml).unwrap();
    assert_eq!(mode, MmpMode::Minimal);
}

// Sanity: the config defaults that back `MmpConfig`/`SessionMmpConfig` are the
// values the state constructors expect.
#[test]
fn test_config_default_consts() {
    assert_eq!(DEFAULT_LOG_INTERVAL_SECS, 30);
    assert_eq!(DEFAULT_OWD_WINDOW_SIZE, 32);
}

// ===========================================================================
// SenderState
// ===========================================================================

#[test]
fn test_new_sender_state() {
    let s = SenderState::new();
    assert_eq!(s.cumulative_packets_sent(), 0);
    assert_eq!(s.cumulative_bytes_sent(), 0);
}

#[test]
fn test_record_sent() {
    let mut s = SenderState::new();
    s.record_sent(1, 100, 500);
    s.record_sent(2, 200, 600);
    assert_eq!(s.cumulative_packets_sent(), 2);
    assert_eq!(s.cumulative_bytes_sent(), 1100);
}

#[test]
fn test_build_report_empty() {
    let mut s = SenderState::new();
    assert!(s.build_report(0).is_none());
}

#[test]
fn test_build_report() {
    let mut s = SenderState::new();
    s.record_sent(10, 1000, 500);
    s.record_sent(11, 1100, 600);
    s.record_sent(12, 1200, 400);

    let report = s.build_report(0).unwrap();
    assert_eq!(report.interval_start_counter, 10);
    assert_eq!(report.interval_end_counter, 12);
    assert_eq!(report.interval_start_timestamp, 1000);
    assert_eq!(report.interval_end_timestamp, 1200);
    assert_eq!(report.interval_bytes_sent, 1500);
    assert_eq!(report.cumulative_packets_sent, 3);
    assert_eq!(report.cumulative_bytes_sent, 1500);
}

#[test]
fn test_build_report_resets_interval() {
    let mut s = SenderState::new();
    s.record_sent(1, 100, 500);
    let _ = s.build_report(0);

    // Second report with no new data returns None
    assert!(s.build_report(0).is_none());

    // New data starts a fresh interval
    s.record_sent(2, 200, 300);
    let report = s.build_report(0).unwrap();
    assert_eq!(report.interval_start_counter, 2);
    assert_eq!(report.interval_bytes_sent, 300);
    // Cumulative continues
    assert_eq!(report.cumulative_packets_sent, 2);
    assert_eq!(report.cumulative_bytes_sent, 800);
}

#[test]
fn test_should_send_report_no_data() {
    let s = SenderState::new();
    assert!(!s.should_send_report(0));
}

#[test]
fn test_should_send_report_first_time() {
    let mut s = SenderState::new();
    s.record_sent(1, 100, 500);
    assert!(s.should_send_report(0));
}

#[test]
fn test_should_send_report_respects_interval() {
    let mut s = SenderState::new();
    let t0 = 0u64;
    s.record_sent(1, 100, 500);
    let _ = s.build_report(t0);

    s.record_sent(2, 200, 500);
    // Immediately after report — should not send
    assert!(!s.should_send_report(t0));

    // After interval elapses
    let t1 = t0 + s.report_interval_ms() + 1;
    assert!(s.should_send_report(t1));
}

#[test]
fn test_update_report_interval_cold_start() {
    let mut s = SenderState::new();
    // During cold-start, floor is 200ms (DEFAULT_COLD_START_INTERVAL_MS)
    // 50ms RTT → 100ms sender interval (2× SRTT), clamped to cold-start floor 200ms
    s.update_report_interval_from_srtt(50_000);
    assert_eq!(s.report_interval_ms(), 200);

    // 500ms RTT → 1000ms sender interval (above cold-start floor)
    s.update_report_interval_from_srtt(500_000);
    assert_eq!(s.report_interval_ms(), 1000);
}

#[test]
fn test_update_report_interval_after_cold_start() {
    let mut s = SenderState::new();
    // Burn through cold-start samples (COLD_START_SAMPLES = 5)
    for _ in 0..COLD_START_SAMPLES {
        s.update_report_interval_from_srtt(500_000);
    }

    // 6th sample: now in steady state, floor is MIN_REPORT_INTERVAL_MS (1000ms)
    // 50ms RTT → 100ms sender interval (2× SRTT), clamped to 1000ms
    s.update_report_interval_from_srtt(50_000);
    assert_eq!(s.report_interval_ms(), MIN_REPORT_INTERVAL_MS);

    // 3s RTT → 6s, clamped to max 5s
    s.update_report_interval_from_srtt(3_000_000);
    assert_eq!(s.report_interval_ms(), MAX_REPORT_INTERVAL_MS);
}

#[test]
fn test_backoff_multiplier_progression() {
    let mut s = SenderState::new();

    // No failures → multiplier 1.0
    assert_eq!(s.send_failure_backoff_multiplier(), 1.0);
    assert_eq!(s.consecutive_send_failures(), 0);

    // Progressive failures: 2^1, 2^2, 2^3, 2^4, 2^5
    let expected = [2.0, 4.0, 8.0, 16.0, 32.0];
    for (i, &exp) in expected.iter().enumerate() {
        let count = s.record_send_failure();
        assert_eq!(count, (i + 1) as u32);
        assert_eq!(s.send_failure_backoff_multiplier(), exp);
    }

    // Beyond 5 failures: stays capped at 32.0
    s.record_send_failure(); // 6th
    assert_eq!(s.send_failure_backoff_multiplier(), 32.0);
    s.record_send_failure(); // 7th
    assert_eq!(s.send_failure_backoff_multiplier(), 32.0);
}

#[test]
fn test_backoff_reset_on_success() {
    let mut s = SenderState::new();

    // Accumulate failures
    s.record_send_failure();
    s.record_send_failure();
    s.record_send_failure();
    assert_eq!(s.consecutive_send_failures(), 3);
    assert_eq!(s.send_failure_backoff_multiplier(), 8.0);

    // Success resets and returns previous count
    let prev = s.record_send_success();
    assert_eq!(prev, 3);
    assert_eq!(s.consecutive_send_failures(), 0);
    assert_eq!(s.send_failure_backoff_multiplier(), 1.0);
}

#[test]
fn test_backoff_success_with_no_prior_failures() {
    let mut s = SenderState::new();

    // Success with no failures returns 0
    let prev = s.record_send_success();
    assert_eq!(prev, 0);
    assert_eq!(s.consecutive_send_failures(), 0);
}

#[test]
fn test_should_send_report_respects_backoff() {
    let mut s = SenderState::new();
    let t0 = 0u64;
    s.record_sent(1, 100, 500);
    let _ = s.build_report(t0);

    // Record a failure: multiplier becomes 2.0
    s.record_send_failure();

    s.record_sent(2, 200, 500);

    // At 1× interval: should NOT send (backoff requires 2×)
    let t1 = t0 + s.report_interval_ms() + 1;
    assert!(!s.should_send_report(t1));

    // At 2× interval: should send
    let t2 = t0 + s.report_interval_ms() * 2 + 1;
    assert!(s.should_send_report(t2));
}

// ===========================================================================
// ReceiverState
// ===========================================================================

#[test]
fn test_new_receiver_state() {
    let r = ReceiverState::new(32);
    assert_eq!(r.cumulative_packets_recv(), 0);
    assert_eq!(r.cumulative_bytes_recv(), 0);
    assert_eq!(r.highest_counter(), 0);
}

#[test]
fn test_record_recv_basic() {
    let mut r = ReceiverState::new(32);
    r.record_recv(1, 100, 500, false, 0);
    r.record_recv(2, 200, 600, false, 100);

    assert_eq!(r.cumulative_packets_recv(), 2);
    assert_eq!(r.cumulative_bytes_recv(), 1100);
    assert_eq!(r.highest_counter(), 2);
}

#[test]
fn test_reorder_detection() {
    let mut r = ReceiverState::new(32);
    r.record_recv(5, 500, 100, false, 0);
    r.record_recv(3, 300, 100, false, 10);

    // Reorder count is surfaced through the report (no direct field accessor).
    let rr = r.build_report(20).unwrap();
    assert_eq!(rr.cumulative_reorder_count, 1);
    assert_eq!(r.highest_counter(), 5); // not changed by out-of-order
}

#[test]
fn test_ecn_counting() {
    let mut r = ReceiverState::new(32);
    r.record_recv(1, 100, 100, true, 0);
    r.record_recv(2, 200, 100, false, 0);
    r.record_recv(3, 300, 100, true, 0);

    assert_eq!(r.ecn_ce_count(), 2);
}

#[test]
fn test_receiver_build_report_empty() {
    let mut r = ReceiverState::new(32);
    assert!(r.build_report(0).is_none());
}

#[test]
fn test_receiver_build_report() {
    let mut r = ReceiverState::new(32);
    let t0 = 0u64;
    r.record_recv(1, 100, 500, false, t0);
    r.record_recv(2, 200, 600, false, t0 + 100);

    let report = r.build_report(t0 + 150).unwrap();
    assert_eq!(report.highest_counter, 2);
    assert_eq!(report.cumulative_packets_recv, 2);
    assert_eq!(report.cumulative_bytes_recv, 1100);
    assert_eq!(report.timestamp_echo, 200); // last sender timestamp
    assert_eq!(report.interval_packets_recv, 2);
    assert_eq!(report.interval_bytes_recv, 1100);
}

#[test]
fn test_build_report_suppresses_rtt_echo_when_dwell_overflows() {
    let mut r = ReceiverState::new(32);
    let t0 = 0u64;
    r.record_recv(1, 100, 500, false, t0);

    let report = r.build_report(t0 + u64::from(u16::MAX) + 1).unwrap();

    assert_eq!(report.timestamp_echo, 0);
    assert_eq!(report.dwell_time, u16::MAX);
    assert_eq!(report.cumulative_packets_recv, 1);
}

#[test]
fn test_receiver_build_report_resets_interval() {
    let mut r = ReceiverState::new(32);
    let t0 = 0u64;
    r.record_recv(1, 100, 500, false, t0);
    let _ = r.build_report(t0);

    // No new data
    assert!(r.build_report(t0).is_none());

    // New data
    r.record_recv(2, 200, 300, false, t0 + 100);
    let report = r.build_report(t0 + 150).unwrap();
    assert_eq!(report.interval_packets_recv, 1);
    assert_eq!(report.interval_bytes_recv, 300);
    // Cumulative continues
    assert_eq!(report.cumulative_packets_recv, 2);
}

// The private `GapTracker` burst detection is exercised through the public
// `ReceiverState` report surface (counter gaps -> burst-loss report fields).

#[test]
fn test_gap_tracker_no_loss() {
    let mut r = ReceiverState::new(32);
    r.record_recv(1, 0, 100, false, 0);
    r.record_recv(2, 0, 100, false, 0);
    r.record_recv(3, 0, 100, false, 0);
    let rr = r.build_report(0).unwrap();
    assert_eq!(rr.burst_loss_count, 0);
    assert_eq!(rr.max_burst_loss, 0);
    assert_eq!(rr.mean_burst_loss, 0);
}

#[test]
fn test_gap_tracker_single_burst() {
    let mut r = ReceiverState::new(32);
    r.record_recv(1, 0, 100, false, 0);
    // frames 2, 3 lost
    r.record_recv(4, 0, 100, false, 0);
    r.record_recv(5, 0, 100, false, 0);
    let rr = r.build_report(0).unwrap();
    assert_eq!(rr.burst_loss_count, 1);
    assert_eq!(rr.max_burst_loss, 2);
}

#[test]
fn test_gap_tracker_multiple_bursts() {
    let mut r = ReceiverState::new(32);
    r.record_recv(1, 0, 100, false, 0);
    r.record_recv(4, 0, 100, false, 0); // burst of 2 (frames 2,3 lost)
    r.record_recv(5, 0, 100, false, 0);
    r.record_recv(8, 0, 100, false, 0); // burst of 2 (frames 6,7 lost)
    r.record_recv(9, 0, 100, false, 0);
    let rr = r.build_report(0).unwrap();
    assert_eq!(rr.burst_loss_count, 2);
    assert_eq!(rr.max_burst_loss, 2);
    // mean = 2.0 in u8.8 = 512
    assert_eq!(rr.mean_burst_loss, 512);
}

#[test]
fn test_should_send_report_timing() {
    let mut r = ReceiverState::new(32);
    let t0 = 0u64;

    assert!(!r.should_send_report(t0)); // no data

    r.record_recv(1, 100, 500, false, t0);
    assert!(r.should_send_report(t0)); // first time, has data

    let _ = r.build_report(t0);
    r.record_recv(2, 200, 500, false, t0);
    assert!(!r.should_send_report(t0)); // just reported

    let t1 = t0 + r.report_interval_ms() + 1;
    assert!(r.should_send_report(t1));
}

#[test]
fn test_receiver_update_report_interval_cold_start() {
    let mut r = ReceiverState::new(32);
    // During cold-start, floor is 200ms (DEFAULT_COLD_START_INTERVAL_MS)
    // 50ms SRTT → 50ms receiver interval (1× SRTT), clamped to cold-start floor 200ms
    r.update_report_interval_from_srtt(50_000);
    assert_eq!(r.report_interval_ms(), 200);

    // 500ms SRTT → 500ms (above cold-start floor)
    r.update_report_interval_from_srtt(500_000);
    assert_eq!(r.report_interval_ms(), 500);
}

#[test]
fn test_receiver_update_report_interval_after_cold_start() {
    let mut r = ReceiverState::new(32);
    // Burn through cold-start samples
    for _ in 0..COLD_START_SAMPLES {
        r.update_report_interval_from_srtt(500_000);
    }

    // 6th sample: steady state, floor is MIN_REPORT_INTERVAL_MS (1000ms)
    // 50ms SRTT → 50ms receiver interval (1× SRTT), clamped to 1000ms
    r.update_report_interval_from_srtt(50_000);
    assert_eq!(r.report_interval_ms(), MIN_REPORT_INTERVAL_MS);

    // 3s SRTT → 3000ms, within [1000, 5000]
    r.update_report_interval_from_srtt(3_000_000);
    assert_eq!(r.report_interval_ms(), 3000);
}

#[test]
fn test_rekey_jitter_grace_suppresses_spikes() {
    let mut r = ReceiverState::new(32);
    let t0 = 0u64;

    // Establish baseline with two frames so jitter starts updating
    r.record_recv(1, 1000, 100, false, t0);
    r.record_recv(2, 2000, 100, false, t0 + 1000);
    assert_eq!(r.jitter_us(), 0); // perfect 1s spacing → 0 jitter

    // Simulate rekey: reset, then send a frame with a large old-session
    // timestamp followed by a new-session timestamp near zero.
    // Without grace, this would produce a huge jitter spike.
    r.reset_for_rekey(t0 + 2000);

    // Frame arrives during grace period with old-session timestamp
    r.record_recv(0, 120_000, 100, false, t0 + 3000);
    // Next frame with new-session timestamp near zero
    r.record_recv(1, 100, 100, false, t0 + 4000);
    // Jitter should still be zero — updates suppressed during grace
    assert_eq!(r.jitter_us(), 0);

    // After grace expires, jitter updates resume. Grace = 15s from reset.
    let after_grace = t0 + 2000 + (15 + 1) * 1000;
    r.record_recv(2, 200, 100, false, after_grace);
    r.record_recv(3, 300, 100, false, after_grace + 100);
    // Now jitter should be updating (non-zero or zero depending on timing)
    // The key assertion is that it's not a multi-second spike
    assert!(r.jitter_us() < 1_000_000); // less than 1 second
}

/// One received frame of a scripted stream: AEAD counter, sender timestamp
/// (ms), receive instant (ms), and whether it arrived on the peer's active
/// path p rather than a standby q.
type Arrival = (u64, u32, u64, bool);

/// A stream from two paths in receive order: p's frames take 20 to 30 ms,
/// q's 400 ms or more, and the last frame is q's.
const MIXED: [Arrival; 7] = [
    (4, 1000, 1020, true),
    (1, 700, 1100, false),
    (5, 1100, 1125, true),
    (2, 800, 1205, false),
    (6, 1200, 1218, true),
    (7, 1300, 1330, true),
    (3, 950, 1352, false),
];

/// The receiver's sampled values: jitter, the last sampled receive instant,
/// and the report's echo, dwell, jitter and one-way-delay trend.
fn timing(r: &mut ReceiverState, report_ms: u64) -> (u32, Option<u64>, u32, u16, u32, i32) {
    let jitter = r.jitter_us();
    let last = r.last_recv_ms();
    let rr = r.build_report(report_ms).expect("frames were received");
    (
        jitter,
        last,
        rr.timestamp_echo,
        rr.dwell_time,
        rr.jitter,
        rr.owd_trend,
    )
}

/// Draft 5.12: jitter samples and the echo come only from frames on the
/// peer's active path. A receiver that takes a mixed stream sampled only on
/// p has the timing of one that takes p's frames alone. Mutation: ignore
/// `sampled` in `record_frame` (sample every frame).
#[test]
fn jitter_and_the_echo_of_a_mixed_stream_are_those_of_its_sampled_frames_alone() {
    let mut mixed = ReceiverState::new(32);
    let mut alone = ReceiverState::new(32);
    for (counter, ts, at, on_p) in MIXED {
        mixed.record_frame(counter, ts, 100, false, at, on_p);
        if on_p {
            alone.record_recv(counter, ts, 100, false, at);
        }
    }
    let alone = timing(&mut alone, 1400);
    assert_ne!(alone.0, 0, "precondition: p's own frames give some jitter");
    assert_eq!(timing(&mut mixed, 1400), alone);
}

/// A stream sampled on every frame gives the values `record_recv` gave
/// before the split, written here from the estimators' arithmetic and
/// checked against `record_recv` at the parent commit.
///
/// Five frames 100 ms apart at the sender, received at 10000, 10120,
/// 10210, 10330 and 10400 ms. The transit differences are +20, -10, +20
/// and -30 ms; the jitter estimator keeps J16 += |D| - J16 / 16 (integer,
/// in microseconds), so J16 runs 20000, 28750, 46954, 74020, and jitter is
/// 74020 / 16 = 4626 us. The echo is the last sender timestamp, 1400, and
/// the dwell to a report at 10450 is 50 ms. The trend's samples (receive
/// offset less sender offset from the first frame, in us) are 0, 20000,
/// 10000, 30000 and 0 at receive offsets 0, 120, 210, 330 and 400 ms: a
/// least-squares slope of 1680000 / 102680 = 16.36 us per ms, reported as
/// 16361 us per second. Mutation: sample no frame in `record_frame`.
#[test]
fn a_stream_sampled_on_every_frame_gives_the_jitter_and_echo_master_gives() {
    let mut r = ReceiverState::new(32);
    for (counter, ts, at) in [
        (1, 1000, 10_000),
        (2, 1100, 10_120),
        (3, 1200, 10_210),
        (4, 1300, 10_330),
        (5, 1400, 10_400),
    ] {
        r.record_frame(counter, ts, 100, false, at, true);
    }
    assert_eq!(
        timing(&mut r, 10_450),
        (4626, Some(10_400), 1400, 50, 4626, 16_361)
    );
}

/// The receiver's counting values from a report: cumulative and interval
/// packets and bytes, highest counter, reorders, the three burst fields
/// and CE marks.
fn counts(r: &mut ReceiverState, report_ms: u64) -> [u64; 10] {
    let rr = r.build_report(report_ms).expect("frames were received");
    [
        rr.cumulative_packets_recv,
        rr.cumulative_bytes_recv,
        u64::from(rr.interval_packets_recv),
        u64::from(rr.interval_bytes_recv),
        rr.highest_counter,
        u64::from(rr.cumulative_reorder_count),
        u64::from(rr.burst_loss_count),
        u64::from(rr.max_burst_loss),
        u64::from(rr.mean_burst_loss),
        u64::from(rr.ecn_ce_count),
    ]
}

/// Draft 5.12, first paragraph: the link's loss accounting takes every
/// frame, whichever path it came on. A stream with gaps, reorders and CE
/// marks counts the same whether every frame is sampled or only half are.
/// Mutation: return before counting on an unsampled frame.
#[test]
fn the_counting_half_takes_every_frame_whether_or_not_it_is_sampled() {
    let stream: [(u64, usize, bool); 8] = [
        (1, 300, false),
        (2, 400, true),
        (5, 500, false),
        (3, 600, false),
        (6, 700, true),
        (9, 800, false),
        (10, 900, true),
        (7, 1000, false),
    ];
    let mut all = ReceiverState::new(32);
    let mut half = ReceiverState::new(32);
    for (i, (counter, bytes, ce)) in stream.into_iter().enumerate() {
        let at = 1000 + 10 * i as u64;
        all.record_frame(counter, counter as u32 * 10, bytes, ce, at, true);
        half.record_frame(counter, counter as u32 * 10, bytes, ce, at, i % 2 == 0);
    }
    let all = counts(&mut all, 2000);
    assert_eq!(
        all,
        [8, 5200, 8, 5200, 10, 2, 2, 2, 512, 3],
        "precondition: the stream has reorders, bursts and CE marks"
    );
    assert_eq!(counts(&mut half, 2000), all);
}

// ===========================================================================
// MmpMetrics
// ===========================================================================

fn make_rr(
    highest_counter: u64,
    cum_packets: u64,
    cum_bytes: u64,
    timestamp_echo: u32,
    dwell: u16,
    jitter: u32,
) -> ReceiverReport {
    ReceiverReport {
        highest_counter,
        cumulative_packets_recv: cum_packets,
        cumulative_bytes_recv: cum_bytes,
        timestamp_echo,
        dwell_time: dwell,
        max_burst_loss: 0,
        mean_burst_loss: 0,
        jitter,
        ecn_ce_count: 0,
        owd_trend: 0,
        burst_loss_count: 0,
        cumulative_reorder_count: 0,
        interval_packets_recv: 0,
        interval_bytes_recv: 0,
    }
}

#[test]
fn test_rtt_from_echo() {
    let mut m = MmpMetrics::new();
    // Peer echoes timestamp 1000ms, dwell=5ms, our current time=1050ms
    let rr = make_rr(10, 10, 5000, 1000, 5, 0);
    m.process_receiver_report(&rr, u64::MAX, 1050, 0);

    assert!(m.srtt.initialized());
    // RTT = 1050 - 1000 - 5 = 45ms
    let srtt_ms = m.srtt_ms().unwrap();
    assert!((srtt_ms - 45.0).abs() < 1.0, "srtt={srtt_ms}, expected ~45");
}

#[test]
fn test_ignores_duplicate_receiver_report_after_valid_sample() {
    let mut m = MmpMetrics::new();
    let t0 = 0u64;

    let rr1 = make_rr(10, 10, 5_000, 1_000, 5, 0);
    m.process_receiver_report(&rr1, u64::MAX, 1_050, t0);

    let rr2 = make_rr(20, 18, 14_000, 1_100, 5, 0);
    m.process_receiver_report(&rr2, u64::MAX, 1_150, t0 + 1000);
    let baseline_srtt_ms = m.srtt_ms().unwrap();
    let baseline_loss = m.loss_rate();
    let baseline_goodput = m.goodput_bps();

    assert!(baseline_loss > 0.0);
    assert!(baseline_goodput > 0.0);

    // A duplicate of the same counters arriving later would be a 4.895s
    // RTT sample if accepted. It is stale and must not move metrics.
    m.process_receiver_report(&rr2, u64::MAX, 6_000, t0 + 5000);

    assert_eq!(m.srtt_ms().unwrap(), baseline_srtt_ms);
    assert_eq!(m.loss_rate(), baseline_loss);
    assert_eq!(m.goodput_bps(), baseline_goodput);
}

#[test]
fn test_ignores_out_of_order_receiver_report_after_valid_sample() {
    let mut m = MmpMetrics::new();

    let valid_rr = make_rr(20, 20, 10000, 1000, 5, 0);
    m.process_receiver_report(&valid_rr, u64::MAX, 1050, 0);
    let baseline_srtt_ms = m.srtt_ms().unwrap();

    let old_rr = make_rr(10, 10, 5000, 1000, 0, 0);
    m.process_receiver_report(&old_rr, u64::MAX, 6000, 5000);

    let srtt_ms = m.srtt_ms().unwrap();
    assert_eq!(srtt_ms, baseline_srtt_ms);
}

#[test]
fn test_ignores_wrapped_rtt_sample() {
    let mut m = MmpMetrics::new();

    let wrapped_rr = make_rr(10, 10, 5000, u32::MAX - 10, 20, 0);
    m.process_receiver_report(&wrapped_rr, u64::MAX, 15, 0);

    assert!(m.srtt_ms().is_none());
}

#[test]
fn test_ignores_future_rtt_sample() {
    let mut m = MmpMetrics::new();

    let future_rr = make_rr(10, 10, 5_000, 2_000, 5, 0);
    m.process_receiver_report(&future_rr, u64::MAX, 1_000, 0);

    assert!(m.srtt_ms().is_none());
}

/// The four report counters must land in the arms they name. `rtt_zero` means
/// "expected on loopback" and `rtt_arith_fail` means "a real anomaly": swapping
/// them steers an operator away from a genuine fault, and nothing else in the
/// suite observes either of them incrementing from a real report.
#[test]
fn test_report_counters_discriminate_the_rtt_outcomes() {
    // A positive sample: echo 1000 + dwell 5, our clock at 1050 => 45 ms.
    let mut m = MmpMetrics::new();
    m.process_receiver_report(&make_rr(10, 10, 5_000, 1_000, 5, 0), u64::MAX, 1_050, 0);
    assert_eq!(m.reports_seen(), 1);
    assert_eq!(m.rtt_samples(), 1);
    assert_eq!(m.last_rtt_ms(), Some(45));
    assert_eq!(m.rtt_zero(), 0);
    assert_eq!(m.rtt_arith_fail(), 0);

    // A sample that truncates to exactly 0 ms: echo 1000 + dwell 5 == our 1005.
    let mut m = MmpMetrics::new();
    m.process_receiver_report(&make_rr(10, 10, 5_000, 1_000, 5, 0), u64::MAX, 1_005, 0);
    assert_eq!(m.reports_seen(), 1);
    assert_eq!(m.rtt_zero(), 1);
    assert_eq!(m.rtt_samples(), 0);
    assert_eq!(m.rtt_arith_fail(), 0);
    assert_eq!(m.last_rtt_ms(), None);

    // Arithmetic failure: echo + dwell overflows u32.
    let mut m = MmpMetrics::new();
    m.process_receiver_report(
        &make_rr(10, 10, 5_000, u32::MAX - 10, 20, 0),
        u64::MAX,
        15,
        0,
    );
    assert_eq!(m.reports_seen(), 1);
    assert_eq!(m.rtt_arith_fail(), 1);
    assert_eq!(m.rtt_zero(), 0);
    assert_eq!(m.rtt_samples(), 0);
}

/// `reports_seen` is counted before the stale/duplicate early return, which is
/// what lets the probe's `no_report` be a reachability claim rather than a
/// measurement claim. Moving it below the return would make the probe assert
/// one-way reachability against a peer that is in fact answering.
#[test]
fn test_reports_seen_counts_a_stale_report_the_rtt_arms_reject() {
    let mut m = MmpMetrics::new();
    let rr = make_rr(10, 10, 5_000, 1_000, 5, 0);
    m.process_receiver_report(&rr, u64::MAX, 1_050, 0);
    let after_first = (m.rtt_samples(), m.rtt_zero(), m.rtt_arith_fail());

    // The identical report again is stale and returns before the RTT arms.
    m.process_receiver_report(&rr, u64::MAX, 6_000, 5_000);
    assert_eq!(m.reports_seen(), 2, "a report arrived, usable or not");
    assert_eq!(
        (m.rtt_samples(), m.rtt_zero(), m.rtt_arith_fail()),
        after_first,
        "a stale report must move no RTT counter"
    );
}

#[test]
fn test_loss_rate_computation() {
    let mut m = MmpMetrics::new();
    let t0 = 0u64;

    // First report: baseline
    let rr1 = make_rr(100, 100, 50000, 0, 0, 0);
    m.process_receiver_report(&rr1, u64::MAX, 0, t0);

    // Second report: 200 counters sent, 190 received (5% loss)
    let rr2 = make_rr(300, 290, 145000, 0, 0, 0);
    m.process_receiver_report(&rr2, u64::MAX, 0, t0 + 1000);

    let loss = m.loss_rate();
    assert!((loss - 0.05).abs() < 0.01, "loss={loss}, expected ~0.05");
}

#[test]
fn test_etx_updates() {
    let mut m = MmpMetrics::new();
    assert_eq!(m.etx, 1.0); // initial: perfect

    // Simulate some loss via forward ratio
    m.delivery_ratio_forward = 0.9;

    // First call establishes the baseline (no ETX update yet)
    m.update_reverse_delivery(100, 100);
    assert_eq!(m.etx, 1.0); // still perfect — baseline only

    // Second call: 190 of 200 frames received (5% loss)
    m.update_reverse_delivery(290, 300);
    assert!(m.etx > 1.0);
    assert!(m.etx < 2.0);
}

#[test]
fn test_no_rtt_without_echo() {
    let mut m = MmpMetrics::new();
    let rr = make_rr(10, 10, 5000, 0, 0, 0);
    m.process_receiver_report(&rr, u64::MAX, 1000, 0);
    assert!(m.srtt_ms().is_none());
}

#[test]
fn test_jitter_trend() {
    let mut m = MmpMetrics::new();
    let t0 = 0u64;
    let rr1 = make_rr(10, 10, 5000, 0, 0, 100);
    m.process_receiver_report(&rr1, u64::MAX, 0, t0);

    let rr2 = make_rr(20, 20, 10000, 0, 0, 500);
    m.process_receiver_report(&rr2, u64::MAX, 0, t0 + 1000);

    assert!(m.jitter_trend.initialized());
    // Short-term should be closer to 500 than long-term
    assert!(m.jitter_trend.short() > m.jitter_trend.long());
}

#[test]
fn test_goodput_bps() {
    let mut m = MmpMetrics::new();
    let t0 = 0u64;

    // First report: baseline (50KB received)
    let rr1 = make_rr(100, 100, 50_000, 0, 0, 0);
    m.process_receiver_report(&rr1, u64::MAX, 0, t0);
    assert_eq!(m.goodput_bps(), 0.0); // no rate yet (first report)

    // Second report 1s later: 150KB total (100KB delta in 1s = 100KB/s)
    let rr2 = make_rr(300, 290, 150_000, 0, 0, 0);
    m.process_receiver_report(&rr2, u64::MAX, 0, t0 + 1000);
    assert!(
        m.goodput_bps() > 90_000.0,
        "goodput={}, expected ~100000",
        m.goodput_bps()
    );
    assert!(
        m.goodput_bps() < 110_000.0,
        "goodput={}, expected ~100000",
        m.goodput_bps()
    );
}

#[test]
fn test_reverse_delivery_delta() {
    let mut m = MmpMetrics::new();

    // First call: baseline only, no ratio update
    m.update_reverse_delivery(100, 100);
    assert_eq!(m.delivery_ratio_reverse, 1.0); // unchanged from default

    // Second call: perfect delivery (200 new frames, all received)
    m.update_reverse_delivery(300, 300);
    assert!((m.delivery_ratio_reverse - 1.0).abs() < 0.001);

    // Third call: 50% loss (100 frames sent, 50 received)
    m.update_reverse_delivery(350, 400);
    assert!(
        (m.delivery_ratio_reverse - 0.5).abs() < 0.001,
        "reverse={}, expected 0.5",
        m.delivery_ratio_reverse
    );
}

#[test]
fn test_reverse_delivery_rekey_reset() {
    let mut m = MmpMetrics::new();

    // Establish baseline and one measurement
    m.update_reverse_delivery(100, 100);
    m.update_reverse_delivery(300, 300);
    assert!((m.delivery_ratio_reverse - 1.0).abs() < 0.001);

    // Rekey resets reverse state
    m.reset_for_rekey();

    // First call after rekey: baseline only
    m.update_reverse_delivery(50, 50);
    // delivery_ratio_reverse was reset to 1.0 by reset_for_rekey's
    // clearing of delivery_ratio_forward; reverse is not explicitly
    // reset — but the delta state is, so next call computes fresh.
    assert_eq!(m.delivery_ratio_reverse, 1.0);

    // Second call after rekey: 80% delivery
    m.update_reverse_delivery(90, 100);
    assert!(
        (m.delivery_ratio_reverse - 0.8).abs() < 0.001,
        "reverse={}, expected 0.8",
        m.delivery_ratio_reverse
    );
}

// The ceiling-counter behaviour the gap tracker gained with the counter
// overflow fix. Driven through `ReceiverState` like the burst tests above,
// because `GapTracker` is private to `receiver.rs`; the discriminator is
// unchanged either way, since pre-fix the unchecked `counter + 1` aborts the
// process under the dev profile's overflow checks rather than failing an
// assertion. The abort is the red, not a harness fault.

#[test]
fn test_gap_tracker_saturates_on_a_first_frame_at_the_ceiling_counter() {
    let mut r = ReceiverState::new(32);
    r.record_recv(u64::MAX, 0, 100, false, 0);
    // A saturated expectation stops the tracker advancing; a repeat of the
    // same counter then takes the in-order branch and reports no burst.
    r.record_recv(u64::MAX, 0, 100, false, 0);
    let rr = r.build_report(0).unwrap();
    assert_eq!(rr.burst_loss_count, 0);
    assert_eq!(rr.max_burst_loss, 0);
}

#[test]
fn test_gap_tracker_saturates_when_advancing_onto_the_ceiling_counter() {
    let mut r = ReceiverState::new(32);
    // Prime the tracker so the advance branch is taken rather than the
    // first-frame branch.
    r.record_recv(1, 0, 100, false, 0);
    // Reaching this line at all is the discriminator: pre-fix the unchecked
    // `counter + 1` overflows here and aborts the process under the dev
    // profile's overflow checks. The jump itself is a legitimate enormous gap
    // and is correctly reported as one, so this does NOT assert an empty
    // burst — an earlier version of this test did, and was simply wrong.
    r.record_recv(u64::MAX, 0, 100, false, 0);
    let jump = r.build_report(0).unwrap();
    assert!(
        jump.burst_loss_count >= 1,
        "the jump to the ceiling is a real gap and should be reported"
    );

    // Saturated: the expectation cannot advance past the ceiling, so a repeat
    // of the same counter takes the in-order branch and opens no new burst.
    r.record_recv(u64::MAX, 0, 100, false, 0);
    let after = r.build_report(0).unwrap();
    assert_eq!(
        after.burst_loss_count, 0,
        "a saturated expectation must not keep opening bursts"
    );
}

/// Why a previous-session ReceiverReport must not reach the metrics after a
/// rekey: the reset leaves no baseline, so a report about the old session's
/// high counters is accepted as the first one, and every report on the new
/// session then reads as regressed against it until the new session's
/// counters pass the old ones. This pins the mechanism with no send bound
/// (`u64::MAX`). The data plane guards against it by dropping such reports,
/// tested at node level, and the send bound by refusing them, tested below.
#[test]
fn a_report_about_the_old_session_after_a_rekey_reset_rejects_the_new_sessions_reports() {
    let mut m = MmpMetrics::new();
    m.process_receiver_report(
        &make_rr(1_000, 1_000, 100_000, 1_000, 0, 0),
        u64::MAX,
        1_050,
        0,
    );
    m.reset_for_rekey();
    assert_eq!(m.rr_counters(), None, "the reset clears the baseline");

    // A report the peer sent about the old session, arriving after the reset.
    m.process_receiver_report(
        &make_rr(1_200, 1_200, 120_000, 1_100, 0, 0),
        u64::MAX,
        1_150,
        1_000,
    );
    assert_eq!(m.rr_counters().map(|(h, _, _)| h), Some(1_200));

    // The new session's reports start from small counters and are refused.
    m.process_receiver_report(&make_rr(10, 10, 1_000, 1_200, 0, 0), u64::MAX, 1_250, 2_000);
    assert_eq!(
        m.rr_counters().map(|(h, _, _)| h),
        Some(1_200),
        "the new session's report is rejected as regressed"
    );

    // Without the old-session report, the same new-session report is taken.
    let mut m = MmpMetrics::new();
    m.process_receiver_report(
        &make_rr(1_000, 1_000, 100_000, 1_000, 0, 0),
        u64::MAX,
        1_050,
        0,
    );
    m.reset_for_rekey();
    m.process_receiver_report(&make_rr(10, 10, 1_000, 1_200, 0, 0), u64::MAX, 1_250, 2_000);
    assert_eq!(m.rr_counters().map(|(h, _, _)| h), Some(10));
}

/// A report whose highest counter is at or above the next counter this
/// session would send claims frames never sent. It is refused: ETX and loss
/// keep their values, it does not become the reference, and the next honest
/// report is still taken with its RTT sample.
#[test]
fn a_report_claiming_counters_never_sent_moves_no_metric() {
    const SENT: u64 = 100;
    let mut m = MmpMetrics::new();
    m.process_receiver_report(&make_rr(10, 10, 1_000, 1_000, 0, 0), SENT, 1_050, 0);
    m.process_receiver_report(&make_rr(20, 20, 2_000, 1_100, 0, 0), SENT, 1_150, 1_000);
    let (etx, loss, samples) = (m.etx, m.loss_rate(), m.rtt_samples());

    let (_, log) = m.process_receiver_report(
        &make_rr(1_000_000, 22, 2_200, 1_200, 0, 0),
        SENT,
        1_250,
        2_000,
    );
    assert!(
        matches!(log, RrLog::Overclaim { sent: SENT }),
        "the report is refused as an overclaim"
    );
    assert_eq!(m.etx, etx, "an overclaim must not drive ETX to its clamp");
    assert_eq!(m.loss_rate(), loss);
    assert_eq!(m.rr_counters().map(|(h, _, _)| h), Some(20));

    m.process_receiver_report(&make_rr(30, 30, 3_000, 1_300, 0, 0), SENT, 1_350, 3_000);
    assert_eq!(
        m.rr_counters().map(|(h, _, _)| h),
        Some(30),
        "the next honest report must be taken, not judged against the overclaim"
    );
    assert_eq!(m.rtt_samples(), samples + 1, "and must give its RTT sample");
}

/// The bound is the highest counter alone: counter 99 fits 100 counters
/// sent, while the cumulative packet count, which runs across sessions, may
/// exceed it.
#[test]
fn the_send_bound_takes_the_last_counter_sent_and_ignores_lifetime_counts() {
    let mut m = MmpMetrics::new();
    m.process_receiver_report(&make_rr(10, 500, 1_000, 1_000, 0, 0), 100, 1_050, 0);
    let (_, log) =
        m.process_receiver_report(&make_rr(99, 589, 2_000, 1_100, 0, 0), 100, 1_150, 1_000);
    assert!(!log.refused(), "counter 99 fits 100 counters sent");
    assert_eq!(m.rr_counters(), Some((99, 589, 0)));
    let (_, log) =
        m.process_receiver_report(&make_rr(100, 590, 2_100, 1_200, 0, 0), 100, 1_250, 2_000);
    assert!(
        matches!(log, RrLog::Overclaim { sent: 100 }),
        "counter 100 was never sent"
    );
}

/// The send bound is what keeps a report about the old session out after a
/// rekey reset: the new session has used only a few counters, so a report
/// claiming the old session's counters is refused and the new session's
/// first report becomes the reference.
#[test]
fn after_a_rekey_reset_a_report_about_the_old_session_is_refused() {
    let mut m = MmpMetrics::new();
    m.process_receiver_report(
        &make_rr(1_000, 1_000, 100_000, 1_000, 0, 0),
        2_000,
        1_050,
        0,
    );
    m.reset_for_rekey();

    let (_, log) = m.process_receiver_report(
        &make_rr(1_200, 1_200, 120_000, 1_100, 0, 0),
        20,
        1_150,
        1_000,
    );
    assert!(matches!(log, RrLog::Overclaim { sent: 20 }));
    assert_eq!(
        m.rr_counters(),
        None,
        "the old session's report is no baseline"
    );

    m.process_receiver_report(&make_rr(10, 10, 1_000, 1_200, 0, 0), 20, 1_250, 2_000);
    assert_eq!(m.rr_counters().map(|(h, _, _)| h), Some(10));
}

/// Counters this session used for frames that never left the node are no
/// frames sent: a report covering five used counters and five delivered
/// frames reads as no loss, and the five are counted.
#[test]
fn counters_used_for_frames_never_sent_do_not_read_as_loss() {
    let mut m = MmpMetrics::new();
    m.process_receiver_report(&make_rr(10, 10, 1_000, 0, 0, 0), 1_000, 0, 0);
    for counter in [11, 13, 15, 17, 19] {
        m.record_unsent(counter);
    }
    m.process_receiver_report(&make_rr(20, 15, 1_500, 0, 0, 0), 1_000, 0, 1_000);
    assert_eq!(m.delivery_ratio_forward, 1.0);
    assert_eq!(m.loss_rate(), 0.0);
    assert_eq!(m.rr_unsent(), 5, "the report took the five out");
    assert_eq!(m.unsent_total(), 5);

    // A real loss beside them still counts: 21..=30 used, 25 never left,
    // and 8 of the other 9 arrived.
    m.record_unsent(25);
    m.process_receiver_report(&make_rr(30, 23, 2_300, 0, 0, 0), 1_000, 0, 2_000);
    assert!((m.delivery_ratio_forward - 8.0 / 9.0).abs() < 1e-9);
    assert_eq!(m.rr_unsent(), 6);
}

/// A counter recorded only after a report already covered it was judged as
/// loss then; it is counted, but not taken out of a later report's span.
#[test]
fn an_unsent_counter_recorded_after_its_report_is_only_counted() {
    let mut m = MmpMetrics::new();
    m.process_receiver_report(&make_rr(10, 10, 1_000, 0, 0, 0), 1_000, 0, 0);
    m.process_receiver_report(&make_rr(20, 19, 1_900, 0, 0, 0), 1_000, 0, 1_000);
    m.record_unsent(15);
    assert_eq!(m.unsent_total(), 1);
    m.process_receiver_report(&make_rr(30, 28, 2_800, 0, 0, 0), 1_000, 0, 2_000);
    assert!((m.delivery_ratio_forward - 0.9).abs() < 1e-9);
    assert_eq!(m.rr_unsent(), 0);
}

/// A rekey reset drops the held unsent counters with the counter space they
/// belonged to, and keeps their lifetime count.
#[test]
fn a_rekey_reset_drops_held_unsent_counters_and_keeps_their_count() {
    let mut m = MmpMetrics::new();
    m.process_receiver_report(&make_rr(10, 10, 1_000, 0, 0, 0), 1_000, 0, 0);
    m.record_unsent(12);
    m.process_receiver_report(&make_rr(12, 11, 1_100, 0, 0, 0), 1_000, 0, 1_000);
    m.record_unsent(14);
    m.reset_for_rekey();
    assert_eq!(m.rr_unsent(), 0);
    assert_eq!(m.unsent_total(), 2);

    // The new session's counter 14 was sent and is not taken out.
    m.process_receiver_report(&make_rr(10, 20, 2_000, 0, 0, 0), 1_000, 0, 2_000);
    m.process_receiver_report(&make_rr(20, 29, 2_900, 0, 0, 0), 1_000, 0, 3_000);
    assert!((m.delivery_ratio_forward - 0.9).abs() < 1e-9);
}

// ===========================================================================
// What a link's rekey reset carries
// ===========================================================================

/// Every field of a link's MMP state that `new` does not take as an
/// argument, by `MmpPeerState::fresh_diff`'s names.
const RUNTIME: &[&str] = &[
    "sender.cumulative_packets_sent",
    "sender.cumulative_bytes_sent",
    "sender.interval_start_counter",
    "sender.interval_start_timestamp",
    "sender.interval_bytes_sent",
    "sender.last_counter",
    "sender.last_timestamp",
    "sender.interval_has_data",
    "sender.last_report_ms",
    "sender.report_interval_ms",
    "sender.consecutive_send_failures",
    "sender.srtt_sample_count",
    "receiver.cumulative_packets_recv",
    "receiver.cumulative_bytes_recv",
    "receiver.cumulative_reorder_count",
    "receiver.highest_counter",
    "receiver.interval_packets_recv",
    "receiver.interval_bytes_recv",
    "receiver.jitter",
    "receiver.owd_trend",
    "receiver.owd_ref",
    "receiver.gap_tracker",
    "receiver.ecn_ce_count",
    "receiver.last_sender_timestamp",
    "receiver.last_recv_ms",
    "receiver.rekey_jitter_grace_until_ms",
    "receiver.last_report_ms",
    "receiver.report_interval_ms",
    "receiver.interval_has_data",
    "receiver.srtt_sample_count",
    "metrics.srtt",
    "metrics.rtt_trend",
    "metrics.loss_trend",
    "metrics.goodput_trend",
    "metrics.jitter_trend",
    "metrics.etx_trend",
    "metrics.delivery_ratio_forward",
    "metrics.delivery_ratio_reverse",
    "metrics.etx",
    "metrics.goodput_bps",
    "metrics.prev_rr_cum_packets",
    "metrics.prev_rr_cum_bytes",
    "metrics.prev_rr_highest_counter",
    "metrics.prev_rr_ecn_ce",
    "metrics.prev_rr_reorder",
    "metrics.prev_rr_ms",
    "metrics.has_prev_rr",
    "metrics.unsent",
    "metrics.unsent_settled",
    "metrics.unsent_total",
    "metrics.prev_reverse_packets",
    "metrics.prev_reverse_highest",
    "metrics.has_prev_reverse",
    "metrics.reports_seen",
    "metrics.rtt_samples",
    "metrics.rtt_zero",
    "metrics.rtt_arith_fail",
    "metrics.last_rtt_ms",
    "spin_bit",
    "last_log_ms",
];

/// What a link's rekey reset leaves different from a new state of the same
/// arguments: the sender whole; the receiver's lifetime totals, its report
/// schedule and SRTT sample count, and the jitter grace the reset sets; the
/// metrics' SRTT, trends, reverse delivery ratio, ETX, goodput, lifetime
/// unsent count, report and RTT sample counters and last RTT sample; and the
/// log timing. The mode,
/// the log interval, the one-way-delay window and the spin role are `new`'s
/// arguments, so they match by construction.
const CARRIES: &[&str] = &[
    "sender.cumulative_packets_sent",
    "sender.cumulative_bytes_sent",
    "sender.interval_start_counter",
    "sender.interval_start_timestamp",
    "sender.interval_bytes_sent",
    "sender.last_counter",
    "sender.last_timestamp",
    "sender.interval_has_data",
    "sender.last_report_ms",
    "sender.report_interval_ms",
    "sender.consecutive_send_failures",
    "sender.srtt_sample_count",
    "receiver.cumulative_packets_recv",
    "receiver.cumulative_bytes_recv",
    "receiver.rekey_jitter_grace_until_ms",
    "receiver.last_report_ms",
    "receiver.report_interval_ms",
    "receiver.srtt_sample_count",
    "metrics.srtt",
    "metrics.rtt_trend",
    "metrics.loss_trend",
    "metrics.goodput_trend",
    "metrics.jitter_trend",
    "metrics.etx_trend",
    "metrics.delivery_ratio_reverse",
    "metrics.etx",
    "metrics.goodput_bps",
    "metrics.unsent_total",
    "metrics.reports_seen",
    "metrics.rtt_samples",
    "metrics.rtt_zero",
    "metrics.rtt_arith_fail",
    "metrics.last_rtt_ms",
    "last_log_ms",
];

/// A new link state of spin role `is_initiator`, at the defaults.
fn fresh_link(is_initiator: bool) -> MmpPeerState {
    MmpPeerState::new(
        MmpMode::Full,
        DEFAULT_LOG_INTERVAL_SECS,
        DEFAULT_OWD_WINDOW_SIZE,
        is_initiator,
    )
}

/// A dirtied link state of spin role `is_initiator`, at the defaults.
fn dirtied_link(is_initiator: bool) -> MmpPeerState {
    MmpPeerState::dirtied(
        MmpMode::Full,
        DEFAULT_LOG_INTERVAL_SECS,
        DEFAULT_OWD_WINDOW_SIZE,
        is_initiator,
    )
}

#[test]
fn a_reset_leaves_only_the_listed_carries_different_from_fresh() {
    for is_initiator in [true, false] {
        let fresh = fresh_link(is_initiator);
        assert_eq!(
            fresh_link(is_initiator).fresh_diff(&fresh),
            Vec::<&str>::new(),
            "precondition: two new states compare the same"
        );
        let mut state = dirtied_link(is_initiator);
        assert_eq!(
            state.fresh_diff(&fresh),
            RUNTIME,
            "precondition: the dirtied state differs from a new one in every \
             field new does not take"
        );

        state.reset_for_rekey(100_000);

        assert_eq!(
            state.fresh_diff(&fresh),
            CARRIES,
            "defect: a reset of an initiator {is_initiator} left a field \
             other than its carries different from a new state's"
        );
    }
}

#[test]
fn every_nested_mmp_state_is_dirtied_in_every_field_new_does_not_take() {
    use crate::proto::mmp::algorithms::{
        DualEwma, JitterEstimator, OwdTrendDetector, SpinBitState, SrttEstimator,
    };
    assert_eq!(
        JitterEstimator::dirtied().fresh_diff(&JitterEstimator::new()),
        ["jitter_q4"]
    );
    assert_eq!(
        SrttEstimator::dirtied().fresh_diff(&SrttEstimator::new()),
        ["srtt_us", "rttvar_us", "initialized"]
    );
    assert_eq!(
        DualEwma::dirtied().fresh_diff(&DualEwma::new()),
        ["short", "long", "initialized"]
    );
    assert_eq!(
        OwdTrendDetector::dirtied(DEFAULT_OWD_WINDOW_SIZE)
            .fresh_diff(&OwdTrendDetector::new(DEFAULT_OWD_WINDOW_SIZE)),
        ["samples"]
    );
    for is_initiator in [true, false] {
        assert_eq!(
            SpinBitState::dirtied(is_initiator).fresh_diff(&SpinBitState::new(is_initiator)),
            ["current_value", "highest_counter_for_spin", "last_edge_ms"]
        );
    }
    assert_eq!(
        ReceiverState::dirtied(DEFAULT_OWD_WINDOW_SIZE).gap_diff(),
        [
            "expected_next",
            "in_burst",
            "current_burst_len",
            "burst_count",
            "max_burst_len",
            "total_burst_len",
        ]
    );
    // Each comparison can tell a difference in the field a new one sets.
    assert_eq!(
        SpinBitState::new(true).fresh_diff(&SpinBitState::new(false)),
        ["is_initiator"]
    );
    assert_eq!(
        OwdTrendDetector::new(4).fresh_diff(&OwdTrendDetector::new(8)),
        ["capacity"]
    );
    let other_mode = MmpPeerState::new(
        MmpMode::Minimal,
        DEFAULT_LOG_INTERVAL_SECS + 1,
        DEFAULT_OWD_WINDOW_SIZE,
        true,
    );
    assert_eq!(
        other_mode.fresh_diff(&fresh_link(true)),
        ["mode", "log_interval_ms"]
    );
}
