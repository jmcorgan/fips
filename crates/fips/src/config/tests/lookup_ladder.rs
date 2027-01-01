//! The lookup retry ladder (`node.lookup.attempt_timeouts_secs`) against the
//! transit forward limit (`node.lookup.forward_min_interval_secs`).
//!
//! A transit that forwarded one attempt of a lookup refuses to forward the
//! same target from the same link peer again until the forward interval has
//! passed (`LookupForwardRateLimiter`). The originator sends the next attempt
//! on the first tick at which the current rung has elapsed since the last
//! attempt (`Lookups::tick`), so attempt 2 leaves from `rung` to `rung + tick`
//! after attempt 1, which is sent off the tick when traffic asks for it. Each
//! rung that comes before another attempt must therefore be long enough for
//! the retry to clear that limit at every transit that carried the attempt
//! before it, with room to spare for the two attempts' different path delays.

use crate::config::LookupConfig;
use crate::proto::lookup::LookupForwardRateLimiter;
use crate::testutil::{capture_logs, make_node_addr};
use crate::time::{HostClock, at};

/// Milliseconds after it forwarded attempt 1 at which a transit sees the next
/// attempt: the rung, plus how late the originator's tick fell after it, less
/// how much sooner the next attempt reached this transit than attempt 1 did.
fn gap_ms(rung_secs: u64, late_ms: u64, sooner_ms: u64) -> u64 {
    (rung_secs * 1000 + late_ms).saturating_sub(sooner_ms)
}

/// Whether a transit running `interval_secs` forwards an attempt that
/// arrives `gap` ms after it forwarded the previous one for the same target
/// from the same link peer.
fn transit_forwards(interval_secs: u64, gap: u64) -> bool {
    let mut limiter = LookupForwardRateLimiter::with_interval_ms(interval_secs * 1000);
    let upstream = make_node_addr(1);
    let target = make_node_addr(2);
    let t = 1_000_000;
    assert!(
        limiter.should_forward(&upstream, &target, at::<HostClock>(t)),
        "setup: the first attempt is forwarded"
    );
    limiter.should_forward(&upstream, &target, at::<HostClock>(t + gap))
}

/// The rungs of `ladder` that come before another attempt.
fn retry_rungs(ladder: &[u64]) -> &[u64] {
    &ladder[..ladder.len().saturating_sub(1)]
}

#[test]
fn with_the_default_ladder_and_forward_interval_a_transit_that_forwarded_one_attempt_forwards_the_next()
 {
    let lookup = LookupConfig::default();
    let tick_ms = crate::node::TICK.as_millis() as u64;
    let interval = lookup.forward_min_interval_secs;
    for (i, &rung) in retry_rungs(&lookup.attempt_timeouts_secs)
        .iter()
        .enumerate()
    {
        for late in 0..tick_ms {
            let gap = gap_ms(rung, late, 0);
            assert!(
                transit_forwards(interval, gap),
                "attempt {} sent {gap} ms after attempt {} must be forwarded by a transit \
                 with a {interval} s forward interval (ladder {:?})",
                i + 2,
                i + 1,
                lookup.attempt_timeouts_secs
            );
        }
    }
}

#[test]
fn a_rung_equal_to_the_forward_interval_is_suppressed_when_the_retry_reaches_a_transit_200_ms_sooner_and_the_default_rungs_are_not()
 {
    let lookup = LookupConfig::default();
    let interval = lookup.forward_min_interval_secs;

    // The retry left exactly on the rung and reached this transit 200 ms
    // sooner after leaving than attempt 1 did.
    assert!(
        !transit_forwards(interval, gap_ms(interval, 0, 200)),
        "a rung equal to the forward interval leaves the transit no margin"
    );
    for &rung in retry_rungs(&lookup.attempt_timeouts_secs) {
        for sooner in [0, 200, 999] {
            assert!(
                transit_forwards(interval, gap_ms(rung, 0, sooner)),
                "a default rung of {rung} s must clear a {interval} s forward interval \
                 with a retry that arrives {sooner} ms sooner"
            );
        }
    }
}

#[test]
fn the_default_ladder_keeps_four_attempts_and_a_15_s_budget() {
    let ladder = LookupConfig::default().attempt_timeouts_secs;
    assert_eq!(ladder.len(), 4, "{ladder:?}");
    assert_eq!(ladder.iter().sum::<u64>(), 15, "{ladder:?}");
}

/// The warnings `warn_rungs` logs for a ladder and forward interval.
fn rung_warnings(ladder: Vec<u64>, interval: u64) -> Vec<String> {
    let lookup = LookupConfig {
        attempt_timeouts_secs: ladder,
        forward_min_interval_secs: interval,
        ..LookupConfig::default()
    };
    let ((), logs) = capture_logs(|| lookup.warn_rungs());
    logs.warnings()
}

#[test]
fn a_retry_rung_not_longer_than_the_forward_interval_warns_once_naming_the_key() {
    for (ladder, interval) in [
        (vec![1, 2, 4, 8], 2),
        (vec![2, 3, 3, 6], 2),
        (vec![3, 3, 3, 6], 3),
        (vec![3, 3, 3, 6], 10),
    ] {
        let warnings = rung_warnings(ladder.clone(), interval);
        assert_eq!(
            warnings.len(),
            1,
            "{ladder:?} at {interval} s: {warnings:?}"
        );
        let line = &warnings[0];
        assert!(
            line.contains("key=\"node.lookup.attempt_timeouts_secs\""),
            "{line}"
        );
        assert!(line.contains(&format!("interval={interval}")), "{line}");
    }
}

#[test]
fn the_default_ladder_a_short_last_rung_and_a_single_rung_do_not_warn() {
    let lookup = LookupConfig::default();
    for (ladder, interval) in [
        (
            lookup.attempt_timeouts_secs,
            lookup.forward_min_interval_secs,
        ),
        (vec![3, 3, 3, 1], 2),
        (vec![1], 2),
        (vec![1, 2, 4, 8], 0),
    ] {
        let warnings = rung_warnings(ladder.clone(), interval);
        assert!(
            warnings.is_empty(),
            "{ladder:?} at {interval} s: {warnings:?}"
        );
    }
}

#[test]
fn a_node_built_with_a_retry_rung_not_longer_than_the_forward_interval_warns_once() {
    let ladder_warnings = |ladder: Vec<u64>| {
        let mut config = crate::config::Config::default();
        config.node.lookup.attempt_timeouts_secs = ladder;
        let (node, logs) = capture_logs(|| crate::node::Node::new(config));
        node.expect("the node is built");
        logs.warnings()
            .into_iter()
            .filter(|l| l.contains("lookup retry rung"))
            .count()
    };
    assert_eq!(ladder_warnings(vec![1, 2, 4, 8]), 1);
    assert_eq!(
        ladder_warnings(LookupConfig::default().attempt_timeouts_secs),
        0
    );
}
