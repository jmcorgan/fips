# crates/fips-core/src/proto/mmp

The metrics protocol: per-link and per-session measurements (loss,
round-trip time, jitter, path MTU, delivery evidence), the reports
peers exchange, and the decisions about when to report, when a link is
alive and when to send a heartbeat. The fips-mesh crate's MMP handlers send
and receive the reports and hold the configuration.

## Files

- `mod.rs`: declares the files, re-exports their public items and
  defines `MmpMode`, which the node configuration names. Every
  re-export but `wire`'s, and `delivery`, are `#[doc(hidden)]`:
  fips-mesh drives them, and they are outside the crate's semver
  promise. The hidden re-exports include the jitter estimator
  (`JitterEstimator`) and `compute_etx` beside the other estimators,
  `MmpMetrics::new` and `reset_for_rekey` for a driver composing its
  own aggregate, and the cold-start and report-interval constants a
  driver passes to the sender and receiver constructors. The report
  messages and their body sizes (`SESSION_SENDER_REPORT_SIZE`,
  `SESSION_RECEIVER_REPORT_SIZE`, `PATH_MTU_NOTIFICATION_SIZE`), which
  are wire vocabulary, and `MmpMode`, which fips-mesh's public
  configuration carries, stay documented. The tuning constants internal
  to the estimators and metrics (the EWMA weights, `COLD_START_SAMPLES`
  and `MAX_UNSENT_HELD`) are re-exported crate-private, as is
  `delivery`'s `Acks` tracker; `delivery`'s timers and budgets are
  public with the hidden module.
- `core.rs`: the plain-data snapshots the shell builds
  (`PeerLivenessSnapshot`, `LinkReportSnapshot`,
  `SessionReportSnapshot`), `SendResult` (the outcome of a session-report
  send, which the shell feeds back to `Mmp::plan_backoff`), `MmpAction`
  and `BackoffUpdate`, and the `plan_*` decisions on `Mmp` over them.
- `state.rs`: `Mmp`, the reporting anchor, and the per-peer and
  per-session aggregates. Under `test` or the `test-hooks` feature, a
  link state's `fresh_diff` and `dirtied`, which a test uses to say what a
  reset carries; each type the aggregate holds compares and dirties its own
  fields in its own file, naming every one.
- `sender.rs`, `receiver.rs`, `metrics.rs`, `path_mtu.rs`: the sender,
  receiver, derived-metrics and path-MTU state machines.
- `delivery.rs`: whether a sent announce was delivered, inferred from
  the peer's receiver reports, and the bounded resends that follow.
- `algorithms.rs`: the estimators (jitter, smoothed RTT, dual EWMA,
  one-way-delay trend, ETX) and the spin bit.
- `limits.rs`: tuning constants, including the smallest path MTU the
  node will act on.
- `wire.rs`: the link-layer and session-layer report codecs.
- `tests/`: the unit tests; its README describes it.

## Invariants

- **Time is a `u64` millisecond argument** in every state machine here.
- **Reports are untrusted.** A peer's report can lower a path MTU or
  claim loss; `limits.rs` sets how far such a claim is believed. A
  ReceiverReport is judged against the caller's next send counter, and
  one claiming a counter at or above it is refused, since no frame
  carrying that counter was sent. Its cumulative packet and byte counts
  run across sessions and have no such bound.
- **A counter used for a frame that never left is not loss.** The shell
  records such counters with `MmpMetrics::record_unsent`; the report that
  covers one takes it out of its counter span, and `delivery.rs` takes it
  out of an announce's span through `RrCounters::unsent`. A counter
  recorded after a report already covered it is only counted. That count
  does not say which counters they were, so the shell also gives each
  one to `Acks::record_unsent`: an announce whose own frame never left
  is resent as lost rather than confirmed.
- **`MmpMode` spelling is configuration.** Its serde names (`full`,
  `lightweight`, `minimal`) are what operators write in the node
  configuration, so they do not change.
- **The report formats are wire format** and do not change on the
  deployed lines.
- **The receiver counts every frame and samples only some.** Packet,
  byte, reorder, loss and ECN counts take every frame of the link;
  jitter, the one-way-delay trend and the timestamp echo take only a
  frame the caller marks sampled, which on a link of several paths is
  one that arrived on the peer's active path.
- **A session's rekey reset restarts its spin bit state** (keeping the
  role), because the new session's counters start again at zero; a
  link's rekey reset restarts the link's spin bit state the same way.
