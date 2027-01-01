# crates/fips-core/src/proto/probe

The diagnostic path probe: a four-stage machine (resolve, path,
session, round-trip time) that an operator starts against a destination
and that advances one step per receive-loop tick. The fips-mesh crate's
`node::probes` steps it by what its probe handler observes, and its control
socket shows the report.

## Files

- `mod.rs`: declares the files and re-exports their public items. The
  module is `#[doc(hidden)]` in `proto/mod.rs`: fips-mesh drives it,
  and it is outside the crate's semver promise. `Budgets`' fields,
  `StageRecord::is_failed` and `RttCounters::delta` are public for a
  driver's report. The stage enum, `StageRecord::pending` and the time
  floors other than `MAX_CONCURRENT_PROBES` and `REAP_MS` are
  crate-private: only `Budgets::derive` and `Probe::step` read them.
- `core.rs`: `Probe`, the stage machine, its `Observation` input and
  `ProbeAction` output, and `describe_path`, the common-ancestor
  arithmetic over two tree coordinates.
- `state.rs`: the stage, verdict and reason vocabulary and the plain
  preflight and report snapshots.
- `limits.rs`: per-stage time floors and tick counts, and the cap on
  concurrent probes (`MAX_CONCURRENT_PROBES`).
- `tests/`: the unit tests; its README describes it.

## Invariants

- **Bounded.** The number of probes in flight is capped.
- **Diagnostic, with bounded side effects.** A probe makes no routing
  decision, but it is not read-only. To measure a path its actions
  (`ProbeAction`) may start a lookup for the target, open an FSP session
  when none exists, send one `CoordsWarmup` on it, and end the probe's
  hold on a session it created. A session is left in place (`LeftIntact`)
  when it existed before the probe, when traffic adopted it, when the
  entry is no longer the probe's, or when the probe opened it and it is
  established, in which case the idle timeout closes it.
