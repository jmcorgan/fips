# crates/fips-core/src/transport/presence/tests

Unit tests for the files one level up. None needs an interface or a runtime, and
the only clock is one that the test moves.

- `mod.rs`: declared from `../mod.rs` as `mod tests`. The bind back-off climbs to
  30 s; the time an absence may last, the time between two looks and the gap are in
  proportion; the labels an operator reads are distinct and the ones greppers
  expect; which of three reasons ends a binding, for all eight combinations; and
  when a device counts as replaced.
- `churn.rs`: attached from `../churn.rs` with `#[path]`. Bindings that die young
  back off; the detach of the third is told as churn and the later ones not at all;
  a new one is announced only once it has lasted 10 s; and the guard takes back
  exactly what was announced.
- `machine.rs`: attached from `../machine.rs` with `#[path]`. Its `Host` hands the
  machine events and the test clock. Each script is one rule as a list of events,
  each with every effect that answers it: a start that binds, waits or fails; when
  an absence is reported; when the next look is due; what ends a binding; what
  happens after a bind that failed or died young; what becomes of an edge the node
  could not be told; a stop, also in the middle of a bind, and a restart, which
  reports an interface that is still missing anew; and other hardware under the
  same name. The last test plays 500 random sequences of 400 steps and checks after
  each that the effects are ones a host can follow: one question at the end, looks
  at least 100 ms apart, no bind inside a back-off, one `TearDown` for each binding,
  an absence of 10 s reported once if the interface is required, and a node that
  knows the truth, is owed it or has it held back.
