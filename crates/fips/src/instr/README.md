# crates/fips/src/instr

The tick-body profiler: a purpose-built instrument for the node's rx-loop
tick arm that measures how long each subsystem step of the tick takes and
how late the tick arm runs behind the packet, TUN and control arms. Its
recorder, capture and writer are compiled only with the `profiling` Cargo
feature, which is off by default. The `instr_step!` macro and a no-op
surface are always compiled, so the call sites build either way. The
module is `crate::instr`, declared `pub(crate)` and `#[macro_use]` in
`../lib.rs`.

The call sites are in `../node/dataplane/rx_loop.rs` (the gate, the
per-step `instr_step!` spans and the tick gauges) and the lifecycle
teardown (`shutdown`). A capture is armed, stopped and queried through the
control socket commands `profile_tick_on`, `profile_tick_off` and
`profile_tick_status`, served off the node loop in
`../control/read_handle.rs`, and sent by `fipsctl profile tick on|off|status`
(`../bin/fipsctl.rs`), all of which exist only in a `profiling` build.

## Files

- `mod.rs`: the module doc, the `instr_step!` macro pair, and the surface
  that exists in both feature states: `gate`, `tick_entry`, `tick_gauges`
  and `shutdown`. With the feature off, `instr_step!` expands to the
  measured expression alone, `gate` is a `const fn` returning `false`, and
  the others are empty, so a default build contains no timing code. In a
  test build both forms also record the step's name for the order trace
  (`../node/order.rs`), which `../node/tests/order.rs` compares with the
  written order of the tick. It
  also holds `TEST_SERIAL`, the one lock every test in this tree takes.
- `recorder.rs`: the counters. `Domain` (only `Tick` today), `Step` (the
  tick's sub-steps and `WholeTick`) and `Gauge` (ticks per interval, peer
  count, and the arm-starvation figures). Per domain and step it keeps an
  exact count, maximum and total in fixed static atomic arrays; gauges sit
  in a parallel array. `tick_entry` records lateness as the scheduled
  deadline that `tokio`'s interval returns subtracted from now.
- `capture.rs`: the capture lifecycle. A single atomic state machine
  (`idle`, `running`, `stopped_by_cap`, `stopped_by_error`) moved by
  `compare_exchange`, so two concurrent `on` requests cannot both start a
  writer. `start` resolves the directory, opens the sink file and writes
  its header before the writer starts, so a bad directory fails the
  command rather than a background thread. The file is
  `profile-<stamp>.tsv` (with a `-N` suffix on a same-second restart),
  created 0600 in a directory created 0750, under `/var/log/fips` by
  default. A capture stops itself at 32 MiB rather than rotating.
- `writer.rs`: the writer, a named OS thread created when a capture
  starts. Every 10 seconds it drains the counters with `swap(0)` and
  appends one row per emitted step, zero-count rows included, then the
  gauges with their own row kind and unit. It waits on a channel with a
  timeout, so `off` drains and joins at once. A write error stops the
  capture and sets `stopped_by_error`.

Each of `capture.rs`, `recorder.rs` and `writer.rs` carries an inline
`mod tests` block; they compile only with the feature on. The armed
branch of `instr_step!` is reached by one node test,
`../node/tests/instr_capture.rs`, which drives a real node's rx loop
with a capture armed, in a child process of its own because the capture
is process-wide, and checks that every unconditional step's count equals
the whole-tick count.

## Rules for this level

- **The default build's neutrality is a property of the generated
  code.** Everything with a runtime cost is behind `cfg(feature =
  "profiling")`. The feature-off forms must stay pass-throughs, and the
  always-present functions must keep their feature-off bodies empty.
- **Paths inside `instr_step!` are `$crate::`-qualified.** `macro_rules!`
  paths resolve at the call site, where the recorder's names are not in
  scope, and importing them there would leave unused imports in the
  feature-off build. `$e` is evaluated exactly once in both forms, which
  is what lets the whole-tick span nest around the per-step spans.
- **The gate is read once per tick.** The tick arm reads `gate()` into a
  local and passes it to every `instr_step!`, because macro hygiene hides
  a call-site local from the macro body.
- **State is process statics, not node state.** The control handler that
  arms a capture runs in the control accept task with no access to the
  node, so it cannot queue behind what it measures.
- **The writer is an OS thread, not a task.** The runtime is
  `current_thread`, so file I/O on a task would stall the rx loop being
  measured.
- **A root daemon confines `--dir` to `/var/log/fips`.** The control
  socket is reachable by the `fips` group, which is weaker than root, so
  a privileged daemon accepts only an absolute path with no `..` that
  resolves under the root through its existing symlinks. An unprivileged
  daemon takes the path as given.
- **The module name sorts before `node`.** A `#[macro_use]` module must
  be declared before the modules that use its macros; that is why it is
  `instr` and not `profiling`.
- Adding a domain is additive: the recorder, writer and control surface
  all take a domain. None is declared until something records into it.
