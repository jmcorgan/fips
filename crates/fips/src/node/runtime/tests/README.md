# `crates/fips/src/node/runtime/tests/`

Unit tests for the files in `crates/fips/src/node/runtime/`, one file per source
file, each declared from its source file as a child module:

```rust
#[cfg(test)]
#[path = "tests/<file>.rs"]
mod tests;
```

so it keeps access to the source file's private items.

- `inlets.rs`: tests for `../inlets.rs`. A receiver is taken once, and its
  channel stays open when the last child or transport holding a sender is gone;
  presence edges already queued are read in order without taking the receiver;
  a second open leaves nothing of the first; the packet channel opens at the
  size asked for and closes when the node drops its ends; and dropping the
  network detector's receiver closes its channel only while the node still
  holds it.
- `watch.rs`: tests for `../watch.rs`. An end aborts the task it holds and
  records the step only then, and a trigger fetched before a start wakes the
  detector of any later one.

These tests build one part alone, with no node and no socket. A test that needs
either goes in `crates/fips/src/node/tests/`: `order.rs` there checks that a stop
drops the packet channel before it detaches the adapter and when it aborts the
detector, `udp_iface.rs` that a start opens the presence channel before it makes
the transports, and `netmon.rs`, `status.rs` and `unit.rs` run a whole node over
these parts. `crates/fips/src/node/runtime/README.md` says what no test checks.
