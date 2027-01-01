# `crates/fips/src/node/runtime/tests/`

Unit tests for the files in `crates/fips/src/node/runtime/`, one file per source
file, each declared from its source file as a child module:

```rust
#[cfg(test)]
#[path = "tests/<file>.rs"]
mod tests;
```

so it keeps access to the source file's private items.

- `adapter.rs`: tests for `../adapter.rs`. The ends an attach made are held and
  each receiver taken once, as is that of a TUN the embedder owns; an unlink closes the link in both directions; and
  the payload limit is pushed once for each change, and only recorded while
  there is no link. A datagram fits a limit whole, in pieces, or not at all.
- `adopted.rs`: tests for `../adopted.rs`. A datagram of an unknown version names
  the traversed peer only from the traversed address and before a link to it; a
  link once noted keeps the refusal after it drops; a transport that nothing is
  on is given up only after the limit without a break; and a removed transport
  is no longer adopted and names no peer.
- `inlets.rs`: tests for `../inlets.rs`. A receiver is taken once; one that is
  not there is taken as an idle channel, open as long as the sender handed out
  with it; a take with no packet channel leaves the other receivers; a taken
  channel stays open when the last child or transport holding a sender is gone;
  presence edges already queued are read in order without taking the receiver;
  a second open leaves nothing of the first; the packet channel opens at the
  size asked for and closes when the node drops its ends; and dropping the
  network detector's receiver closes its channel only while the node still
  holds it.
- `pools.rs` (Unix): tests for `../pools.rs`. New pools hold no worker and an
  open channel for the decrypt workers; a decrypt pool built after a loop took
  that channel's receiver answers on a new one, and an earlier run's job does
  not reach it; and a spawned encrypt pool's workers hold the only senders of
  its reports, while a staged pool has no channel for them.
- `transports.rs`: tests for `../transports.rs`. Ids start at 1 and none is given
  twice; a transport is named once when it starts dropping and again only after
  a sample with no new drop; its drop sample stays when it is taken out, until
  it is forgotten, and so does the record of its adoption, until that is
  removed; and a watched socket stays watched when its transport goes, while one
  that has closed is forgotten.
- `watch.rs`: tests for `../watch.rs`. An end aborts the task it holds and
  records the step only then, and a trigger fetched before a start wakes the
  detector of any later one.

These tests build one part alone, with no node and no socket. A test that needs
either goes in `crates/fips/src/node/tests/`: `order.rs` there checks that a stop
drops the packet channel before it detaches the adapter and when it aborts the
detector, `udp_iface.rs` that a start opens the presence channel before it makes
the transports, `second_start.rs` that a node started again hears its decrypt
workers, and `netmon.rs`, `status.rs` and `unit.rs` run a whole node over these
parts, `unit.rs` among them the seams, which have no file here. Nor have the two
containers, `../features.rs` and `../published.rs`: what the node does with the
first is tested in `bootstrap.rs` and `advert_dial.rs` there, and with the
second in `crates/fips/src/control/queries.rs`.
`crates/fips/src/node/runtime/README.md` says what no test checks.
