# crates/fips/src/node/runtime

The plumbing a node runs on, held apart from its protocol state. The module is
`node::runtime`, private to `../mod.rs`, whose `Node` holds one `Runtime` in its
`runtime` field. The start in `../lifecycle/` fills it, and the receive loop in
`../dataplane/rx_loop.rs` takes its receivers. A stop drops the ends of the
packet channel still held here, ends the network detector's task and drops its
receiver if the loop has not taken it. It leaves what is held here of the exit,
adapter-exit and presence channels, which the next start replaces, and the
detector's trigger, which lasts as long as the node.

## Files

- `mod.rs`: `Runtime`, the struct of the parts.
- `inlets.rs`: `Inlets`, the ends the node holds of channels its receive loop
  reads: the packets of every transport, the supervised children's exits, the
  interface presence of its transports, the IPv6 adapter's exits and the
  network detector's changes. A start opens the first three and is handed the
  receivers of the others; the loop takes each receiver once. It keeps the
  sender of each channel it opens, so the channel stays open after the loop has
  taken the receiver.
- `watch.rs`: `Watch`, the network change detector's task and the trigger an
  embedder wakes it with (`Node::netmon_trigger`). The detector itself is
  `../netmon/`.
- `tests/`: unit tests of the parts, one file per source file. It has its own
  README.

The other channels of the receive loop are still held elsewhere: the decrypt
workers' channel by `Node`, the IPv6 adapter's link by `Supervisor`
(`../lifecycle/supervisor.rs`), and the encrypt workers' reports by the path
driver (`../handlers/path.rs`).

## Rules for this level

- `Runtime`'s own fields are visible inside `node`, so one method can borrow a
  part while it changes another. A part's fields are private to its file, and
  the rest of the node uses its methods.
- The parts log nothing. The daemon prints a log line's module and the
  documentation names some of them, so a line about a start or a stop stays in
  the module that makes it.
- The parts decide no order. When a channel is opened, taken or dropped is
  written where the start, the stop and the loop are. A step a part carries out
  has its mark inside the part.
- Tests check only some of that order. `../tests/order.rs` checks that both ends
  of the packet channel are gone before the IPv6 adapter is detached, and at
  which step of a stop the detector is aborted; `../tests/udp_iface.rs` checks
  that the presence channel is open before the transports are made; and
  `../tests/unit.rs` checks that the adapter's exit channel is open before its
  DNS responder starts. No test checks that a stop keeps the packet channel
  until the transports have stopped, that the exit channel is open before the
  task that reports the discovery children's exits is spawned, or that the
  detector is aborted before its receiver is dropped.
- A test reaches a part's state through a `#[cfg(test)]` method on it, never
  through a field made visible for the test.
- A new field, here or in a part, takes a line in
  `../settle/tests/census.rs` in the same change.
- New tests go in `tests/`; one that opens a socket goes in `../tests/`.
