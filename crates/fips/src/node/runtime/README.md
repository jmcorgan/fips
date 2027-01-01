# crates/fips/src/node/runtime

The plumbing a node runs on, held apart from its protocol state. The module is
`node::runtime`, private to `../mod.rs`, whose `Node` holds one `Runtime` in
its `runtime` field. It holds the node's transports. The start in
`../lifecycle/` fills it. A stop takes the transports out, and then the watched
UDP sockets, to wait on them.

## Files

- `mod.rs`: `Runtime`, the struct of the parts.
- `adopted.rs`: `Adopted`, a field of `Transports`: which transports were
  adopted from a NAT traversal, the peer and address each was adopted for, and
  since when nothing has been on it. From the peer and address it judges what a
  datagram of an unknown version is evidence of (`MismatchEvidence`): it counts
  against the peer only from the traversed address and before any link to that
  peer. The Nostr poll notes such a link, and only while the engine runs. The
  tick (`../handlers/timeout.rs`) drops a transport that has had nothing on it
  for the link-dead timeout. A stop leaves the record as it is.
- `transports.rs`: `Transports`, the node's transports by id, with four things
  kept beside them: the allocator of the ids; the record of adopted transports
  (`adopted.rs`); the last sample of each one's kernel drops, which the tick
  takes and forwarding reads to mark congestion; and a watch on each UDP socket
  that can hold a listen port past its transport's stop. A stop takes the
  transports out one by one and then waits on the watched sockets, so the next
  start of the same node can bind the same port. Taking a transport out leaves
  both its drop sample and the record of its adoption. The cleanup of an
  adopted transport drops the record, then the sample, then the transport; a
  failed adoption drops the record first, the transport after every path on it,
  and leaves the sample. `../tests/bootstrap.rs` checks what a stop and a failed
  adoption leave, and when a link is noted. `../dataplane/connected_udp.rs`
  waits, and `../dataplane/forwarding.rs` counts and logs a drop first seen.
- `tests/`: unit tests of the parts, one file per source file. It has its own
  README.

## Rules for this level

- `Runtime`'s own fields are visible inside `node`, so one method can borrow a
  part while it changes another. A part's fields are private to its file, and
  the rest of the node uses its methods.
- The parts log nothing. The daemon prints a log line's module and the
  documentation names some of them, so a line about a start or a stop stays in
  the module that makes it.
- Every frame sent or received looks its transport up here. The lookup takes
  `&self` and returns a reference.
- A node dropped without a stop drops its supervisor, with the workers and the
  IPv6 adapter's handles, first, then this runtime, then the packet receiver.
  A listen socket its receive task still holds is released later, when the
  async runtime drops that task.
- The parts decide no order. When a transport is put in or taken out is written
  where the start and the stop are.
- No test checks the order in which the cleanup of an adopted transport drops
  what is kept of it, while `../tests/order.rs` checks that of a failed
  adoption.
- A test reaches a part's state through a `#[cfg(test)]` method on it, never
  through a field made visible for the test.
- A new field, here or in a part, takes a line in
  `../settle/tests/census.rs` in the same change.
- New tests go in `tests/`; one that opens a socket goes in `../tests/`.
