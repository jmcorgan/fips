# crates/fips-core/src/transport/stream

The limits and names that a transport over byte streams works by: one that
keeps a connection for each peer, with a writer and a reader of its own. TCP
in fips-mesh uses all of it, Tor and Nym the queue depths and the deadlines.
The sockets, the tasks and the timers are the host's; it asks here how many,
how long and which, so each host answers alike.

Hidden from the docs, and outside the crate's semver promise.

## Files

- `mod.rs`: how many frames may wait for a connection's writer before one is
  refused, `SEND_QUEUE_DEPTH` (64) of data and `PATH_QUEUE_DEPTH` (8) of path
  messages; `WRITER_DRAIN_TIMEOUT` (5 s), how long the writer of a closed
  connection may go on with what was queued; and `is_msg2`, by which a close
  line tells whether this end answered a handshake.
- `conn.rs`: `PoolKey`, what names a connection: the remote address and, for
  one that was accepted, the local address its host names it by. And `Direction`,
  which end opened it, which the key tells.
- `inbound.rs`: what an accepted connection may hold. `max_inbound` is the cap
  that applies; `source_of` says what counts as one source. `InboundDeadline`
  is how long a read may wait, with `INBOUND_FIRST_FRAME_TIMEOUT` (30 s) until
  the first frame and `INBOUND_IDLE_TIMEOUT` (64 s) after it, its default,
  unless the host gives it others.
- `tests/`: the unit tests; its README describes it.

## Invariants

- **A connection is limited before it has said anything.** Every inbound
  limit applies from accept, since the remote is a stranger until a handshake.
- **No outbound connection has a deadline here**, and none counts against an
  inbound limit.
- The mutation switches `FirstFrameAtHalf` and `FirstFrameDeadlineIgnored` sit
  in `InboundDeadline::for_read`.
