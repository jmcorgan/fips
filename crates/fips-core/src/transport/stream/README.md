# crates/fips-core/src/transport/stream

What a transport over byte streams decides: one that keeps a connection for
each peer, with a writer and a reader of its own. The limits and names it works
by, and the table of its connections. TCP, Tor and Nym in fips-mesh use all of
it, Nym with nobody let in, since it only dials. The sockets, the tasks and the
timers are the host's; it asks here how many, how long and which, so each host
answers alike.

Hidden from the docs, and outside the crate's semver promise.

## Files

- `mod.rs`: how many frames may wait for a connection's writer before one is
  refused, `SEND_QUEUE_DEPTH` (64) of data and `PATH_QUEUE_DEPTH` (8) of path
  messages; `WRITER_DRAIN_TIMEOUT` (5 s), how long the writer of a closed
  connection may go on with what was queued; `unasked_timeout`, how long what a
  dial came to is kept while nobody asks; and `is_msg2`, by which a close
  line tells whether this end answered a handshake.
- `conn.rs`: `PoolKey`, what names a connection: the remote address and, for
  one that was accepted, the local address its host names it by. And `Direction`,
  which end opened it, which the key tells.
- `inbound.rs`: what an accepted connection may hold. `max_inbound` is the cap
  that applies; `source_of` says what counts as one source. `InboundDeadline`
  is how long a read may wait, with `INBOUND_FIRST_FRAME_TIMEOUT` (30 s) until
  the first frame and `INBOUND_IDLE_TIMEOUT` (64 s) after it, its default,
  unless the host gives it others.
- `table.rs`: `Table`, the rules about the connections of one transport. It is
  handed the time, and keeps no handle: a connection is a `ConnId` to it, which
  no other ever has, and what that stands for is the host's to know.
  - Joining: `may_accept` applies the inbound cap and then the per-source cap, if
    the host set one: behind a proxy of its own, where every connection comes from
    one address, it sets none;
    `next_id` gives a connection its id; `joined` enters it and names the one it
    replaced; `find` picks the connection an address stands for, the outbound one
    or else the newest inbound one.
  - Reading: `first_read` says how long an accepted connection may take over its
    first frame, `frame` counts one that came and says the same for the next, and
    `expired` ends a connection that missed its time.
  - Writing: `send` queues a frame for the connection an address stands for, or
    refuses it with `Unsent`; `next_frame` gives the writer the next one, or tells
    it to wait or to stop. An `Outbox` in each entry holds the frames: a data
    queue and a path-message queue, which goes first. A frame leaves its place
    when the writer takes it.
  - Leaving: `expired`, `begin_close`, `ended` and `drain` take connections out,
    and each gives the connection's `Closed` record, with its `End` and whether a
    msg2 was sent on it, once. A connection this node closes is a closing one from
    `begin_close`, which says how long its writer may go on with its queues, until
    `drained` or a stop. It holds no place, no address stands for it, and it is in
    no count.
  - Dials: one is in the table from `dialling` until `dialled` or `failed`
    reports its end; `may_dial` refuses another to an address that has a dial or
    a connection. What it opened joins at once.
  - Results nobody has asked about: a connection a dial opened, or why there is
    none, or how it ended if that was before anyone asked. `ask` and the first
    `send` on a connection take note that it is wanted, and `ask` tells a failure
    once. `overdue` takes out what has waited for all of `Limits::unasked`; the
    host calls it whenever it is called itself. `wanted` starts that time again
    for someone who would have dialled.
- `tests/`: the unit tests; its README describes it.

## Invariants

- **A connection is limited before it has said anything.** Every inbound
  limit applies from accept, since the remote is a stranger until a handshake.
- **No outbound connection that anyone uses has a deadline here**, and none counts
  against an inbound limit. One that nobody has asked about is dropped, since the
  one who wanted it may be gone.
- **The counts are counted from the table's entries**, never kept beside them.
- **Two connections may share a remote address.** A listener on every address can
  accept the same peer `ip:port` on two local ones, and they must not displace
  each other, so the key of an accepted one has the local address too. The key of
  an outbound one has none, since there is at most one for each peer.
- **A late report changes nothing.** Whoever reports the end of a connection that
  has left, or of a dial that has, is told so by the answer.
- **A frame that `send` took in is written unless its connection ends first**, and
  its caller wakes the writer `send` names, or the writer sleeps over the frame.
- The mutation switches `FirstFrameAtHalf` and `FirstFrameDeadlineIgnored` sit
  in `InboundDeadline::for_read`, and `SecondDialStarts` in `Table::may_dial`.
- `Table`'s `keys`, `total`, `unasked`, `room` and `closing` are compiled for tests only,
  here and in fips-mesh.
