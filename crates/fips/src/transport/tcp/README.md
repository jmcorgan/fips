# crates/fips/src/transport/tcp

The TCP transport. It carries FIPS datagrams over TCP, for networks that
pass TCP (port 443, say) and block UDP. Unlike UDP, each peer has its own
`TcpStream`: the transport keeps a pool of connections, an optional
listener for inbound ones, and a writer task and a receive task for each
connection. Frames go on the stream as they are, with no framing of their
own; the receiver recovers boundaries from the 4-byte FMP prefix through
`../framing.rs`. Head-of-line blocking adds latency jitter, which the
node's link measurement sees and its parent selection prices.

The module is `transport::tcp`. The node builds one `TcpTransport` per
`transports.tcp` entry in `create_transports` (`crates/fips/src/node/mod.rs`), giving
it the node-wide `node.limits.max_connections` and an inbound idle
deadline derived from its link-liveness timers, and drives it through
`TransportHandle::Tcp` in `../mod.rs`. `TcpConfig` is in
`crates/fips/src/config/transport.rs`. The Tor transport (`../tor/`) accepts in the
same way.

What it decides is in `fips_core::transport::stream`
(`crates/fips-core/src/transport/stream/`), with no socket, task or clock: the
limits and names it works by, connection keys, queue depths, which cap applies, the
deadlines and what counts as one source; and in its `table`, which Tor and Nym use
too, which connections there are, who may join, which one an address stands for, how
long each may stay silent, how long one that nobody asks for is kept and which frame
each writes next. The table, the tasks of its connections and the lock around both
are in the pool (`../pool.rs`). The code here asks and acts.

## Files

- `mod.rs`: `TcpTransport`, what the node calls.
  - Lifecycle: `start_async` binds the listener when `bind_addr` is
    configured and spawns the accept loop; `stop_async` aborts it, tears
    down every pooled connection and stops the writers of connections closed
    earlier that have not ended. `recv_task_finished` tells the node when the
    accept loop has ended by itself.
  - Sending: `send_lane` uses a pooled connection, fails at once with
    `NotConnected` when there is none, and only queues the frame for the
    connection's writer:
    the table finds the connection and takes the frame in or refuses it in one
    call, and says whether the writer has to be woken.
    `send_existing` is the same in the data queue, and `send_async` is
    another name for it.
  - Connecting: `connect_async` is the one way this end opens a connection.
    It asks the table whether a dial may start and starts its task, which
    reports what it came to. A connection it opened joins the pool there and
    then. `connection_state_sync` tells how the dial stands.
  - `pool()` is the way to the pool for all of these. It first closes what the
    dials opened that nobody has asked about in time.
  - Closing: `close_connection_async` takes the connection out of the pool,
    stops its receive loop and wakes its writer, which writes what is queued
    and ends. A task of its own waits for that writer.
  - `stuck_writer` (test only) pools a connection whose writer never
    finishes, for the conformance suite's stop rule.
  - `has_connection` (test only) reports whether the pool holds a
    connection to an address; the conformance rules and the settlement audit
    read the pool through it.
  - It declares every test module in `tests/`. `mss_tests` and `again_tests`
    are Linux only and `accept_tests` is Unix only.
- `backend/`: the socket code: the accept loop, dialling, the settings of a
  socket, and the writer and the receive loop of each connection. Its README
  describes it.
- `stats.rs`: `TcpStats`, the send, receive, connect, accept, reject,
  per-source reject, timeout and refusal counters, plus `PoolCounters`
  (from `../stats_common.rs`) for the inbound and outbound pool counts, which
  `../pool.rs` alone sets, and the snapshot `show_transports` reports.
- `tests/`: the transport's unit tests, one file for each subject: starting,
  inbound limits, connecting, sending, receiving, closing, and a few special
  cases. Its README names each file.

## Inbound limits

An accepted socket takes a pool slot before any byte is read, so the
accept loop and the receive loop bound what a remote can hold:

- **Inbound cap.** The per-transport `max_inbound_connections` if set,
  else the node's `node.limits.max_connections`, else 256. It counts only
  inbound entries. It is a raw-accept ceiling; the node-wide peer budget
  is still enforced at the handshake.
- **Per-source cap.** `max_inbound_per_source`, default 8, counted from
  the table itself, where a source is an IPv4 address (an IPv4-mapped IPv6
  address counts as its IPv4 form) or an IPv6 /64.
- **First-frame deadline.** `INBOUND_FIRST_FRAME_TIMEOUT`, 30 s from
  accept to the first complete frame, matching the node's handshake
  timeout. It is not a configuration key; tests override it.
- **Idle deadline.** `INBOUND_IDLE_TIMEOUT`, 64 s per later complete
  frame, replaced by the node with the bound derived from its liveness
  timers where that is longer. A connection carrying a live link receives at
  least a heartbeat per interval, so the idle deadline never drops it.

Each deadline covers a whole frame, not a byte, so a remote that drips a
frame slower than the deadline is dropped. It runs from when the node has taken
the frame before, so a slow node closes nobody. Outbound connections have no
read deadline.

## Connections nobody asks for

A connection this end dialled is in the pool from the moment it opens, though the
caller may have given it up meanwhile: the node closes nothing for a dial it gives
up. So what a dial came to, a connection or a failure, is dropped if nobody asks
with `connection_state_sync`, or sends on it, for the connect timeout or 30 s,
whichever is longer. There is no timer for that: the next call to the transport
does it, about whatever address. `has_connection` only looks, and does not count
as asking. A connection the far end has closed before anyone asked is told as a
failed connect.

## Rules for this level

- A send only queues. The callers are the node's receive-loop tick
  handlers, and `write_all` blocks once a peer stops draining; the writer
  task owns the write half so nothing else can block on it. A full queue
  fails the send.
- The writer takes a waiting path message before queued data, and frames
  are written whole: a partial write followed by an error takes the
  connection down, so the peer never sees a frame it cannot resynchronise
  from.
- A writer is woken only if the table told it to wait, and `Notify` keeps a
  wake-up that comes before the wait has begun. So whoever is told by `send` to
  wake a writer has to do it, and a close always does.
- A loop takes its connection out of the pool by its id, so one that outlives
  its connection never takes out a newer one at the same address. A failed
  write also aborts the receive task, and a receive loop that takes its own
  connection out stops that one's writer. However a loop ends, its connection
  does not stay in the pool without it.
- The pool's lock is never held across an `.await`: the node's receive loop would
  no longer be `Send`, and does not build. The README one level up has the other
  rule about it.
- The accept loop is the only one to enter inbound connections, which is why
  the counts can only fall between its question and the join.
- A receive loop takes the pool's lock before anything else. It is started
  under that lock, so it can neither read from its connection nor end before
  the connection has joined.
- Receives are bounded by `framing::RECV_CEILING`, never by the local
  `mtu` or the MSS. The rules every connection-oriented transport keeps
  are tested once for all of them in `../tests/conformance/`.
- New unit tests go in the file of their subject in `tests/`.
