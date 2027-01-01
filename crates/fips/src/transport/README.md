# crates/fips/src/transport

The transports: the code that owns sockets, devices and proxies and moves
FIPS frames between this node and a neighbor. A transport knows addresses
and bytes; it does not know sessions, routes or the handshake. The module
is `crate::transport`, declared `pub` in `../lib.rs`. The value types a
transport and the protocol cores both name (`TransportId`, `LinkId`,
`LinkDirection`, `TransportAddr`, `LinkStats`) live in
`crates/fips-core/src/transport/`, and callers name them by that path,
`fips_core::transport::...` (`fips::fips_core::transport::...` for a
library user without its own `fips-core` dependency).

The node (`../node/`) is the only owner of transports. `create_transports`
in `crates/fips/src/node/mod.rs` builds one per configured instance, each from its
section of `crates/fips/src/config/transport.rs`, wraps it in a `TransportHandle`, and
from then on starts, stops, sends, connects and reads statistics through
that handle. Received frames come back on one shared channel as
`ReceivedPacket`s, tagged with the transport id and remote address;
interface-bound transports also publish `TransportPresence` edges on a
second channel.

## The surface the node uses

- `TransportHandle`: an enum with one arm per transport (`Udp`, `Tcp`,
  `Tor`, `Nym`, `Ethernet` on Linux and macOS, `Ble` under
  `ble_available`, `Loopback` in tests), and the async methods the node
  calls: `start`, `stop`, `send`, `send_existing`,
  `send_lane`, `connect` and `connection_state`, `close_connection`,
  `discover`, `settle_link` (which of two connections at one address to
  keep once the handshake names the peer; only BLE acts on it),
  `mark_verified` and `clear_verified`, `congestion`,
  `transport_stats` and `live_stats`, and accessors for MTU, state,
  role, path kind, medium, local address, interface presence and whether
  the task that listens has ended. It is
  an enum rather than a trait object so that it can offer async methods,
  which the synchronous `Transport` trait cannot express. Each method
  matches every arm; adding a transport means adding its arm to each.
- `Transport`: a synchronous trait every transport also implements. The
  UDP, TCP, Tor, Nym, Ethernet and BLE transports all return
  `NotSupported` from its `start`, `stop` and `send`; the node uses the
  handle's async methods instead. `recv_task_finished` says whether the
  task that listens has ended by itself, and the node asks it once a tick.
  Its default, `None`, means nothing to watch: a kind that only dials keeps
  it, and one with a listener answers `None` while it has none. A missing
  task must never read as an ended one, or a healthy node that only dials
  is called faulted. Its doc lists the tasks it does not watch.
- `TransportError`: the error every transport returns. `is_transient()`
  is true only for `InterfaceUnavailable`, an interface that is absent or
  mid-rebind, whose state is worth keeping. `is_unreachable()` is true for
  `Unreachable` and for I/O errors of kind `NetworkUnreachable`,
  `HostUnreachable` or `NetworkDown`, which a link's path machine treats
  as an unreachable path. `NotConnected`, which TCP, Tor, Nym and BLE
  give for a send with no connection to the address, is not unreachable:
  the path machine takes it as a connection gone, and may ask for
  another.
- `Lane`, re-exported from `fips_core::transport`: which of a connection's
  send queues a frame joins. The node marks path messages (probes, acks,
  closes) `Path`; a queuing transport sends them before data. Transports
  that send at once ignore it.
- `TransportType`: static facts per kind (name, connection-oriented,
  reliable). `WIFI` and `SERIAL` are defined with no transport behind them.
- `LiveStats`: a transport's counters, shared by `Arc`, read at request
  time for `show_transports`.
- `resolve_socket_addr_for` and `resolve_socket_addrs`: name resolution
  for the IP transports, preferring an answer in the local socket's family
  because a DNS64 resolver sorts a synthesized IPv6 answer first.
- `udp_dial_addr`: the address a UDP socket reaches a remote at, `None` where
  it cannot send to that family. A dual-stack `[::]` socket reaches an IPv4
  remote at its IPv4-mapped address. The node chooses the instance for a
  numeric address with it.

## Files

- `mod.rs`: everything listed above, and the module declarations with their
  platform gates. It declares `conformance`, `error_tests`, `exit_tests` and
  the `test_dial` helpers from `tests/`, and still carries an inline
  `mod tests` block.
- `framing.rs`: `read_fmp_packet`, which recovers frame boundaries from a
  byte stream using the 4-byte FMP prefix (version and phase, flags,
  payload length), for TCP, Tor, Nym and BLE. It knows the four phases
  (established, msg1, msg2, msg3): msg1 has an exact size, msg2 and msg3
  a minimum. `RECV_CEILING` (`u16::MAX`) is the receive bound every stream
  transport uses. A first byte with another FMP version or an unknown
  phase is an error, not a frame; a TLS ClientHello's first byte, 0x16,
  reads as version 1 with the unknown phase 6.
  Where a frame ends and what is refused is decided by
  `fips_core::transport::framing`; the reader only reads what it says, and
  its `StreamError` is that rule's `FrameError` or an I/O error.
- `stream.rs`: `finished_connect` reads what a background connect's task came to,
  one that panicked included, for `pool.rs`. When a connection's writer and
  receive loops may touch the pool, and how a closed connection's writer ends, is
  held by the table of connections TCP, Tor and Nym use.
- `pool.rs`: `Pool`, what a stream transport holds beside its table of
  connections (`fips_core::transport::stream::table`), and the one lock around
  both, `Shared` being what it covers: the table; a `Connection` for each
  connection in it, which holds the two task handles, what wakes the writer, and
  the MTU; a `Dial` for each dial, its task, or its error if it failed and nobody
  has asked; and a `Draining` for each closed connection whose writer has not
  ended, with the task that waits for it. Its methods change the table and the
  handles together, and report the two counts of connections through `PoolCounts`
  after each change. A dial whose task ended without a report, by a panic or with
  its runtime, is found out when it is asked about or its address is dialled again,
  and has failed. `tidied` is the lock for whatever the node calls: it first closes
  what the dials opened that nobody has asked about in time. `takes_out` gives what
  each loop of a connection holds, which takes the connection out if the loop ends
  without having said why. `stop_writers` ends the writers of closed connections at
  a stop. It logs nothing, since a line's target names the transport it comes from:
  whoever calls is given what to log. TCP, Tor and Nym use it.
- `stats_common.rs`: `PoolCounters`, the inbound and outbound pool counts of TCP
  and Tor, which `pool.rs` sets.
- `sockbuf.rs` (Unix): `set_buffer`, socket buffer sizing that tries
  `SO_RCVBUFFORCE` / `SO_SNDBUFFORCE` first (past `net.core.rmem_max`,
  allowed with `CAP_NET_ADMIN`, which a node running its TUN device has)
  and falls back to the plain options, reporting what was granted. Used by
  the UDP sockets and the Ethernet packet socket.
- `presence.rs` (Linux, macOS): the presence state machine for a
  transport bound to an interface that can come and go (`Absent`,
  `Binding`, `Present`), the `AbsencePolicy` (`required` degrades node
  health; `optional` does not), bind backoff and the churn guard. Ethernet
  uses all of it; the UDP binder (`udp/binder.rs`) uses the bind backoff.
- `medium.rs` (Linux, macOS): whether an interface is wired or wireless,
  from `/sys/class/net/<interface>` on Linux or the `SIOCGIFMEDIA` media
  word on macOS, read when a transport binds and never on the send path.
  A link's path machine uses it to rank paths whose scores are within the
  switch margin. Anything the read cannot settle is `Unknown`.
- `watcher.rs` (Unix): `LinkWatcher`, which wakes its caller when the
  kernel reports a link change (netlink `RTNLGRP_LINK` on Linux and
  Android, a `PF_ROUTE` socket on macOS and FreeBSD); `groups::EGRESS_PATH`
  adds address and route events. Messages are not parsed: an event only
  says to re-ask. A watcher the kernel refuses never fires, so a caller
  that selects against a poll timer degrades to polling. Used by Ethernet,
  the UDP binder, and the node's network monitor and path handling.
- `loopback.rs` (tests only): `LoopbackTransport`, which delivers frames
  between nodes in one process through a shared registry and unbounded
  channels, so multi-node tests do not lose handshake packets to kernel
  UDP buffers under load. Unbounded on purpose: the test harness drains
  only after firing a whole handshake burst. `inject_anonymous` queues a
  beacon that names no key for the next `discover`. A test can have its sends
  fail, all of them as over a link that is down, or all but one in a few as into
  a send queue that is full.
- `udp/`, `tcp/`, `ethernet/`, `ble/`, `tor/`, `nym/`: one directory per
  transport, each with a README.
- `socks5/`: the dialer and the loops Tor and Nym share. Not a transport
  itself.
- `tests/`: unit tests for the files at this level and the conformance
  suite every connection-oriented transport is run against. Its README
  names each file.

## Rules for this level

- A transport never awaits the wire on a caller's task. The node calls
  `send` from its receive loop's handlers, so a queuing transport only
  enqueues and fails when the queue is full, and the UDP transport bounds
  any DNS wait. One stuck peer must not stall the node.
- A stream transport's receive bound is `framing::RECV_CEILING`, not the
  local `mtu`: nothing tells a sender its peer's `mtu`.
- A per-connection loop takes out only its own connection, by its id, through
  `Pool`, so a loop that outlives its connection cannot remove a newer one at the
  same key.
- `Pool`'s lock is an ordinary one, which blocks the thread. It is never held
  across an `.await`. The tasks of a connection and of a dial are started under it,
  so what is moved into them must not take it when dropped: a runtime that is
  shutting down drops a new task at once, on the same thread.
- `watcher`, `presence`, `medium`, `sockbuf`, `framing`, `pool` and `stream` are
  at most `pub(crate)`: mechanisms the crate's own transports share, not surface an
  embedder builds against.
- A rule every connection-oriented transport must keep is written once in
  `tests/conformance/`, which fails to build when a transport kind has no
  entry there. A transport's own tests live in its directory's `tests/`.
- New unit tests for this level go in `tests/`, not in the inline block in
  `mod.rs`.
