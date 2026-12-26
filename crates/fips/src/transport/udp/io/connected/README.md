# crates/fips/src/transport/udp/io/connected

The per-peer connected-UDP fast path. Once a peer is established on a UDP
transport, the node can give that peer its own UDP socket, bound to the
same local address and port as the transport's listen socket and
`connect()`-ed to the peer's address. The kernel then delivers the peer's
datagrams to that socket rather than the wildcard one (the most specific
match wins under `SO_REUSEPORT`), and sends on it need no destination
address and no per-packet route lookup.

The module is `transport::udp::io::connected`, declared from `../mod.rs`
only on Linux and macOS, because the code is raw `libc` calls and Darwin
socket options. Its three types are re-exported by `io` and again by
`transport::udp`, and that is how the rest of the crate names them. The
node owns the decision to open one: `crates/fips/src/node/dataplane/connected_udp.rs`
opens the socket and starts its drain, `crates/fips/src/peer/udp_slot.rs` holds both
in the slot each path of a peer carries, and `crates/fips/src/node/netmon/` reads the
socket's pinned source address to tell when its route has gone stale.

## Files

- `mod.rs`: the module doc and the three re-exports, `open_connected_fd`,
  `ConnectedPeerSocket` and `PeerRecvDrain`. The three pieces only work
  together: a socket built without a drain would hold the peer's inbound
  datagrams where nothing reads them.
- `fd.rs`: `open_connected_fd`, the syscall sequence that builds the
  descriptor. It refuses a local and peer address of different families,
  creates the socket, sets `SO_REUSEADDR` and `SO_REUSEPORT`, applies the
  platform's tuning and buffer sizes best-effort, binds it to the
  configured interface when `udp.interface` names one, binds the listen
  socket's address, and connects to the peer. The four points where Linux
  and macOS differ (socket type flags, the follow-up fd-flag call, the
  service-type hint and the buffer strategy) come from `../linux.rs` or
  `../macos.rs` through a module aliased `sys`, the same seam `../unix.rs`
  uses. The descriptor is held in an `OwnedFd` from the moment it exists,
  so any failure part-way closes it. Its inline tests are Linux only.
- `socket.rs`: `ConnectedPeerSocket`, the owning handle. It closes the
  descriptor on drop and records, once at construction, the source address
  the kernel pinned at `connect()` time (`pinned_source`, read back with
  `getsockname`). That address never changes for the life of the socket,
  which is why the node compares it against the routing table's current
  choice; an unspecified or unreadable source is `None` and means "draw no
  conclusion". `watch` returns a handle that does not keep the socket open
  and tells when its descriptor is closed.
- `drain.rs`: `PeerRecvDrain`, one OS thread per connected socket. The
  thread blocks in `poll(2)` on the socket and on the read end of a
  self-pipe, reads up to 32 datagrams per call (`recvmmsg` on Linux,
  `recvmsg_x` on macOS through `../macos.rs`), counts each in the
  transport's `UdpStats`, drops what the transport's classifier marks
  `Discard` (punch probes and acks), and sends the rest as
  `ReceivedPacket`s into the same `packet_tx` channel the listen socket
  feeds. It exits on a stop signal, a hang-up, an invalid descriptor, a
  receive error other than `WouldBlock`, or a closed channel.

## Rules for this level

- Every connected socket needs a running drain. The kernel routes the
  peer's datagrams to it, so an undrained socket fills its receive buffer
  and the kernel drops the rest without a sign.
- The listen socket must carry the reuse flags, or the connected socket's
  bind to the same port fails with `EADDRINUSE`. `../unix.rs` sets them on
  the listen socket after its own bind, and on an adopted socket when it
  is adopted; see the comments there for why the order matters.
- `PeerRecvDrain`'s drop sets the stop flag, writes one byte to the
  self-pipe and detaches the thread; it must not join it. The thread's
  `blocking_send` can wait on the runtime thread that is running the drop,
  so a join there deadlocks the daemon. The comment in `Drop` explains the
  cycle.
- The drain thread holds an `Arc` of the socket, so the descriptor stays
  open until both the thread and the owner have let go of it. Whoever needs
  the port free after clearing a socket waits on its `watch`, as a stopping
  node does; the listen socket cannot bind while one is open. The node keeps
  the `watch` from when it opens the socket, since the peer may be removed
  before the socket closes.
- A socket bound to a named interface must be bound before it connects, or
  its traffic can leave by another interface while the node believes the
  path uses the named one.
- The tests for these files are inline `mod tests` blocks that predate the
  rule that tests live in a `tests/` directory. That directory's README,
  in `../tests/`, names it as the home for these files' tests once their
  blocks move; this level has no `tests/` of its own.
