# crates/fips-core/src/transport

The transport value types: the identifiers, address and statistics that
a transport and the protocol cores both name. Beside them, in modules of
their own, what the transports decide without a socket, so that each host's
transports decide it the same way. Nothing here sends or
receives; the transports themselves (UDP, TCP, Ethernet, BLE, Tor and
the rest) own sockets and devices and stay in fips-mesh.

The fips-mesh crate and its library users name these types by their paths
here, `fips_core::transport::...`; fips-mesh re-exports none of them but
`Lane`. The protocol cores in `proto/` import them from here too.

## Files

- `mod.rs`: declares the modules and re-exports the six public types of
  `types`, and nothing else.
- `ethernet/`: what a transport of raw Ethernet frames decides about them: their
  bytes, what a received one is, where one may be sent, which neighbours are
  kept, when to beacon and when to give up a socket that keeps failing. Hidden from the docs. Its README describes it.
- `framing.rs`: where a frame on a byte stream ends. `remaining` answers from
  the frame's first four bytes, or refuses them with a `FrameError`;
  `RECV_CEILING` is the largest frame a stream transport accepts. The size of
  each kind of frame is the wire module's (`proto::fmp::wire::frame_size`).
  TCP, Tor, Nym and BLE in fips-mesh read by it. Hidden from the docs.
- `mtu.rs`: `MTU_FLOOR`, the least MTU a transport may run with (256), and `fits`,
  whether a packet may go out on a transport for its size, or `TooLarge`. UDP, TCP,
  Tor, Nym and Ethernet in fips-mesh ask it at each send; BLE goes by the MTU of each
  link. Where a worker sends on the node's behalf without going through the UDP
  transport, the node compares for itself. Hidden from the docs.
- `types.rs`: `TransportId` (one transport instance), `LinkId` (one
  link), `LinkDirection` (who opened it), `TransportAddr` (an opaque
  address in the transport's own form), `LinkStats` (a link's
  counters) and `Lane` (which of a connection's send queues a frame joins).
  `TransportAddr::from_socket_addr` is here too.
  `LinkStats`'s `update_rtt` and `time_since_recv`, the hooks through
  which a driver maintains a link's statistics, are `pub` and
  `#[doc(hidden)]`, outside the semver promise.
- `presence/`: what a transport bound to an interface decides about it: when to
  look for it and bind it, how long to back off, when a binding is over, and what
  the node is told. Hidden from the docs. Its README describes it.
- `stream/`: what a transport that keeps a connection for each peer decides:
  connection keys, queue depths, inbound caps and deadlines, and the table of its
  connections. Hidden from the docs. Its README describes it.
- `udp/`: what a transport over UDP decides about its datagrams: what a received
  one is, how long to wait after a failed read, which address families a socket can
  send to, and, for a name, which of its addresses is taken, how long that one is
  used and what waits for a new one. Hidden from the docs. Its README describes it.
- `tests/`: the unit tests; its README describes it.

## Invariants

- **One direction.** A module here may use the rest of the crate. The rest of
  the crate names only the types `mod.rs` re-exports from `types`, never a
  module here: the protocol does not know how a transport works. A test in
  `../tests/scan.rs` reads the crate's sources and fails on any other path.
- **No I/O.** No sockets, no clocks, no log lines, no async code and no `cfg` on the
  system it is built for: what differs between two systems is told to it. A test in
  `../tests/scan.rs` reads the sources here and fails on any of them. A helper that
  needs the operating system, such as resolving a host name or reading a
  socket's local address, stays in fips-mesh's `transport` module.
- **`from_socket_addr` does not allocate for formatting.** It writes the
  socket address's `Display` form into a 64-byte stack buffer through
  `core::fmt::Write`, then copies those bytes into the address. The
  longest form, a scoped IPv6 address with a ten-digit scope and the
  largest port, is 58 bytes.
- **`TransportAddr` compares by value.** Equality and hashing use the
  bytes, not the shared allocation, so two addresses built separately
  from the same bytes are equal. Clones share one immutable allocation.
