# crates/fips/src/transport/udp

The UDP transport: one socket per configured instance serves every peer,
and a link on it is the pair (transport id, remote address). The module is
`transport::udp`; the node builds one `UdpTransport` per `transports.udp`
entry in `create_transports` (`crates/fips/src/node/mod.rs`) and drives it through
`TransportHandle::Udp` in `../mod.rs`. Received datagrams go to the node as
`ReceivedPacket`s on the shared packet channel; sends come back through
`send_async`. The configuration type, `UdpConfig`, is in
`crates/fips/src/config/transport.rs`.

Parts of the node reach past the handle into this transport. Its
off-task send paths take a clone of the socket (`async_socket()`) and
resolve addresses through `resolve_for_off_task()`
(`crates/fips/src/node/mod.rs`, `crates/fips/src/node/handlers/session/send.rs`,
`crates/fips/src/node/dataplane/connected_udp.rs`); the node lifecycle hands a NAT
traversal socket to `adopt_socket_async` (`crates/fips/src/node/lifecycle/mod.rs`);
and the path intake reads `interface()` (`crates/fips/src/node/handlers/path_intake.rs`).

## Files

- `mod.rs`: `UdpTransport`. `start_async` binds the configured address
  (or `0.0.0.0:0` when `outbound_only` is set, ignoring `bind_addr`),
  optionally on `udp.interface`, and spawns the receive loop; an instance
  whose interface is missing comes up with no socket and its binder
  (`binder.rs`) binds one later.
  `adopt_socket_async` starts the transport on a socket another subsystem
  already bound, keeping that socket's NAT mapping. `send_async` asks
  `fips_core::transport::mtu::fits` whether the packet may go out for its
  size, and only then resolves the address and sends. A family
  mismatch (an IPv4 socket sending to an IPv6 address) is refused by
  `fips_core::transport::udp::reaches` rather than by the kernel's
  `EAFNOSUPPORT`.

  The receive loop reads batches of up to 32 datagrams where the platform
  allows (see `io/`), counts each and forwards in arrival order those that
  `admit` lets through: what each one is,
  `fips_core::transport::udp::classify::hear` says, and how long to wait after
  a failed read, its `Reads` (none after the first, then 100 ms up to 1 s).
  The default filter there discards the two reserved punch-packet prefixes
  (`fips_core::utils::punch`), and every instance the node creates or adopts
  uses it, with or without Nostr rendezvous. A `Classifier` (a plain `fn`, so
  the receive loop and every drain thread can copy it) registered with
  `set_classifier` decides in its place, and must discard those prefixes
  itself. `Classifier` and `DatagramClass` are re-exported here from
  `fips-core`.

  Hostname addresses go through the cache in `dns.rs`. `congestion()` reports
  the kernel drop counter. `accept_connections()` is false under
  `outbound_only`, otherwise the configured value; the node's handshake
  handler is the gate that consults it. `recv_task_finished` tells the node
  when nothing receives here any more: the receive loop has ended or its
  interface has gone, and the binder that would replace the socket, if there
  is one, has ended too. Its tests are `mod.rs`, `send.rs`, `recv.rs`,
  `classify.rs`, `log.rs` and `exit.rs` in `tests/`.
- `binding.rs`: `Binding`, the slot the instance's socket and receive
  loop live in, which every reader takes the socket from at the time it
  needs it, and `Opener`, the one routine that opens a socket (on the
  interface, if one is named), starts its receive loop and fills the slot,
  used by `start_async`, `adopt_socket_async` and the binder.
- `binder.rs` (Linux, macOS): the binder of an instance bound to an
  interface, one task from start to stop. It watches the interface (a
  link-event source where there is one, and a 1 s poll), binds when the
  interface appears, drops the socket when the interface goes, is
  replaced under the same name (a new index) or the receive loop ends,
  and binds again when the interface is there. It publishes each change on
  the node's presence channel (`set_presence_tx`), so node health reads
  `Degraded` while the instance has no socket, as for an Ethernet
  transport. A failed bind on a present interface is logged once and
  retried with `fips_core::transport::presence::bind_backoff`; a failed bind at start on a
  present interface still fails the start.
- `dns.rs`: hostname resolution off the caller's task. Every caller of
  the send and resolve paths runs on the node's receive loop, so a lookup
  runs in a spawned task and the caller that started it waits at most
  250 ms. A datagram for a name with no address yet is held and sent by the
  lookup task when the answer arrives; an expired address keeps serving while
  its refresh runs. When a name is looked up, how long its address is used and
  for how many names, what is held, and what is sent on or counted as lost are
  decided in `fips_core::transport::udp::names`. This file has the task, the
  lock, the wait, the sends with their counters and log lines, and the
  `Guard` that ends a lookup whose task dies. Under `cfg(test)` it exports
  `TestResolver` so tests can stand in for the system resolver.
- `stats.rs`: `UdpStats`, atomic send, receive, error, oversize and
  kernel-drop counters, read live by `show_transports` through
  `LiveStats` in `../mod.rs`. The connected sockets' drain threads count
  into the same instance.
- `io/`: the socket layer: the Unix and Windows backends, per-OS receive
  batching and drop counting, interface binding, and the per-peer
  connected-socket fast path. Its README describes it.
- `tests/`: the unit tests of the files at this level. Its README names
  each file.

## Rules for this level

- Every receive path applies the instance's classifier: the shared
  receive loop, and each connected socket's drain thread. A new receive
  path must too, or punch packets reach FMP as frames. A classifier set
  after start takes effect only at the next start or adopt.
- A reader takes the socket from `Binding` each time and keeps no copy
  past the send it makes, so a rebind is seen by the next send. An
  off-task sender that holds a clone across a rebind sends on the old
  socket, which fails once its interface is gone.
- Nothing on the send or resolve path may wait on DNS for longer than
  `names::COLD_WAIT`, because those paths run on the node's receive loop.
  A lookup that needs longer finishes in its own task.
- Name resolution prefers the socket's address family. A resolver on a
  DNS64 network puts a synthesized IPv6 answer first, which a wildcard
  IPv4 socket cannot send to.
- One lock hold covers a lookup's answer and the take of what it held, or a
  datagram could be held for a lookup that has ended.
- A transport dropped without `stop_async` aborts its receive task and
  closes its socket in `Drop`, and logs that it did.
- New unit tests go in `tests/`, not in a source file's inline block.
