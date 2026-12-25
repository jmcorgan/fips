# crates/fips/src/native

The native datagram API, experimental and off by default
(`node.native_api.enabled`). A local client connects to a Unix socket
(`node.native_api.socket_path`, resolved like the control socket to
`/run/fips/api.sock` for a root daemon, `/var/run/fips/api.sock` on
macOS and FreeBSD), sends line-delimited JSON commands, and gets back a
file descriptor in each successful reply: a flow's for `connect`, a
listener's for `listen`.
It then reads and writes datagrams on that descriptor directly, with no
framing, no IPv6 emulation and no TUN. A peer is addressed by its x-only
public key and a service by an FSP port. The module is `crate::native`,
declared `pub` in `../lib.rs`.

## Data flow

`NativeApi` (in `mod.rs`) is bound by the node's rx loop
(`../node/dataplane/rx_loop.rs`) when the API is enabled, and serves each
client connection as a task. A task parses a command with
`protocol::parse`, sends a `link::NativeMessage` to the rx loop, and waits
on the oneshot it carried; the rx loop answers it through
`../node/handlers/native.rs`, which calls `link::serve` against the
node's `registry::Registry`. The task then hands the descriptor back
with `fdpass::reply`. Datagrams a client writes on a flow leave the node
over FSP (`link::Outbound`); datagrams arriving on a held port reach
their flow or listener through `link::deliver` and `Registry::deliver`.
Only the rx loop ever holds the registry, so the receive path takes no
lock. The registry's flows and listeners are published to the control
socket's `show_native_flows` (`../control/`).

## Files

- `mod.rs`: the module doc (the contract below), and `NativeApi`, the
  socket, its accept loop and the per-connection task. Its inline test
  block holds the request-path harness the files in `tests/` borrow.
- `protocol.rs`: the command types (`connect`, `listen`, and the debug
  `inject`, `stats` and `arrive`, answered only when
  `node.native_api.debug_commands` is on), `parse`, the port range rules
  (`check_bindable`: 0 to 255 protocol, up to 1023 FIPS standard
  services, ephemeral from 49152) and the errno each error maps to. Pure:
  no I/O, no node state. It reuses the control socket's `Request` and
  `Response` envelope, so a request is a JSON object naming `command` and
  `params` once each, with an object `params` whose keys are unique at
  every depth, and other top-level members are ignored; each command's
  params struct also refuses a member it does not name.
- `registry.rs`: `Registry`, which ports are held and where an inbound
  datagram goes. Decisions over maps only; the caller passes time in, as
  an instant of the host's monotonic clock (`HostInstant`, which the node
  reads as `Node::route_now`), so a step of the system clock neither
  expires a pending flow nor holds one.
  One peer may hold at most a quarter of `max_flows` (`PEER_SHARE`), and
  a flow stays pending between its announcement and the listener task
  wiring it for at most `PENDING_DEADLINE_MS` (5 seconds).
- `link.rs`: `NativeMessage`, what a client task asks of the node, and
  `serve` and `deliver`, the free functions the node's handler calls.
- `seqpacket.rs`: the socket pair behind a flow and a listener, the
  daemon half driven through tokio's `AsyncFd`. `SOCK_SEQPACKET` on
  Linux; `SOCK_DGRAM` on macOS, which lacks `SOCK_SEQPACKET` for
  `AF_UNIX`, and on FreeBSD, whose `SOCK_SEQPACKET` neither keeps message
  boundaries nor delivers an empty message.
- `fdpass.rs`: replies, arrival messages and the `SCM_RIGHTS` hand-off,
  sending in the daemon and the blocking `recv` a client uses. The
  descriptor rides in the same `sendmsg` as the reply line.
- `dgram_probe.rs`: tests only. Measurements, per kernel, of what a
  connected `AF_UNIX` `SOCK_DGRAM` pair does at end of file and of what
  the kernel does to a socket held only in an in-flight message. A
  failure there is a measurement coming back negative, not a regression.
- `client/`: the blocking client library external programs link; its
  README describes it.
- `tests/`: unit tests kept outside their source files; its README names
  each and the rules for driving the serving loop.

`client/`, `fdpass.rs` and `seqpacket.rs` compile only on Linux, FreeBSD
and macOS. End-to-end coverage, with the client in a separate container,
is `testing/native-api/`, which also runs the two example programs built
on `client/` (`crates/fips/examples/native-echo.rs`, `crates/fips/examples/native-surface.rs`).

## Rules for this level

- **The RPC connection owns nothing.** A flow lives until its own
  descriptor reaches end of file or fails, and a listener until its own
  does, whichever process holds them. The connection keeps a copy of the
  descriptor in its last reply only until the client's next command or
  close.
- **A flow is ended once, by its reader task (`drain`).** Its writer
  (`feed`) drops a datagram the socket cannot take, too long or with no
  room, and goes on. On any other error it signals the reader, which sends
  what the client had already written and then releases the flow. A
  second release could take a newer flow on the same peer and ports.
- **A listener keeps its copy of a handed-over flow** until the client
  writes on it or closes the listener, because xnu's descriptor
  collector flushes a socket whose only reference is an unread message.
  The per-peer share bounds what this pinning costs.
- **The platform gate is an explicit list, not `cfg(unix)`.** Windows has
  no `SCM_RIGHTS` and cannot be supported. A new platform is added only
  after its socket behaviour is measured, so an unmeasured one fails to
  build rather than failing at `socketpair` on a running node.
- **The close rule is measured, not assumed.** Telling a close from an
  empty datagram depends on per-kernel poll semantics; `dgram_probe.rs`
  and the comments in `seqpacket.rs` record what was measured where.
  Change either only with a new measurement. On Linux a peer that closes
  with data unread is reported as one `ECONNRESET` ahead of the datagrams it
  had sent, so both halves read past it (`recv_queued`) before the rule
  applies.
- **Enabling the API is an operator decision.** Any process that can open
  the socket can send as this node and receive on a port it chooses; the
  socket binds through `../utils/sockbind.rs` with the FIPS access policy.
- **Replies are bounded.** A refusal can echo client text, so every
  reply stays under 2048 bytes on the wire (macOS's send low-water mark
  for a local stream socket); `tests/replies.rs` holds it.
- **The node address never reaches a client.** The 16-byte node address
  is a truncated hash that travels on the wire; this API hands a client
  only the key or its npub.
- New unit tests go in `tests/` (and `client/tests/` for the client);
  `mod.rs`, `registry.rs`, `protocol.rs`,
  `seqpacket.rs` and `fdpass.rs` still carry inline `mod tests` blocks.
