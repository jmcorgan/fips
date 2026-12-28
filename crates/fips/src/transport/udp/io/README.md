# crates/fips/src/transport/udp/io

The UDP socket layer under the UDP transport: opening, binding, adopting
and tuning a UDP socket, and the synchronous, async and batched send and
receive calls the transport's receive loop and send path use. The module
is `transport::udp::io`, declared `pub(crate)` from `../mod.rs`. Its public
surface is two types, `UdpRawSocket` (a configured, bound socket) and
`AsyncUdpSocket` (the same socket wrapped for tokio), supplied by whichever
backend the target compiles. Nothing here knows about peers, links or FMP;
`../mod.rs` owns the transport, its receive loop, its DNS cache and the
datagram classifier.

## Backends and the `sys` seam

There are two backends with the same type names and no shared code:

- Unix (`unix.rs`), for every Unix target. It holds the socket lifecycle,
  the synchronous calls and the `AsyncFd` wrapper, and defers the three
  places where operating systems differ to a module it imports as `sys`:
  enabling the kernel's receive-drop counter, sizing and parsing the
  ancillary control buffer, and batched receive. `sys` is `linux.rs` on
  Linux, `macos.rs` on macOS and `unix_other.rs` on any other Unix
  (FreeBSD, and Android, which Rust calls `android` rather than `linux`).
- Windows (`windows.rs`), over `socket2` for setup and
  `tokio::net::UdpSocket` for I/O. It has no descriptor, no drop counter
  and no batching.

What each target gets, read from the files:

| Target | Drop counter | Batched receive | Connected fast path |
| --- | --- | --- | --- |
| Linux | `SO_RXQ_OVFL` | `recvmmsg`, 32 per call | yes |
| macOS | none, always 0 | `recvmsg_x`, 32 per call | yes |
| FreeBSD, Android | none | none | no |
| Windows | none | none | no |

## Files

- `mod.rs`: declares each backend under its `cfg` gate and re-exports the
  two socket types, `bound_interface` (Linux tests only), the connected
  fast path's three types, `recvmsg_x_drain` on macOS for the connected
  drain, and `ignore_port_unreachable` on Windows. It also carries an
  inline `mod tests` block.
- `unix.rs`: `UdpRawSocket` (`open`, `open_on_interface`, `adopt`,
  `send_to`, `recv_from`, `recv_batch`, `into_async`) and
  `AsyncUdpSocket`, plus `sockaddr_to_socket_addr`, which the connected
  socket also uses. `AsyncUdpSocket::watch` returns a handle that does not
  keep the socket open and tells when its descriptor is closed; a stopping
  node waits on it, since a queued send may hold a clone. Buffer sizes go
  through `crate::transport::sockbuf`, which forces past the kernel ceiling
  where the process may.
  `BATCH_SIZE` is 32 on Linux and macOS. It carries an inline `mod tests`
  block.
- `linux.rs`: the Linux `sys`: `SO_RXQ_OVFL` and its control message,
  `recvmmsg` batching, and the Linux half of the connected socket's
  construction (`SOCK_NONBLOCK | SOCK_CLOEXEC` in `socket(2)`, forced
  buffer sizes).
- `macos.rs`: the Darwin `sys`: the `recvmsg_x` foreign declaration and
  batching (also exported as `recvmsg_x_drain`), no drop counter, and the
  Darwin half of the connected socket's construction (`fcntl` for the fd
  flags Darwin's `socket(2)` does not take, plain buffer sizes, the
  service-type hint).
- `macos_sockopts.rs`: `apply_udp_socket_tuning`, which sets Darwin's
  `SO_NET_SERVICE_TYPE` on a connected peer socket. The full
  `NET_SERVICE_TYPE_*` table is kept for reference although one value is
  used.
- `spill.rs` (macOS, and every Unix test build): `spill_iovecs` and
  `split_received`. Darwin's `recvmsg_x` reports no `MSG_TRUNC` per
  datagram, so `macos.rs` follows each receive buffer with a one-byte
  spill iovec, and a datagram that reached it was cut to fit. Its tests
  come from `tests/`.
- `unix_other.rs`: the `sys` for other Unix targets: a 64-byte control
  buffer, no drop counter, and nothing else. The batched receive and the
  connected fast path are compiled out there.
- `windows.rs`: the Windows backend. `ignore_port_unreachable` turns off
  `SIO_UDP_CONNRESET`, so an ICMP port-unreachable for one peer does not
  surface as a receive error on the socket every peer shares; the Nostr
  traversal socket (`crates/fips/src/nostr/sockets.rs`) calls it before the transport
  adopts that socket.
- `bind_device.rs`: `bind_to_interface`, the one way both the listen
  socket and the connected sockets are tied to `udp.interface`. Linux uses
  `SO_BINDTODEVICE`, which binds both directions; macOS uses
  `IP_BOUND_IF` or `IPV6_BOUND_IF`, which binds egress only; elsewhere
  naming an interface is an error rather than a silent no-op. A name with a
  NUL in it is refused, since the kernel would read only what is before it.
- `connected/`: the per-peer connected-socket fast path (descriptor
  construction, owning handle, drain thread), Linux and macOS only. Its
  README describes it.
- `tests/`: the unit tests kept out of the source files, today
  `bind_device.rs`'s, `spill.rs`'s and `unix.rs`'s truncation tests. Its
  README names each file.

## Rules for this level

- The listen socket sets `SO_REUSEADDR` and `SO_REUSEPORT` after its own
  bind, never before. Set before, they would let a second daemon share a
  configured port, or give an `outbound_only` socket a duplicate
  ephemeral port; set after, they only let a connected peer socket join
  the port, which is all the fast path needs. An adopted socket arrives
  bound and gets the flags at adoption. The comments in `unix.rs` give the
  reasoning, and the inline tests in `mod.rs` hold both behaviours.
- Code that differs per Unix operating system goes behind the `sys` seam
  in all three of `linux.rs`, `macos.rs` and `unix_other.rs`, not as a
  `cfg` branch inside `unix.rs`.
- Module names in the module docs are written plainly rather than as
  intra-doc links, because each is gated out on some target and no single
  build can resolve them all.
- On macOS an interface binding does not restrict inbound traffic, so an
  interface-bound transport there cannot learn of a path's loss from
  presence; the node relies on send errors and echo timeouts.
