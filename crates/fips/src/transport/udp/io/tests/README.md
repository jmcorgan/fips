# UDP socket I/O tests

Unit tests for files in `crates/fips/src/transport/udp/io/`. Each file here but
`mod.rs` and `sockaddr.rs` is the test module of the source file of the same name
one level up, declared from that file as
`#[cfg(test)] #[path = "tests/<file>.rs"] mod tests;`, so it stays a child module
of its source file and can reach that file's private items.

- `mod.rs`: tests for `mod.rs`, declared from it as `mod tests;`. What both
  socket types do on every platform: bind, buffer sizes, IPv6 only, a send
  and a receive. A second bind of a port that is held fails (Unix), an
  adopted socket carries both reuse flags (Linux), and a port-unreachable
  answer is no receive error (Windows). Two runs by hand, both `#[ignore]`d:
  the measurement of duplicate ephemeral ports (Linux) and the comparison of
  single and batched receive (Linux, macOS).

- `bind_device.rs`: tests for `bind_device.rs`, binding a UDP instance's
  listen socket and its per-peer connected sockets to one interface
  (`udp.interface`), and refusing a name with a NUL in it for both. On Linux
  they read the binding back from the kernel with `SO_BINDTODEVICE`; they
  need the `lo` interface and kernel 5.7 or later (or `CAP_NET_RAW` on an
  older kernel).

- `sockaddr.rs`: tests for `unix.rs`, declared from it as
  `#[cfg(test)] #[path = "tests/sockaddr.rs"] mod tests;`: what
  `sockaddr_to_socket_addr` makes of the address the kernel fills in, with
  the scope of a link-local one kept and an unknown family refused.

- `unix.rs`: tests for `unix.rs`, declared from it as
  `#[cfg(test)] #[path = "tests/unix.rs"] mod truncation_tests;`: the
  single-datagram `UdpRawSocket::recv_from`, the receive path on Unix
  targets without batching (FreeBSD, Android), reports a datagram longer
  than its buffer as truncated, and one that fills the buffer exactly as
  whole. The receive loop drops a truncated datagram rather than hand FMP
  a cut-short frame. Runs on every Unix target, without root, on IPv4
  loopback.

- `spill.rs`: tests for `spill.rs`: a datagram longer than its receive
  buffer reaches the one-byte spill iovec behind it and is reported as
  truncated from the byte count alone, without `MSG_TRUNC`, and one that
  fills its buffer exactly is reported whole. The pure split runs
  everywhere; the socket tests use plain `recvmsg` on any Unix target,
  and on macOS the `darwin` submodule drives `recvmsg_x_drain` and
  `recv_batch` through the real `recvmsg_x`, whose `msghdr_x.msg_flags`
  never carries `MSG_TRUNC`.

`macos_sockopts.rs` and the files under `connected/` still carry inline
`mod tests` blocks. Those blocks predate the rule that unit tests live in
this directory; a test written for one of those files once its block has
moved belongs here.
