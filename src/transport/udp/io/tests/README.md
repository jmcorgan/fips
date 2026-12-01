# `src/transport/udp/io/tests/`

Unit tests for files in `src/transport/udp/io/` that keep their tests
outside the source file. Each file here is a child module of the source
file it tests, declared from that file as `#[cfg(test)] #[path =
"tests/<file>.rs"] mod <name>;`, so it can reach the source file's private
items. The source files' older inline `mod tests` blocks stay where they
are.

- `unix.rs` tests `../unix.rs` as module `truncation_tests`: the
  single-datagram `UdpRawSocket::recv_from`, the receive path on Unix
  targets without batching (FreeBSD, Android), reports a datagram longer
  than its buffer as truncated, and one that fills the buffer exactly as
  whole. The receive loop drops a truncated datagram rather than hand FMP
  a cut-short frame. Runs on every Unix target, without root, on IPv4
  loopback.
- `spill.rs` tests `../spill.rs` as module `tests`: a datagram longer
  than its receive buffer reaches the one-byte spill iovec behind it and
  is reported as truncated from the byte count alone, without
  `MSG_TRUNC`, and one that fills its buffer exactly is reported whole.
  The pure split runs everywhere; the socket tests use plain `recvmsg` on
  any Unix target, and on macOS the `darwin` submodule drives
  `recvmsg_x_drain` and `recv_batch` through the real `recvmsg_x`, whose
  `msghdr_x.msg_flags` never carries `MSG_TRUNC`.
