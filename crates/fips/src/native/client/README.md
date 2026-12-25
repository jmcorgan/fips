# crates/fips/src/native/client

The blocking client for the native datagram API, shaped like `std::net`.
An external program links this crate and uses `FipsStream` and
`FipsListener` as it would `TcpStream` and `TcpListener`, without knowing
the line protocol underneath. The module is `fips::native::client`,
compiled on Linux, FreeBSD and macOS only. It is std-only and blocking:
no tokio.

The daemon side of the same protocol is the parent directory
(`../protocol.rs` for the commands, `../fdpass.rs` for the descriptor
hand-off). This client reuses two of the parent's files directly: the
blocking `fdpass::recv` to read a reply with its descriptor, and the
flow socket helpers in `seqpacket` (`recv_queued`, `peer_gone_as_epipe`,
`peer_hung_up`, `bytes_queued`). The example programs
`crates/fips/examples/native-echo.rs` and `crates/fips/examples/native-surface.rs` are built on
this module, and `testing/native-api/` runs them against a live daemon.

## Files

- `mod.rs`: the public surface and its I/O.
  - `SOCKET`: where a packaged daemon puts its socket,
    `/run/fips/api.sock` on Linux and `/var/run/fips/api.sock` on macOS
    and FreeBSD. A development daemon that fell back to
    `$XDG_RUNTIME_DIR` or `/tmp` is not there; `connect_at` and `bind_at`
    take a path for that case.
  - `FipsAddr`, an x-only public key and a port, displayed and parsed as
    `npub1...:port`, and `ToFipsAddr`, which accepts every spelling of one
    address (a key or 32 bytes with a port, an npub with a port, or one
    string) as `ToSocketAddrs` does.
  - `FipsStream` (`connect`, `connect_from`, `connect_at`, `send`,
    `recv`, timeouts, non-blocking mode, `max_payload`) and
    `FipsListener` (`bind`, `bind_at`, `accept`, `incoming`).
  - `Wire`, the RPC connection's reader, which lives for one setup call.
- `codec.rs`: the client's half of the line protocol, pure: no sockets,
  no descriptors. It builds the `connect` and `listen` commands, converts
  between keys and npubs (`pton`, `ntop`), and reads replies (`reply`,
  `opened`, `bound`) and listener arrival messages (`arrival`) into typed
  values. An error reply becomes an `io::Error` carrying the errno from
  `data.errno`; the daemon's `message` text is dropped.

- `tests/`: tests kept out of the source files; its README lists them.

`mod.rs` and `codec.rs` each carry an inline `mod tests` block; new tests
go in `tests/`.

## Rules for this level

- **The descriptor is a real socket.** Only setup goes through this
  module; `send`, `recv`, `poll`, `close` and `SO_RCVTIMEO` on a flow are
  the genuine syscalls. Keep the surface's names, signatures and error
  type matching `std::net`.
- **The connection is not an object.** `connect` and `bind` open an RPC
  connection, send one command, take the descriptor and close it. What
  they return holds the descriptor and plain copies of the reply, so
  both types are `Send` and `'static` with no `Arc` and no borrow, and a
  stream cannot outlive a connection it never held.
- **Read the connection with `recvmsg`, never a buffered reader.** The
  descriptor arrives in the ancillary data of the `sendmsg` that carried
  the reply line, and a reader without a control buffer would consume
  it. A descriptor belongs to the last complete line of the read that
  carried it, a rule measured on Linux rather than reasoned (see
  `Wire::fill`); a read carrying a descriptor and no complete line is
  reported as an error, not guessed at.
- **Errors carry errnos, not prose.** Callers match on `raw_os_error`, so
  codec errors are built with `io::Error::from_raw_os_error`. The one
  wait on this surface is the setup reply timeout, the only producer of
  `ETIMEDOUT`.
- **There is no close command.** Dropping a stream closes its descriptor,
  which releases the flow and its port at the daemon. An accepted flow
  never sent on is held by the daemon until the first `send` or until the
  listener is dropped.
- **No node address on this surface.** A peer is a key or its npub; the
  16-byte node address is a hash that does not invert and never appears
  here.
