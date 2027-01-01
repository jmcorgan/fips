# crates/fips/src/transport/tcp/backend

The socket code of the TCP transport: what listens, reads, writes and sets a
socket up. The transport itself, `TcpTransport` in `../mod.rs`, starts the accept
loop and the dials, and starts the two loops here for a connection it opened. The
connections are in the pool (`../pool.rs`), which this code locks. Every target has
the same code; the one system call that only Linux has is in `read_mss_mtu`.

## Files

- `mod.rs`: declares the files and hands `../mod.rs` what it uses.
- `accept.rs`: `accept_loop`. It reads the accepted socket's local address first
  (the pool key needs it), applies the inbound cap and the per-source cap,
  configures the socket, and spawns the receive task behind a readiness barrier so
  its cleanup cannot run before the pool insert and counter increment. When the
  insert replaces an entry, a closed connection from the same address and port
  whose receive loop had not cleaned up yet, it stops that one's tasks, and the new
  connection keeps its inbound slot. The count is raised under the pool lock, and
  only when nothing was replaced. It accepts through `crate::utils::accept::next`,
  which waits a second after an error a retry would meet again.
- `conn.rs`: the two loops of a connection. `tcp_send_loop` is the only place a TCP
  write is awaited, and `tcp_receive_loop` reads whole frames up to `RECV_CEILING`
  and delivers them to the node. Each receive loop logs one close line through
  `CloseNote`, from `Drop`, because an aborted loop runs nothing after its await
  point.
- `dial.rs`: `connect_to_any_addr` tries a peer's resolved addresses in resolver
  order within one connect timeout.
- `socket.rs`: `configure_socket` and `configure_accepted_socket` set
  `TCP_NODELAY`, a keepalive and buffer sizes. `read_mss_mtu` reads `TCP_MAXSEG`
  on Linux for the logs only; it bounds nothing.

## Rules for this level

- A loop removes a pool entry only by its own connection id. The README one level
  up says why, and what else holds for the pool.
- The tests of this code are in `../tests/`, beside those of the transport that
  runs it.
