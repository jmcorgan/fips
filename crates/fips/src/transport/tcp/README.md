# crates/fips/src/transport/tcp

The TCP transport. It carries FIPS datagrams over TCP, for networks that
pass TCP (port 443, say) and block UDP. Unlike UDP, each peer has its own
`TcpStream`: the transport keeps a pool of connections, an optional
listener for inbound ones, and a writer task and a receive task for each
connection. Frames go on the stream as they are, with no framing of their
own; the receiver recovers boundaries from the 4-byte FMP prefix through
`../framing.rs`. Head-of-line blocking adds latency jitter, which the
node's link measurement sees and its parent selection prices.

The module is `transport::tcp`. The node builds one `TcpTransport` per
`transports.tcp` entry in `create_transports` (`crates/fips/src/node/mod.rs`), giving
it the node-wide `node.limits.max_connections` and an inbound idle
deadline derived from its link-liveness timers, and drives it through
`TransportHandle::Tcp` in `../mod.rs`. `TcpConfig` is in
`crates/fips/src/config/transport.rs`. The Tor transport (`../tor/`) follows the same
pool, accept and deadline pattern, and `../socks5/` mirrors the queue
depths set here.

## Files

- `mod.rs`: `TcpTransport` and everything that runs per connection.
  - Lifecycle: `start_async` binds the listener when `bind_addr` is
    configured and spawns the accept loop; `stop_async` aborts it, tears
    down every pooled connection and stops writers still draining after a
    close.
  - Sending: `send_async` connects on send when no connection exists;
    `send_existing` and `send_lane` use only a pooled connection or one a
    finished background connect produced. All of them only queue the frame
    for the connection's writer. `connect_async` and
    `connection_state_sync` run and poll a background connect.
    `connect_to_any_addr` tries a peer's resolved addresses in resolver
    order within one connect timeout.
  - The accept loop (`accept_loop`): reads the accepted socket's local
    address first (the pool key needs it), applies the inbound cap and the
    per-source cap, configures the socket, and spawns the receive task
    behind a readiness barrier so its cleanup cannot run before the pool
    insert and counter increment. When the insert replaces an entry, a
    closed connection from the same address and port whose receive loop had
    not cleaned up yet, it stops that one's tasks, and the new connection
    keeps its inbound slot. The count is raised under the pool lock, and only
    when nothing was replaced. It accepts through
    `crate::utils::accept::next`, which waits a second after an error a
    retry would meet again.
  - Per-connection loops: `tcp_send_loop`, the only place a TCP write is
    awaited, and `tcp_receive_loop`, which reads whole frames up to
    `RECV_CEILING` and delivers them to the node. Each loop logs one close
    line through `CloseNote`, from `Drop`, because an aborted loop runs
    nothing after its await point.
  - Socket setup: `configure_socket` and `configure_accepted_socket` set
    `TCP_NODELAY`, a keepalive and buffer sizes. `read_mss_mtu` reads
    `TCP_MAXSEG` on Linux for the logs only; it bounds nothing.
  - `stuck_writer` (test only) pools a connection whose writer never
    finishes, for the conformance suite's stop rule.
  - `has_connection` (test only) reports whether the pool holds a
    connection to an address, without promoting a finished background
    connect; the conformance rules and the settlement audit read the pool
    through it.
  - It declares `mss_tests` and `again_tests` (Linux only), `lane_tests`,
    `connection_tests` and `accept_tests` (Unix only) from `tests/`, and
    still carries an inline `mod tests` block.
- `pool.rs`: the pool types. `TcpConnection` holds a data queue
  (`SEND_QUEUE_DEPTH`, 64) and a path-message queue (`PATH_QUEUE_DEPTH`,
  8), the two task handles, the logged MTU, when it was established, its
  `Direction` and its connection id. `PoolKey` is the remote address plus,
  for an accepted connection, the local address it was accepted on: a
  wildcard listener can accept two connections from the same peer
  `ip:port` on two local addresses, and they must not displace each
  other. Outbound keys carry no local address, since the transport keeps
  at most one outbound connection per peer. `key_for_remote` recovers the
  key from a bare remote address, trying the outbound key first and
  otherwise taking the newest inbound entry.
- `stats.rs`: `TcpStats`, the send, receive, connect, accept, reject,
  per-source reject, timeout and refusal counters, plus `PoolCounters`
  (from `../stats_common.rs`) for the inbound and outbound pool counts,
  and the snapshot `show_transports` reports.
- `tests/`: the MSS receive-bound tests, the path-lane tests, the
  `has_connection` test, the accept loop's descriptor-shortage test and the
  tests of a client that connects again from the same port. Its README
  names each file.

## Inbound limits

An accepted socket takes a pool slot before any byte is read, so the
accept loop and the receive loop bound what a remote can hold:

- **Inbound cap.** The per-transport `max_inbound_connections` if set,
  else the node's `node.limits.max_connections`, else 256. It counts only
  inbound entries. It is a raw-accept ceiling; the node-wide peer budget
  is still enforced at the handshake.
- **Per-source cap.** `max_inbound_per_source`, default 8, counted from
  the pool itself, where a source is an IPv4 address (an IPv4-mapped IPv6
  address counts as its IPv4 form) or an IPv6 /64.
- **First-frame deadline.** `INBOUND_FIRST_FRAME_TIMEOUT`, 30 s from
  accept to the first complete frame, matching the node's handshake
  timeout. It is not a configuration key; tests override it.
- **Idle deadline.** `INBOUND_IDLE_TIMEOUT`, 64 s per later complete
  frame, replaced by the node with the bound derived from its liveness
  timers where that is longer. A connection carrying a live link receives at
  least a heartbeat per interval, so the idle deadline never drops it.

Each deadline covers a whole frame, not a byte, so a remote that drips a
frame slower than the deadline is dropped. Outbound connections have no
read deadline.

## Rules for this level

- A send only queues. The callers are the node's receive-loop tick
  handlers, and `write_all` blocks once a peer stops draining; the writer
  task owns the write half so nothing else can block on it. A full queue
  fails the send.
- The writer takes a waiting path message before queued data, and frames
  are written whole: a partial write followed by an error takes the
  connection down, so the peer never sees a frame it cannot resynchronise
  from.
- A loop removes a pool entry only when the entry carries its own
  connection id (`crate::transport::stream::remove_own`), and adjusts the
  direction counter only when that removal returned the entry. A failed
  write also aborts the receive task, and a receive loop that removes its
  own entry stops that entry's writer.
- The accept loop is the only inserter of inbound entries, which is what
  lets the per-source count taken at the gate only fall before the insert.
- Receives are bounded by `framing::RECV_CEILING`, never by the local
  `mtu` or the MSS. The rules every connection-oriented transport keeps
  are tested once for all of them in `../tests/conformance/`.
- New unit tests go in `tests/`, not in the inline block in `mod.rs`.
