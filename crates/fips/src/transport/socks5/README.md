# crates/fips/src/transport/socks5

The machinery the two SOCKS5-proxied transports, Tor (`../tor/`) and Nym
(`../nym/`), share: the dialer that opens a connection through a local
SOCKS5 proxy, the connection pool and pending-connect pool, the
per-connection writer and receive loops, and the counters both carry. It
is not a transport of its own; nothing here is configured, and there is
no `TransportHandle` arm for it. The module is `transport::socks5`; the
dialer types are `pub`, everything else `pub(crate)`.

## Files

- `mod.rs`: declarations and re-exports. Under `cfg(test)` it also
  declares `mock` and the `lane_tests` module from `tests/`.
- `dialer.rs`: `Socks5Dialer`, one SOCKS5 CONNECT with a timeout and an
  authentication mode, followed by socket setup (`TCP_NODELAY` and a 30 s
  keepalive, as the TCP transport sets). `SocksTarget` is `Ip` for a
  numeric address and `Hostname` for a name the proxy or exit resolves,
  `.onion` names included. `Socks5Auth` is `None` (Nym) or `Password`
  (Tor, which passes a per-destination key so `IsolateSOCKSAuth` gives
  each destination its own circuit). `DialError` separates a timeout, a
  SOCKS error and a setup failure, and carries the raw `tokio_socks`
  error so a caller can classify it. The dialer records no statistics and
  logs nothing; the calling transport does both. Only the CONNECT is under
  the timeout, not the socket setup. It carries an inline `mod tests`
  block.
- `pool.rs`: `ProxiedConnection<M>`, one pooled connection: a data queue
  (`SEND_QUEUE_DEPTH`, 64) and a path-message queue (`PATH_QUEUE_DEPTH`,
  8), the writer and receive task handles, the MTU, the time established,
  a connection id, and per-transport metadata `M` (Tor's direction for its
  inbound and outbound counts, `()` for Nym). `ProxiedPool` maps a
  transport address to a connection; `ConnectingPool` holds background
  connects. `poll_connecting` reports a connection's state without
  blocking (it uses `try_lock` and reports `Connecting` when it cannot
  tell), and promotes a finished connect through a callback the transport
  supplies. `existing_sender` finds the queue for a lane, promoting a
  finished connect but never dialing; `is_pooled` only reads.
  `proxied_send_loop` is the only place a write to a proxied stream is
  awaited, and `proxied_receive_loop` reads whole FMP frames with
  `crate::transport::framing` and delivers them to the node. Both take the
  transport's statistics through the `ProxiedStats` trait. It carries an
  inline `mod tests` block.
- `stats.rs`: `ProxiedStatsBase`, the ten send, receive and connect
  counters both transports keep, embedded as `base` in `TorStats` and
  `NymStats`. Each transport keeps its own flat snapshot type, so the JSON
  it emits does not change with this sharing.
- `mock.rs` (test only): `MockSocks5Server`, enough of SOCKS5 (RFC 1928,
  with RFC 1929 username and password) to accept a CONNECT and proxy
  bytes to a fixed target. Each connection is handled on its own task, so
  the Nym transport's readiness probe at start does not stop it serving
  the real connection after; `with_reply_code` makes it refuse a CONNECT
  with a chosen reply code. Tor's and Nym's tests and the conformance
  suite in `../tests/conformance/` use it.
- `tests/`: unit tests of the shared code kept out of the source files: the
  path-lane tests and those of a connection's bounds and end, run through each
  transport. Its README names each file.

## Rules for this level

- A send only queues; it never awaits the wire. `write_all` blocks once
  the socket to the proxy stops draining, and the callers are the node's
  receive-loop tick handlers, where a block would hold everything else.
  The writer task owns the write half, so nothing else can block on it.
  A full queue fails the send.
- The writer sends a waiting path message before any queued data, so a
  probe waits behind at most the frame being written. The path queue is
  bounded too, so a connection that has stopped draining still fails its
  path.
- Teardown removes a pool entry only when it carries the loop's own
  connection id (`crate::transport::stream::remove_own`), and runs the
  transport's `on_remove` only when that removal returned the entry. A
  loop that outlives its connection therefore cannot remove a newer
  connection at the same address, and a concurrent close or stop cannot
  count a removal twice.
- The receive loop bounds a frame by `framing::RECV_CEILING`, not the
  local `mtu`: nothing tells a sender its peer's `mtu`, so a peer
  configured higher would otherwise lose its connection on its first
  large frame.
- The shared receive loop logs nothing when it stops; each transport's
  wrapper logs the stop line, with whatever fields it carries.
- The two queue depths are those of `fips_core::transport::stream`, which the
  TCP transport uses as well. Their comments give the reasoning for the values.
- New unit tests go in `tests/`, not in a source file's inline block.
