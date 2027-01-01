# crates/fips/src/transport/tor

The Tor transport. Outbound connections go through a Tor SOCKS5 proxy, to
`.onion` services and to clearnet peers alike; inbound connections, when
configured, arrive through an onion service that the Tor daemon forwards
to a local TCP listener. Each peer has its own connection, as on the TCP
transport, and frames are recovered from the stream with `../framing.rs`.
The module is `transport::tor`. The node builds one `TorTransport` per
`transports.tor` entry, sets its inbound idle deadline from the node's
liveness timers, and drives it through `TransportHandle::Tor` in
`../mod.rs`, which also exposes the onion address, the mode and the
cached daemon status to the control API. `TorConfig` is in
`crates/fips/src/config/transport.rs`.

Which connections there are, who may join, which one an address stands for, how
long one may stay silent, how long one that nobody asks for is kept, what a send
is refused for and which frame goes out next is decided by the table in
`fips_core::transport::stream::table`, as for TCP. The table, the tasks of its
connections and the lock around both are in `../pool.rs`. The dialer, the writer
and receive loops and the base counters are shared with the Nym transport and
live in `../socks5/`. The code here asks and acts.

## Modes

`start_async` reads the configured mode:

| Mode | Outbound | Inbound | Control port |
| --- | --- | --- | --- |
| `socks5` | SOCKS5 | none; a `directory_service` block fails the start | none |
| `control_port` | SOCKS5 | none | required; authenticated at start, then polled for status |
| `directory` | SOCKS5 | onion service from Tor's `HiddenServiceDir` | optional; a failure to connect only logs a warning |

In `directory` mode the transport reads the `.onion` address from the
hostname file Tor writes and binds the listener that `HiddenServicePort`
in `torrc` must point at. Tor manages the service itself, so no control
port is needed, which is what allows Tor's `Sandbox 1`. Any other mode
string fails the start.

## Files

- `mod.rs`: `TorTransport`.
  - `parse_tor_addr` maps an address to a SOCKS target: a `.onion` host,
    a numeric `IP:port`, or a clearnet `hostname:port` for Tor to resolve.
  - Each outbound dial authenticates to the proxy with a username and a
    password that is the destination address, so `IsolateSOCKSAuth` gives
    each destination its own circuit. Tor does not check the credentials.
  - Sending, connecting, asking how a connect stands and closing work as on the
    TCP transport: `send_lane` queues a frame for the connection's writer or
    fails at once, `connect_async` starts the task of a dial, whose connection
    joins the pool as it opens, and `connection_state_sync` tells how it stands.
    `pool()` is the way to the pool for all of these. It first closes what the
    dials opened that nobody has asked about in time.
  - `dial` is the task of a dial, and `open` counts and logs its failure.
  - `tor_accept_loop` accepts onion-service connections through
    `crate::utils::accept::next`, if the table lets them join.
    `recv_task_finished` tells the node when that loop, which only `directory`
    mode has, has ended by itself.
  - `proxied()` is what the shared loops of `../socks5/conn.rs` are given of this
    transport.
  - `spawn_monitoring_task` queries the control port every 10 s and caches
    a `TorMonitoringInfo` (bootstrap phase, circuit, traffic, network
    liveness, version, dormancy) that `cached_monitoring()` returns. When a
    query leaves the connection out of step, the cache is cleared and the
    next round opens and authenticates a new connection.
  - `stuck_writer` (test only) serves the conformance suite's stop rule.
  - `has_connection` (test only) reports whether the pool holds a
    connection to an address; the conformance rules and the settlement audit
    read the pool through it.
  - It declares every test module in `tests/` but `control_tests`.
    `accept_tests` is Unix only.
- `control.rs`: `TorControlClient`, a minimal async client for the Tor
  control protocol over TCP or, on Unix, a Unix socket: `AUTHENTICATE`
  (with `AUTHCHALLENGE` for cookies) and the `GETINFO` queries behind
  `monitoring_snapshot`. `ControlAuth::from_config` parses the
  `control_auth` setting. It declares `control_tests` from `tests/` and
  carries an inline `mod tests` block.
- `stats.rs`: `TorStats`, the shared `ProxiedStatsBase` plus Tor's own
  counters (refused, accepted and rejected connections, control-port
  errors) and `PoolCounters` for the inbound and outbound pool counts, which
  `../pool.rs` alone sets, with the snapshot `show_transports` reports.
- `mock_control.rs` (test only): a control port that speaks enough of the
  protocol, `AUTHCHALLENGE` included, for the tests to authenticate and
  query against.
- `tests/`: the transport's unit tests, one file for each subject, and those of
  the control client and the monitoring task. Its README describes what each
  checks.

## Rules for this level

- The control port is not trusted. Replies are read as bytes, under caps
  of 8 KiB per line, 64 KiB per reply and 1024 data lines, and every
  connect and every reply has a 30 s deadline (`CONTROL_DEADLINE`). A
  malformed or silent port gives an error, never a panic or a hang.
- After a reply fails part-way, the client is out of step and every later
  query fails rather than reading the rest of that reply as its answer.
  The monitoring task recovers by opening a new connection.
- Cookie authentication is SAFECOOKIE only. The port must prove it holds
  the cookie before the client sends anything derived from it, the raw
  cookie is never sent, and there is no fallback to plain `COOKIE`.
- A password containing a line break is refused by
  `ControlAuth::from_config` and never reaches the port as a second
  command. A password sent to a non-loopback peer logs a warning.
- **One limit for the onion service, none for a source.** Every onion connection
  comes from the Tor daemon's address, whoever is behind it, so a limit for each
  source, as TCP has, would be one for the whole service. There is only
  `max_inbound_connections` (64 by default).
- The peer's address alone tells accepted connections apart, since the listener has
  one address. When the daemon uses a port again before the last connection from it
  is cleaned up, the new one takes its place, and the accept loop stops the old
  one's tasks.
- Inbound connections get the first-frame and idle deadlines, because each
  holds a capped slot from accept; outbound connections get none.
- A connection this end dialled that nobody asks about or sends on is closed after
  the connect timeout (120 s by default, never less than 30 s), by the next call to
  the transport. `has_connection` does not count as asking.
- The accept loop is the only one to enter inbound connections, which is why
  the counts can only fall between its question and the join.
- A send never awaits the wire, and a loop takes only its own connection out; see
  `../socks5/` and the README one level up.
- New unit tests go in the file of their subject in `tests/`, not in the inline
  block of `control.rs`.
