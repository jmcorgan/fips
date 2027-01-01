# crates/fips/src/transport/nym

The Nym mixnet transport. It reaches remote TCP peers through a local
`nym-socks5-client` SOCKS5 proxy, which carries the traffic into the Nym
mixnet for its Sphinx routing and timing obfuscation. It is outbound only:
there is no listener, `accept_connections()` is false, and `discover()`
returns nothing. The module is `transport::nym`; the node builds one
`NymTransport` per `transports.nym` entry and drives it through
`TransportHandle::Nym` in `../mod.rs`. Its configuration, `NymConfig`, is
in `crates/fips/src/config/transport.rs`.

Which connections there are, which one an address stands for, how long one that
nobody asks for is kept, what a send is refused for and which frame goes out next
is decided by the table in `fips_core::transport::stream::table`, as for TCP and
Tor. The table, the tasks of its connections and the lock around both are in
`../pool.rs`. The dialer, the writer and receive loops and the base counters are
shared with the Tor transport and live in `../socks5/`. The code here asks and
acts, and holds only what is particular to Nym.

## Files

- `mod.rs`: `NymTransport`.
  - `start_async` checks that `socks5_addr` is a `host:port`, then probes
    the proxy's port until it accepts a connection, with a delay doubling
    from 1 s to at most 10 s, for up to the configured startup timeout.
    A proxy that never answers does not fail the start: the transport logs
    a warning and starts, and connects fail until the proxy is there.
  - Sending, connecting, asking how a connect stands and closing work as on the
    TCP transport: `send_lane` checks the configured MTU and queues a frame for
    the connection's writer, or fails at once; `connect_async` starts the task of
    a dial, whose connection joins the pool as it opens; and
    `connection_state_sync` tells how it stands. `pool()` is the way to the pool
    for all of these. It first closes what the dials opened that nobody has asked
    about in time.
  - `dial` is the task of a dial, and `open` counts and logs its failure: a
    timeout and a SOCKS error each have a counter.
  - `proxied()` is what the shared loops of `../socks5/conn.rs` are given of this
    transport.
  - `parse_target_addr` turns a transport address into a SOCKS target:
    numeric `IP:port` (IPv6 bracketed) or `hostname:port` for the exit to
    resolve.
  - The synchronous `Transport` trait methods `start`, `stop` and `send`
    return `NotSupported`; the node uses the async ones.
  - `stuck_writer` (test only) pools a connection whose writer never
    finishes, for the conformance suite's stop rule in
    `../tests/conformance/`.
  - `has_connection` (test only) reports whether the pool holds a
    connection to an address; the conformance rules and the settlement audit
    read the pool through it.
  - It declares every test module in `tests/`.
- `stats.rs`: `NymStats`, which wraps the shared `ProxiedStatsBase` and
  adds nothing, no pool counts either, and the flat `NymStatsSnapshot` that
  `show_transports` reports.
- `tests/`: the transport's unit tests, one file for each subject, run against
  `../socks5/`'s mock proxy. Its README names each file.

## Rules for this level

- No Nym connection has a read deadline: the table gives none to a connection
  this end dialled, and Nym has no other. None holds a capped inbound slot before
  it has sent a frame, and Sphinx routing makes a frame legitimately slow; a
  TCP-scale deadline would drop good connections to guard a cap that does not
  exist.
- A connection that nobody asks about or sends on is closed after the connect
  timeout (300 s by default, never less than 30 s), by the next call to the
  transport. `has_connection` does not count as asking.
- A send never awaits the wire, and a loop takes only its own connection out; see
  `../socks5/` and the README one level up.
- `nym-socks5-client` runs on its own. This transport does not launch or manage
  it, and only waits for it at the start.
- New unit tests go in the file of their subject in `tests/`.
