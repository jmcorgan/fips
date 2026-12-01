# crates/fips/src/transport/nym

The Nym mixnet transport. It reaches remote TCP peers through a local
`nym-socks5-client` SOCKS5 proxy, which carries the traffic into the Nym
mixnet for its Sphinx routing and timing obfuscation. It is outbound only:
there is no listener, `accept_connections()` is false, and `discover()`
returns nothing. The module is `transport::nym`; the node builds one
`NymTransport` per `transports.nym` entry and drives it through
`TransportHandle::Nym` in `../mod.rs`. Its configuration, `NymConfig`, is
in `crates/fips/src/config/transport.rs`.

Nearly all of the connection handling is shared with the Tor transport and
lives in `../socks5/`: the dialer, the pool, the writer and receive loops,
and the base counters. This level holds only what is particular to Nym.

## Files

- `mod.rs`: `NymTransport`.
  - `start_async` checks that `socks5_addr` is a `host:port`, then probes
    the proxy's port until it accepts a connection, with a delay doubling
    from 1 s to at most 10 s, for up to the configured startup timeout.
    A proxy that never answers fails the start.
  - `send_async` connects on send when no connection exists;
    `send_existing` and `send_lane` send only on a pooled connection or one
    a finished background connect produced, and fail at once with
    `NotConnected` otherwise. Every send checks the configured MTU and then
    only queues the frame for the connection's writer.
  - `connect_async` starts a background connect and
    `connection_state_sync` polls it, through `../socks5/`'s
    `poll_connecting`. A timeout and a SOCKS error in a background connect
    are each counted.
  - `parse_target_addr` turns a transport address into a SOCKS target:
    numeric `IP:port` (IPv6 bracketed) or `hostname:port` for the exit to
    resolve.
  - `nym_receive_loop` wraps the shared receive loop with no inbound
    deadline and a teardown hook that does nothing, and logs the loop's
    stop.
  - The synchronous `Transport` trait methods `start`, `stop` and `send`
    return `NotSupported`; the node uses the async ones.
  - `stuck_writer` (test only) pools a connection whose writer never
    finishes, for the conformance suite's stop rule in
    `../tests/conformance/`.
  - `has_connection` (test only) reports whether the pool holds a
    connection to an address, without promoting a finished background
    connect; the conformance rules and the settlement audit read the pool
    through it.
  - It declares `connection_tests` from `tests/`, and carries an inline
    `mod tests` block, which runs the transport against `../socks5/`'s
    mock proxy.
- `stats.rs`: `NymStats`, which wraps the shared `ProxiedStatsBase` and
  adds nothing, and the flat `NymStatsSnapshot` that `show_transports`
  reports.
- `tests/`: unit tests kept out of `mod.rs`. Its README names each file.

## Rules for this level

- No Nym connection has a read deadline. Nym accepts nothing, so no
  connection holds a capped inbound slot before it has sent a frame, and
  Sphinx routing makes a frame legitimately slow; a TCP-scale deadline
  would drop good connections to guard a cap that does not exist.
- A send never awaits the wire, and a full queue fails it; see
  `../socks5/` for the writer and teardown rules this transport relies on.
- `nym-socks5-client` must already be running when the transport starts.
  This transport does not launch or manage it.
- New unit tests for this level go in `tests/`, not in the inline block,
  which predates that rule.
