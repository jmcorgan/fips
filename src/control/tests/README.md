# `src/control/tests/`

Unit tests for files in `src/control/` that keep their tests outside the
source file. Each file here is a child module of the source file it tests,
declared from that file as `#[cfg(test)] #[path = "tests/<file>.rs"] mod
<name>;`, so it can reach the source file's private items.

- `request_bound.rs` tests `../mod.rs` as module `bound_tests`: the
  daemon control socket's connection handler (`handle_connection_generic`)
  stops reading a request at its 4 KB cap (`MAX_REQUEST_SIZE`). A client
  that sends a request with no newline, one byte per read, and never closes
  gets `request too large`, and the handler reads at most one byte over the
  cap. A handler that keeps reading would instead buffer everything sent
  and answer `read timeout`. Runs on a paused clock with an in-memory
  stream and a default test node's read handle, no socket.
- `firewall_state.rs` tests `../firewall_state.rs` as module `zone_tests`:
  the listener classifier on an OpenWrt router, where fw4's `fips` zone
  filters the TUN and no `inet fips` table is loaded. A zone that holds the
  TUN makes the classifier active and policing, and every listener
  `unknown`, since the zone's rules are not read. A TUN in another zone, a
  router with no `fips` zone, and a dispatch rule with a wildcard or a
  further match stay unpoliced.
- `listening.rs` tests `../queries.rs` as module `listening_tests`: the
  listening-sockets reply (`render`) for that classifier reports
  `firewall_active: true` and `unknown` rows for a TUN in the zone, so
  fipstop shows no "all listeners exposed" banner, and `no_firewall` for a
  TUN outside it.
- `fixtures/` holds the captured fw4 rulesets those two load.

## Rules

- Older tests of `../mod.rs` stay in its inline `mod tests` block; new
  tests go here. A file that already has an inline `tests` module declares
  its file here under a different module name.
- The gateway's control socket has its own copy of the read loop, tested in
  `src/gateway/tests/control.rs`. A change to the request bound is made in
  both.
