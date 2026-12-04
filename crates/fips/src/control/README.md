# crates/fips/src/control

The node's control socket: the line-delimited JSON interface `fipsctl`,
`fipstop` and scripts use to query and steer a running daemon. A client
sends one request line, `{"command": ..., "params": ...}`, and reads one
response line, `{"status": "ok"|"error", "data": ..., "message": ...}`.
On Unix the socket is a Unix domain socket bound through
`../utils/sockbind.rs`; on Windows it is a TCP listener on `127.0.0.1`,
port 21210 by default, which any local user can reach. The module is
`crate::control`, declared `pub` in `../lib.rs`.

## Data flow

The accept loop runs as its own task and serves each connection with
`serve`. A request first goes to `read_handle::snapshot_dispatch`, which
answers every read-only `show_*` query (and, in a `profiling` build, the
`profile_tick_*` commands of `../instr/`) from snapshots the node
publishes, without touching the node. Anything it does not answer is sent
over an mpsc channel (`ControlMessage`) to the node's rx loop
(`../node/dataplane/rx_loop.rs`), which calls `commands::dispatch` with
`&mut Node` and returns the reply on a oneshot. That path carries only
the mutating commands and the few reads that need live node state.

`subscribe` is the one command that keeps its connection open: the
connection's task renders the chosen topics from the same snapshots each
time the tick has published a change it shows, and writes the ones that
changed (`subscribe.rs`). After publishing, the tick compares each cell
with the copy it replaced, leaving out the fields that change on their own
(`steady.rs`), and bumps a `tokio::sync::watch` generation count per cell
that changed, plus one on every publish (`signal.rs`). A stream waits on
the cells its topics read, or on every publish if it selected such a
field, and runs no timer but its heartbeat. It never reaches the rx loop. Its stream ends when the rx loop's end of the
`ControlMessage` channel closes, which happens when the loop returns.

The node publishes the snapshots from its periodic tick
(`publish_routing_snapshot`, `publish_entities_snapshot` and
`publish_native_snapshot` in `../node/mod.rs`, and the stats snapshot
after the stats history tick), each into an `ArcSwap` cell the read
handle holds. A reply from the handle is therefore the state as of the
last tick, except for counters held in shared atomics (the metrics
registry and the transport counters), which are read at request time.

`serve` and the protocol types are shared beyond this socket: the
gateway control socket (`../gateway/control.rs`) and the IPv6 adapter's
status socket (`../ipv6tun/status.rs`) answer through the same `serve`,
and the native datagram API (`../native/`) reuses `Request` and
`Response`.

## Files

- `mod.rs`: `serve`, which reads one request line within 5 seconds and
  4096 bytes (taking at most one byte past the cap, so a request with no
  newline is refused as soon as it reaches it), dispatches it, writes one
  response line and closes (`read_request` and `write_response` are its
  two halves); `handle_connection`, which serves the node's socket the
  same way but hands `subscribe` to `subscribe.rs`;
  `ControlSocket` (Unix and Windows forms) and its accept loop; and
  re-exports `compose`, `composes` and, at their old paths, the IPv6
  adapter's `firewall_state` and `listening`.
- `protocol.rs`: `Request` and `Response`. `Request` reads only a JSON
  object, with `command` once, `params` at most once and a `params` that
  is an object with unique keys at every depth; every socket that reads a
  `Request` (this one, the gateway's, the IPv6 adapter's status socket and
  the native API) refuses any other shape when the line is read. Any other
  top-level member is ignored, even when repeated.
- `read_handle.rs`: `ControlReadHandle`, the node state the accept loop
  can hold (context, metrics and the four snapshot cells), and
  `snapshot_dispatch`, the list of commands answered off the loop.
- `snapshot.rs`: the snapshot types the node publishes and the read
  handle renders: `StatsSnapshot`, `RoutingSnapshot` (tree, bloom, cache,
  routing and identity views), `EntitySnapshot` (peer, session, link,
  connection, transport and MMP rows, shared by `Arc` between
  publishes) and `NativeSnapshot` (native API flows and listeners). They
  hold data, not rendered replies.
- `queries.rs`: one renderer per `show_*` query, in two forms: one that
  reads `&Node` directly and one (`*_from_handle`) that reads the
  snapshots. Its inline tests hold the reply snapshot tests against
  `snapshots/` and the tests that each off-loop render equals its
  on-loop render byte for byte.
- `commands.rs`: `dispatch` for what the rx loop answers: `connect`,
  `disconnect`, `probe_start`, `probe_poll`, `probe_cancel`, and the path
  commands `path_show`, `path_pin` and `path_unpin`. `path_show` is a read
  that needs the path machines at the instant of the request, which no
  snapshot carries. An unknown command is answered `unknown command: <name>`.
- `signal.rs`: the publish signals: one `watch` channel per snapshot
  cell, bumped when it changed, and one bumped on every publish.
  `Publisher` is the node's side, `Published` the read handle's.
- `steady.rs`: `Steady::steady_eq`, equality of two copies of a cell
  without the fields that change on their own (counters, last-heard
  times, round trips, the history rings), and `store`, which publishes a
  cell and says whether it changed so. What it leaves out must be volatile
  in every topic that reads the cell.
- `subscribe.rs`: the `subscribe` stream. `TOPICS` names each topic's
  cell, top-level keys, its lists of objects, and its volatile fields (uptime,
  ages, counters, rates and round trips). `Subscription::parse` checks the
  topics, the fields a client selects and the bounds; `stream` sends every
  topic once, then, after a signal it waits on, each topic whose compared
  data changed (the selected fields, or the data without its volatile fields),
  no sooner than the interval after the last render that sent, a
  heartbeat after a silence, and `end` at shutdown. It holds no queue: a write not
  taken within 5 seconds ends the stream. `Subscribers` caps the streams
  one socket serves at 16.
- `probe.rs`: the JSON projection of a probe report, plain serde structs
  mirroring the core's stage records. Every key is always present except
  `rtt_ms`, `srtt_ms` and `path_mtu`; the `path` block always says
  `computed_locally: true` and `observed: false`.
- `compose.rs`: the client-side merge of the IPv6 adapter's `show_status`
  keys into the node's reply, used by `fipsctl` and `fipstop`. A key the
  node answers keeps the node's value.
- `snapshots/`: the JSON fixtures the reply snapshot tests compare
  against, and one request fixture; its README describes them.
- `tests/`: unit tests kept outside their source files; its README names
  each.

## Rules for this level

- **The reply schema is operator-facing.** Scripts and the two clients
  parse these replies. A renamed, retyped or dropped field changes a
  fixture in `snapshots/`, and the fixture diff is what reviews it.
- **Reads go off the loop, mutations go on it.** A new pure-read `show_*`
  query gets a snapshot branch in `snapshot_dispatch`, and its render
  from the handle must equal its render from `&Node`; the tests in
  `queries.rs` enumerate the read surface and check both. The rx loop
  carries no `show_*` routing; a test in `queries.rs` reads
  `rx_loop.rs` and fails if one appears.
- **A snapshot is a point-in-time copy.** Its staleness is bounded by the
  tick interval. Anything a reader needs fresher than that belongs in a
  shared atomic or on the loop.
- **Requests are untrusted.** `serve` caps the size and time of a request
  before parsing it; every command handler validates its parameters and
  answers an error rather than panicking.
- **Keep both `show_*` forms.** The `&Node` form is the oracle the
  off-loop form is tested against, and the form the snapshot fixtures
  are produced from.
- New unit tests go in `tests/`. `mod.rs`, `queries.rs`, `commands.rs`
  and `protocol.rs` still carry older inline `mod tests` blocks.
