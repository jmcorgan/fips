# crates/fips/src/node/dataplane

The node's receive loop and per-packet hot path: the `select!` loop that
owns the node while it runs, the FMP phase dispatch, decryption of
established frames and the bookkeeping that follows, the link message
router, and transit and local datagram forwarding. The module is
`node::dataplane`, private to `node` (`mod dataplane;` in `../mod.rs`).
Every file but `wait.rs` and `listeners.rs` adds `impl Node` methods; the
protocol decisions they act on are in `fips_core::proto` (routing, MMP,
the link's rekey and path machines) and in `../settle/`, and the
per-message behaviour the router hands off to lives in `../handlers/`,
`../tree.rs` and `../bloom.rs`.

## Data flow

1. `Node::run_rx_loop_with_shutdown` (`rx_loop.rs`) takes the node's
   receivers from its runtime (`../runtime/`) into locals, an idle channel
   with its sender in place of each that is not there, and runs a `biased` `select!` over them: decrypt
   worker bounces, transport packets, child exits, interface presence
   edges, the IPv6 adapter's datagrams and learned keys, app-owned TUN
   packets, netmon changes, native API and control requests, the path
   tick and carrier changes, encrypt workers' reports of unreachable
   addresses, and the 1 s maintenance tick (`TICK` in `../mod.rs`).
   Burst arms give the runtime thread back after `YIELD_AFTER` items, and
   decrypt worker bounces are interleaved into a transport burst every
   `FALLBACK_INTERLEAVE_EVERY` packets. When the shutdown future fires the
   loop calls `Node::enter_drain` (`../lifecycle/`) and keeps serving until
   every peer clears or the drain deadline passes. The loop also binds the
   node's local sockets (control, the IPv6 adapter's status socket and the
   native API) and holds their accept loops in `Listeners`; when it returns
   it ends them and waits until each socket file is gone, so a node started
   next on the same runtime can bind the same paths. The receivers end with
   the loop, so `start` makes new channels for a node that runs again; an
   app-owned TUN's are the embedder's to make before each start.
2. `process_packet` parses the 4-byte common prefix, drops a packet too
   short for it or carrying another FMP version, and dispatches by phase:
   established frames to `handle_encrypted_frame`, msg1, msg2 and msg3 to
   `../handlers/handshake.rs`.
3. `handle_encrypted_frame` (`encrypted.rs`) opens a frame under the one
   session its receiver index names: in a decrypt worker
   (`../decrypt_worker.rs`) when one holds the session, else through the
   link's rekey machine (`link_frame`, whose steady-state delivery skips
   the output join). Both paths meet in `account_authentic`: path
   accounting and the one-path roaming rule, link counters, MMP for
   current-session frames only (`LinkSlot`), the settlement core's roam
   record, the connected UDP socket drop and transport relink after a
   roam, and multipath candidate intake. Failed opens are charged per path
   and logged at `DECRYPT_FAILURE_THRESHOLD`; the peer is kept.
4. `dispatch_link_message` (`dispatch.rs`) routes the plaintext by its
   first byte: SessionDatagram, MMP reports, TreeAnnounce,
   FilterAnnounce, lookups, Disconnect, Heartbeat, and the path messages
   0x52 to 0x54.
5. `handle_session_datagram` (`forwarding.rs`) warms the coordinate cache
   from plaintext session headers, resolves the next hop and carries out
   the routing core's outcome: local delivery to `../handlers/session/`,
   the hop-limit drop, the forward, or a routing error (CoordsRequired,
   PathBroken, MtuExceeded) paced by the per-peer budget
   (`../peer_budget.rs`).

## Files

- `mod.rs`: the module doc and declarations, two test re-exports
  (`DECRYPT_FAILURE_THRESHOLD`, `LinkSlot`), and the re-export of
  `establish.rs`'s `Ambient` for `../handlers/handshake.rs`.
- `rx_loop.rs`: `run_rx_loop` and `run_rx_loop_with_shutdown`; `tick`,
  the maintenance pass in its fixed order (timeouts, ACL and host map
  reloads, pending connects, rendezvous polls, peer timers, session
  rekeys and purges, path MTU expiry, peering retries, tree and filter
  checks, stats, MMP, heartbeats, link rekeys, lookups, probes, transport
  discovery, congestion sampling, connected UDP activation, worker
  liveness, transports that stopped listening and, in debug builds, the peer map audit); `process_packet`;
  and the handling of the IPv6 adapter's datagrams and learned keys.
  Tests on a frozen clock call `tick` to run every timer the daemon runs,
  in its order. The path machines run on their own timer arm, not here.
- `encrypted.rs`: the established frame path described above, the
  decrypt worker fallback, failure report and event handlers, and the
  failure accounting.
- `dispatch.rs`: the link message router, and `handle_disconnect`, which
  removes a peer at once on its orderly Disconnect and schedules a
  reconnect if it is auto-connect. A malformed Disconnect keeps the peer.
- `forwarding.rs`: SessionDatagram handling, coordinate warming, next-hop
  resolution, routing error and MtuExceeded emission, and congestion
  detection (the next hop's MMP loss and ETX against thresholds, and
  kernel drops on any transport, sampled each tick).
- `connected_udp.rs` (Unix): the tick-driven, idempotent installation of a
  per-peer connected UDP socket for each established UDP peer on Linux and
  macOS, with its drain thread feeding the same packet channel as the
  listen socket; `clear_connected_udp_for_peer`; and, on every Unix target,
  `close_udp_sockets`, which a stopping node calls to close every peer's
  socket and wait, for at most 1 s, until those, the sockets of peers
  already removed and the listen sockets are closed, so its next start can
  bind the same port. The connected sockets are on by default;
  `FIPS_CONNECTED_UDP=0` (or `FIPS_MACOS_CONNECTED_UDP=0` on macOS) turns
  it off.
- `establish.rs`: what a handshake's establish decision does in the node.
  The settlement core decides each handshake (`../settle/decide.rs`), and
  the handshake handlers carry the decision out through the functions
  here: a dial's connect (`open_dial`) and msg1 (`send_dial`), the
  promotion of a completed handshake (`promote`), the removal of a held
  peer a restart replaces before that promotion (`replace_held`), and a
  crossing settled at an answer's msg3 (`cross_inbound`), the last three
  given the handshake's `Ambient` facts. Also `relink`, which tells the
  transports which link carries an active peer, marking the new link
  before clearing the old so a waiting newcomer never finds the peer
  unverified; only BLE acts on it.
- `listeners.rs`: `Listeners`, the guard that holds the local sockets'
  accept loops for the receive loop. `end` aborts each and waits until it
  is gone, so its listener is dropped and its socket file removed; dropping
  the guard (the loop's future dropped rather than returning) only aborts
  them.
- `wait.rs`: `watch`, a spawned task, run only with debug logging on,
  that sleeps 10 ms in a loop and logs each second's largest overshoot of
  5 ms or more as `Task wait`, so a log shows how long a socket reader
  waits for the single runtime thread.

Unit tests of a single file here are in `tests/` (`listeners.rs`). The
tests for this level are in `../tests/`, among them `status.rs` (a node
stopped and another started on one runtime, binding the same sockets),
`forwarding.rs`, `routing.rs`, `connected_udp.rs`, `decrypt_failure.rs`,
`decrypt_forged.rs`, `decrypt_replay.rs`, `rx_stall.rs` and
`task_wait.rs`.

## Rules for this level

- The loop is single-threaded and owns `Node`; nothing here takes a lock
  on node state. Anything slow belongs in a spawned task or worker that
  reports back on a channel the loop drains.
- A frame is opened only under the session its receiver index names. A
  previous-session frame is delivered and keeps the link alive, but is not
  counted by MMP, and a ReceiverReport it carries is not processed.
- Entry points that can change the per-peer maps call `audit_live` on the
  way out (`../settle/`), as `handle_encrypted_frame` does.
- Keep `tick`'s order deliberate: tests drive it as the daemon's timer
  schedule.
