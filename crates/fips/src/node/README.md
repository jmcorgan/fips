# crates/fips/src/node

The running FIPS node: `Node`, which holds everything mesh routing needs
(identity and configuration, transports and links, peers and handshakes,
end-to-end sessions, spanning tree and Bloom filter state, the coordinate
cache, path MTUs, statistics), and the code that drives it. The module is
`crate::node`, declared `pub` in `../lib.rs`, which re-exports `Node`,
`NodeError`, `NodeState`, `UpdatePeersOutcome`, `NetmonTrigger`,
`AppOwnedUdpSocket` and the traversal hand-over types from `handoff.rs`.

This level is the I/O shell around protocol cores that do not perform
I/O. The decisions about rekeys, paths, settlement, routing, MMP, lookups
and probes are made in `fips_core::proto` (`crates/fips-core/src/proto/`), which
fips-mesh brings in as `crate::proto` for its own use; fips-mesh has no
proto module of its own, and a library user names those types by
their `fips_core::proto` path. An owner is a part of the node that holds its
state and decides by it, and does no I/O either: `Lookups`, for the lookups, is
the core's (`fips_core::proto::lookup`), and `Probes` is here (`probes.rs`),
deciding with the core's stage machine. The code here reads clocks and sockets,
keeps the node's state, steps those cores and carries out what they return. What
the node holds about one peer is `crate::peer` (`../peer/`).
`crates/fips-core/src/node/` is the core crate's counterpart, holding only the rate
limiters and the stats history that `rate_limit.rs` and `stats_history.rs`
here bind to the host clock.

## How the node runs

- **One task owns the node.** `Node::start` (`lifecycle/`) brings up the
  transports and other children, then the embedder runs
  `Node::run_rx_loop` or `run_rx_loop_with_shutdown` (`dataplane/`), a
  `select!` loop that holds `&mut Node` and handles every packet, control
  request and timer. Handlers are `impl Node` methods spread across the
  files and subdirectories here; none takes a lock on node state.
- **The tick.** Once per `TICK` (1 s, in `mod.rs`, fixed because the link
  rekey cutover must happen within a second) the loop runs its maintenance
  pass (`Node::tick` in `dataplane/rx_loop.rs`): timeouts, rekey and path
  polls, tree and filter checks, heartbeats, lookups, discovery and
  peering retries, statistics and snapshot publication.
- **Off-loop work.** Work that need not touch node state runs elsewhere
  and reports back on a channel the loop drains: the encrypt and decrypt
  worker pools (Unix), each transport's own tasks, the netmon detector
  (`netmon/`), the control socket's read handle, which renders `show_*`
  queries from published snapshots (`runtime/published.rs`) and the
  lock-free `MetricsRegistry`, and the IPv6 adapter (`crate::ipv6tun`), linked
  through `handlers/host_link.rs`.
- **Inbound path.** Transport packet, phase dispatch, link handshake
  (`handlers/handshake.rs`) or frame decryption (`dataplane/encrypted.rs`
  or a decrypt worker), link message dispatch, then tree, filter, MMP,
  lookup, path or session handling, or forwarding.
- **Outbound path.** A host packet arrives from the adapter or an
  app-owned TUN, is resolved through the identity cache, sealed by its
  end-to-end session (`session/`, `handlers/session/`), routed
  (`find_next_hop`, the routing core), sealed again by the next hop's
  link and sent (`send_via` in `mod.rs`), by an encrypt worker when one
  is running.

## Files

- `mod.rs`: `Node` and its fields, `NodeError`, `NodeState`, `TICK` and
  `REKEY_JITTER_SECS`, the constructors (`with_identity`, which builds every
  node and takes every setting from the config; `new`, which takes the identity
  from `Config::create_identity`; and `leaf_only`), accessors and counters,
  link, handshake, peer and session bookkeeping entry points, the pending-packet
  accessors, routing reads (`find_next_hop`; `preview_next_hop`,
  which picks a hop for a diagnostic without touching the coordinate cache; the
  `NodeRoutingView` seam handed to the routing core), snapshot publication, the
  app-owned TUN, UDP socket and BLE radio seams, and the link send path
  (`send_via`, `send_path`, `send_nowait`).
- `context.rs`: `NodeContext`, the effectively immutable fields
  (configuration, identity, startup epoch, limits) behind one `Arc`. It is
  their only store; a change builds a new context and swaps the `Arc`. It
  also caches `keys`, the keypair and startup epoch as the rekey machines
  take them, which `replace_context` rebuilds after every change; the
  frame paths lend it instead of copying the keypair per frame, and
  `rekey_parity.rs` shows a changed epoch reaching a link rekey msg1.
- `acl.rs`: peer access control from `peers.allow` and `peers.deny`, keyed
  by npub or alias, evaluated in TCP Wrappers order (allow first, then
  deny, else allow), with the reloader the tick calls.
- `order.rs`: the macros `mark!` and `ordered!`, which name each step of
  the tick, of the receive loop's arms, and of a start and a stop. In a
  test build they write to a thread-local list that `tests/order.rs`
  compares with the written order; in any other, `mark!` is empty and
  `ordered!` is the expression it wraps. `act!` does the same as `mark!` for
  what is done to a peer's connections: each connect, mark and failed dial,
  while the loopback transport writes down the sends and the closes, and for
  what the node changes only in what it holds as a peer or a handshake ends
  (`Inner`), and `tests/settle/orders.rs` compares them with its lists. The rest of the file
  (the marks, the acts, the two lists, and what a test needs to make every arm
  of the loop ready) exists only in test builds. `mod.rs` declares it first, so
  the macros are in scope in every module here.
- `work.rs`: the work queue, what is left to do of the event being handled. A
  part of the node that only decides returns the effects it asks for as a list,
  and `run` carries them out one at a time, handing each one's answer to the
  part that asked before anything else runs, and finishing what that leads to
  before the effects that were waiting. An event raised while an effect is
  carried out is finished before that effect is answered. The queue is `Node`'s
  `work` field and is empty between events, a dropped or panicking one included;
  the module doc names the one exception. It knows no kind of effect or answer:
  a `Shell` names them, and its `Plain` bound keeps channels, closures, locks and
  transport and task handles out of an effect; its doc names what the bound lets
  through. Its tests are `tests/work.rs`.
- `effects.rs`: `NodeEffect`, every effect an owner asks the node for, `Asker`,
  the owner its answer goes back to, `Answer`, what came of it, and the node as
  the queue's `Shell`, which passes each on to the handler file that carries it
  out. The core's `LookupEffect` and `LookupStep` have their names on the host's
  clock here. A flush of the packets held for the IPv6 adapter is not among them:
  it is on the path of a packet, and `handlers/session/hold.rs` carries it out in
  place. Its test is `tests/effects.rs`.
- `probes.rs`: `Probes`, the owner of the `probe` diagnostic's jobs and of the
  claims that let one probe at a time open a session to a target. As with the
  lookups, the fields are private and it only decides, on the stage machine of
  `fips_core::proto::probe`: it is told what came of what it asked for
  (`ProbeAnswer`, with what the shell read of the node as `Seen`), and returns
  `ProbeEffect`s. It refuses a probe past the limit on those in flight, and
  decides whose session a probe may remove. A job stays in it
  while its effects are carried out, so one whose event is dropped goes on at
  the next tick. `handlers/probe.rs` calls it and carries the effects out; the
  control socket's report reads a job (`ProbeJob`). Its tests are
  `tests/probes.rs`.
- `names.rs`: `Names`, what the node calls the others: the host map and the
  display name each peer was given (its alias or short npub). A name shown is
  the host map's first; the periodic metrics lines and a removed peer's metrics
  teardown lines take the given name alone. The rules past these two are in
  `Node::display_name`.
- `reloadable.rs`: the `Reloadable` trait, an `ArcSwap` snapshot with one
  writer through `&mut Node` and lock-free readers, and the host map
  reloader. Its module doc says which resources are deliberately not
  `Reloadable`.
- `identities.rs`: the node's side of the identity cache, whose owner is the
  core's `IdentityCache` (`fips_core::node::identities`). It hands the cache
  each event with the clock, the configured size and the keys sessions have
  proven, and tells the IPv6 adapter of the keys the cache says the node can or
  can no longer route to. This goes past the work queue, because telling the
  adapter is not waited for and has no answer.
- `path_mtu.rs`: the node's side of the path MTU of each destination, whose
  owner is the core's `PathMtus` (`fips_core::node::path_mtus`): the seeding of a
  direct peer's entry from its link (`seed_path_mtu_for_link_peer`, `seed_mtu`),
  and its release when a path or a session is gone (`path_mtu_lookup_release`),
  after which a peer whose link is up is seeded again. As with the keys, what
  changes is told to the IPv6 adapter at once. Also the size a direct link
  carries (`effective_mtu`, `next_mtu`, the latter also as a function of the
  peers and transports alone, for the lookups' view), and the lowering of the
  sessions routed over a link (`tighten_via`). The seed's log lines name
  `fips::node::handlers::lookup` as their module, and a release's names
  `fips::node`.
- `tree.rs` and `bloom.rs`: sending and receiving TreeAnnounce and
  FilterAnnounce, with root refresh, rate-limited propagation and debounced
  filter announces.
- `encrypt_worker.rs` (Unix): the off-loop FMP encrypt and UDP send pool.
  The loop hands each worker a prepared job (reserved counter, built
  buffer, cipher, socket, destination) and the worker seals and sends with
  `sendmmsg` or UDP GSO, never touching `Node`. A frame it gives up on has
  its counters recorded through `unsent.rs`. Its tests are partly inline
  and partly `tests/encrypt_worker.rs`.
- `unsent.rs`: the link and session counters the node used for frames
  that never left it (a failed send, or a frame a worker gave up on),
  carried to the MMP state measuring their epoch so a report does not read
  them as path loss. A failure on the loop pushes its record at once; a
  worker pushes through the note its job carries. The node reads the queue
  before it judges a ReceiverReport and on the MMP report tick, and drops a
  record whose epoch MMP no longer measures. A link record is also given to
  the filter and tree announce tracking, so an announce whose own frame
  never left is resent rather than confirmed.
- `decrypt_worker.rs` (Unix): the off-loop FMP and FSP decrypt pool. Each
  worker owns its sessions' ciphers and replay windows outright; dispatch
  is by a hash of the session key, so a session always lands on one
  worker. Only bulk data is handled there; everything else bounces back to
  the loop. Its tests are partly inline and partly `tests/decrypt_worker.rs`.
- `worker_set.rs` (Unix): the threads behind a pool and whether each is
  still running. It reports facts; `lifecycle/workers.rs` decides what a
  loss means.
- `stats.rs` and `metrics.rs`: counters. `NodeStats` holds the handshake, MMP
  and transport families as plain `u64` on the loop, and `Sessions`
  (`session/`) the session family in the same way;
  `MetricsRegistry` holds the forwarding, discovery, tree, bloom,
  congestion, error, native and dataplane families as atomics, readable
  off the loop. An owner in the core counts in it through
  `fips_core::utils::counts::Counts`, as the lookups and the held native
  datagrams do.
- `reject.rs`: `RejectReason`, the typed reason every silent rejection
  records through `NodeStats::record_reject`, or by its family's own for the
  families counted elsewhere, so operators see what is
  rejected in the counters rather than the logs.
- `diag.rs`: the shared field vocabulary of diagnostic log lines, so two
  nodes' logs about one link can be joined, and the log budgets that bound
  per-packet lines.
- `peer_budget.rs`: token budgets keyed by the authenticated link peer,
  the one value a sender cannot mint, for routing-error emissions and
  coordinate-hint cache space.
- `rate_limit.rs` and `stats_history.rs`: crate-private aliases of the
  `fips_core::node` limiters and stats history with the clock fixed to
  `HostClock`. Their public types are named by their `fips_core` paths.
- `handoff.rs`: `EstablishedTraversal` and `BootstrapHandoffResult`, the
  hand-over of a UDP path a rendezvous beside the node hole-punched;
  `lifecycle/` adopts it, `adopt_traversal` for the node's own rendezvous
  and `Node::adopt_established_traversal` for an embedder's.

## Subdirectories

- `dataplane/`: the receive loop, the tick, phase dispatch, the
  established frame path, the link message router and forwarding.
- `handlers/`: per-message and per-timer behaviour: handshake, session,
  rekey executors, MMP, lookups, multipath, the IPv6 adapter link, the
  native API, probes, redials, timeouts and the network change reaction.
- `lifecycle/`: start, stop and drain under the sans-IO supervisor, the
  outbound dial, and the discovery polls.
- `peering/`: the sans-IO reconciler that decides which peers to dial, and
  its driver.
- `runtime/`: the node's plumbing beside its protocol state, in parts with
  private fields: the seams an embedder or a test arms before a start, the
  Nostr and mDNS rendezvous, the crypto worker pools with the channels their
  workers answer on, the IPv6 adapter's handles and the node's side of the link
  to it, the transports, the packet channel and other channels the receive loop
  reads, the network change detector's task and trigger, and the snapshots the
  control socket's queries answer from. The peer access list (`acl.rs`) is held
  there as it is.
- `settle/`: one owner per per-peer map, the transition table of what each
  change to a held peer does to its state, the executor of the settlement
  core's plans, and the live audit.
- `session/`: the end-to-end sessions: the table of them, an entry and its rekey
  machine.
- `netmon/`: detection of a change in the host's network attachment.
- `tests/`: node-level tests on real nodes.

Each has its own README.

## Rules for this level

- `NodeContext` is the only store of the fields it bundles. `Node` must
  not declare a field of the same name; `testing/check-node-context.sh`
  checks the struct declaration and runs in local CI and GitHub CI.
- Every per-peer map is a wrapper from `settle/` with no `DerefMut`; a
  write goes through the writer named for its event. Node entry points
  that can change those maps end with `audit_live`, which checks them in
  a debug build.
- Decisions belong to the cores. A new rule about when to rekey, which
  path to use, how to settle a crossing or where to route goes in the
  core, and the shell here carries out its outputs. One about a lookup goes in
  its owner, `fips_core::proto::lookup::Lookups`, and one about a probe in
  `probes.rs` or the stage machine under it, never in the handler that carries
  out what it asks for.
- Timers that must not move with a system clock step (handshake legs,
  the peering retry schedule, held LAN candidates, the link rekey
  machines) read a monotonic clock; check which clock a timer reads before
  changing it. The routing tables (the coordinate cache, the routing-error
  limits, the PathBroken quorum, lookups and the path MTUs learned from
  them) and the native API's pending flows read `Node::route_now()` (`mod.rs`), the
  host's monotonic clock, and the control socket shows their times as
  Unix milliseconds through `crate::time::shown_ms`.
- The order of the tick, of the receive loop's arms, and of a start and a
  stop is written down in `tests/order.rs`. A new step carries a mark, at
  the entry of its own method or around the call, never beside it: a mark
  beside a call stays put when only the call moves. A mark moves with its
  step. In the tick a step is around one call and has that method's name.
  Editing a list there says the behaviour changed.
- Test-only switches use `node_fault!` (defined in `../lib.rs`), which is
  the literal `false` outside test builds and the `test-hooks` feature.
- New unit tests go in a `tests/` file or a module's own test file, never
  in a new inline `mod tests` block. Several files here (`acl.rs`,
  `diag.rs`, `encrypt_worker.rs`, `metrics.rs`, `peer_budget.rs`,
  `reject.rs`, `reloadable.rs`, `stats.rs`, `worker_set.rs`, and parts of
  `decrypt_worker.rs` and `mod.rs`) still carry older inline blocks.
- Keep the file and subdirectory lists in step with the directory.
