# crates/fips/src/node/tests

Tests of the node as a whole: real `Node` values, usually several of them
joined over the in-process loopback transport, driven packet by packet or
through their receive loops. The module is `node::tests`, declared
`#[cfg(test)] mod tests;` in `../mod.rs`, so every file here is a child of
`node` and reaches its private items. The tests run with the crate's
library tests (`cargo test --lib`, or nextest), named
`node::tests::<file>::<test>`.

Unit tests of a single node module live beside that module instead (for
example `../settle/tests/`, `../peering/tests/`, `../dataplane/tests/`,
`../netmon/tests.rs` and
`../session/tests.rs`). Seven files here are not node-level tests but unit
tests of a module in the parent directory, declared from that module with
`#[path]` and not from `mod.rs`: `decrypt_worker.rs` (from
`../decrypt_worker.rs`), `encrypt_worker.rs` (from `../encrypt_worker.rs`),
`effects.rs` (from `../effects.rs`), `names.rs` (from `../names.rs`),
`probes.rs` (from `../probes.rs`), `reloadable.rs` (from `../reloadable.rs`) and
`work.rs` (from `../work.rs`).

## How the tests run

- **Declaration.** `mod.rs` declares every other file. Some are gated:
  `ble.rs`, `ble_address.rs`, `ble_lifecycle.rs`, `ble_queue.rs` and
  `claim_dials.rs` on `cfg(ble_available)` (set by `build.rs` where a BLE
  backend exists), `claim_slots.rs` and `tun_warning.rs` on Linux, `status.rs`,
  `link_bench.rs`, `refused_start.rs`, `second_start.rs` and
  `session_packets.rs` on Unix, and
  `instr_capture.rs` on the `profiling` feature.
- **nextest groups.** `.config/nextest.toml` runs three groups one test at
  a time. `node-synthetic` holds the modules that open a real socket (a
  UDP, TCP or Ethernet transport, an OS socket, or a node's `start()` or
  receive loop, which binds the control socket's shared default path);
  `node-settle` holds `settle` and `path_control`, whose sockets carry no
  lone one-shot msg1 and bind no control socket, so they run beside
  `node-synthetic` (the `settle` README lists what they may open);
  `node-large` holds the 100-node tests, which take
  `lock_large_network_test()` from `spanning_tree.rs`. Everything else
  runs in parallel. `testing/check-node-test-groups.py` recomputes the
  membership from the modules `mod.rs` declares and fails when a socket
  module is missing from the group list, so a module that starts opening a
  socket must be added to the filters there.
- **Ignored tests.** Every `#[ignore]` test is listed in
  `testing/ignored-tests.txt` with its class, and checked against the
  source by `testing/check-ignored-tests.py`.

## Shared fixtures

- `mod.rs`: besides the declarations, the helpers most files use:
  `make_node` and its variants (`make_node_with`, `make_healthy_node`,
  which reaches `Full` health on `start()`, and the `max_peers` and
  `max_links` forms; the node's configuration is fixed at construction,
  so a test sets limits on the `Config`), identities and addresses,
  `timeline_ms` (a per-test timeline that advances the test clock), keyed
  peers and handshake legs (`keyed_peer`, `outbound_leg`, `inbound_leg`,
  `seed_completed_connection` and its forms), `start_link_rekey`,
  `prove_leg`, `refusals` (every msg1 refusal counter summed), and
  helpers for connected UDP sockets and encrypt pools with a dead worker.
- `spanning_tree.rs`: besides its own tree convergence tests, the
  multi-node harness the other files import: `TestNode`,
  `make_test_node` and its MTU and config forms, `node_as` (a test node
  with a given identity), `ordered_ids` (two identities in a requested
  node-address order, without redrawing), the shared
  `LOOPBACK_REGISTRY`, `initiate_handshake` and `dial_at` (both connect
  the transport and wait for the connection before they send msg1),
  `process_available_packets` and `drain_all_packets`, loopback taps,
  delays, aliases and silenced links, `unplug` and `plug` (an address taken off
  the registry, so a send to it fails, and put back), `restarted_node`, `run_tree_test`,
  `converge_nodes`, `verify_tree_convergence`, `cleanup_nodes`, and
  `lock_large_network_test`.
- `bloom.rs` exports the P, M, C filter fixture (`flip_fixture`) that the
  other `bloom_*.rs` files use; `paths.rs` exports the multipath helpers
  (`enabled`, `disabled`, `second_transport`, `take_packets`, `hand`,
  `cross_move`) that the other `path_*.rs` files use.
- `dialer.rs`: `Dialer`, a hand-made dial from one node's identity that
  keeps its handshake state, so a test can send frames under the session
  it opens, which a replayer of the same msg1 could not, and read the
  frames the responder sends back on it.
- `link_index_audit.rs`: `audit`, which checks a node's session-index map
  and allocator against each link's rekey machine and panics on a
  mismatch; `settle/audit.rs` runs it on every node.
- `survivors.rs`: the scans that keep removed code out of fips-mesh
  (the replaced rekey shells of both layers, and handling of the two
  cross-connection promotion results). Its `sources` and `label` walk the
  `.rs` files of a source tree, skipping `tests` directories and test
  files, and are reused by `../settle/tests/scans.rs` and `remove.rs`.

## Files by subject

Each file's module doc states what it covers, often with the FRC
it holds the node to. In outline:

- **Node basics, lifecycle and control:** `unit.rs` (construction, the
  receive loop, promotion and retry, no traversal cooldown from an outage
  of the relays, `transport_mtu`, the IPv6 minimum, the outbound admission
  gate, the app-owned BLE radio seam, crypto worker liveness),
  `control.rs` (the control API's `connect` and `disconnect`),
  `update_peers.rs`, `retry_limit.rs` (the retry limit a configured peer
  is held to by its `auto_reconnect`, through the start-up dial and the
  retry-dial tick), `retry_rounds.rs` (retries counted once per dial
  round, however many addresses the round dialed), `npub_spelling.rs`,
  `acl.rs`, `status.rs` (the IPv6 adapter's status socket beside the
  control socket, and `show_status`'s `published_at_ms` at the control
  socket: it advances while the receive loop runs and holds once the loop
  stops, while the socket still answers),
  `second_start.rs` (a node stopped and started again: whether its receive
  loop reads what the second start's decrypt workers return, and whether a
  new peer's packet reaches its app, with a node started once and a restart
  with no decrypt worker as controls; the same after a restart with the
  decrypt workers turned off, and after a stop with a linked peer on a fixed
  UDP port; and whether a stop has freed that port when it returns, with a
  send still holding the listen socket, a peer's connected socket, or that
  of a peer already removed),
  `refused_start.rs` (a start refused after its transports came up: the
  state it ends in and whether the transports are closed),
  `health.rs` (what a node may do while `Faulted`; a start publishes its
  health once, counting an interface edge
  that comes after its last child; reading the queued edges at a start
  publishes nothing, while the receive loop publishes the health of each edge
  it reads; a stop and a drain forget which children had failed or were
  absent; and, on real UDP, a transport that stops listening is logged and
  published once, as `Degraded` beside another and as `Faulted` when it was
  the last, after which the node still runs its loop, retries, answers
  `show_status`, drains, stops and starts again, while a node that only dials,
  waits for its interface or drains reports nothing),
  `link_created_at.rs` (the creation time `show_links` reports),
  `tun_warning.rs`, `app_tun.rs` (the app-owned TUN, and the order in which a
  node dropped without a stop drops its adapter, its transports and its packet
  channel), `host_link.rs` (the IPv6 adapter link), `dns_mesh.rs`,
  `udp_dns.rs`, `udp_family.rs` (the UDP instance a numeric address is dialled
  on: a dual-stack `[::]` one takes an IPv4 address where no IPv4 one is up; and
  a new peer found by mDNS, from the instance bound to its advert's interface),
  `udp_iface.rs` (a UDP
  instance whose interface is missing at start), `advert_dial.rs` (an
  open-discovery advert's host name dialed only at an address the advert
  endpoint rule admits, by the retry schedule and by the fallback after a
  failed NAT traversal), `advert_lookup.rs` (a dial of a `via_nostr` peer
  waits on no relay; an advert that arrives is dialed at once, beside
  a dial in flight or a quiet link, by making the retry due, or itself when
  retries are off, but not while the node drains; and a peer with no address
  yet is warned about once a fetch has come back without its advert, not at
  the dial that starts the first fetch),
  `bootstrap.rs` (the
  hole-punched traversal hand-over and its adopted transports, which take the
  operator's UDP settings but not its interface, one adopted by a node with no
  listener left, a traversal
  that finishes while the peer is being dialled in another way, the inputs
  the node pushes to the Nostr engine, and LAN advert dials), `startup_sweep_clock.rs`,
  `instr_capture.rs`, `task_wait.rs` and `order.rs` (the steps of the tick,
  the arms of the receive loop and the steps of a start, a stop and a
  drain, each compared with a written list through the marks of
  `../order.rs`, with the lifecycle's log lines by level, target and
  message; that a passed drain deadline still waits for an arm that is
  ready and for a tick due with it; that the loop of a node never started
  reaches its tick; that each step of the tick is named
  after the method it calls, read from the source; the steps inside an adapter attach and detach, a
  failed adoption of a traversal and the start of Nostr rendezvous; and a
  stopping node's peer hearing of it. The start, stop and drain of a node
  with the full set of children run on Linux alone; the start and stop with
  no TUN or DNS child, the start with no transport and the loop's arms on
  Unix; the rest everywhere).
- **Link handshake and admission:** `handshake.rs`,
  `establish_chartests.rs` (characterization of the inbound msg1
  branches), `handshake_lines.rs`, `forged_initial_msg2.rs`,
  `msg2_refused_reads.rs`, `crossed_dial.rs`, `stored_msg2.rs`,
  `stored_msg2_install.rs`, `second_path_msg1.rs`, `silent_backoff.rs`,
  `silent_replay.rs`, `discovery_msg1_cap.rs`, `claim_dials.rs`,
  `claim_slots.rs`, `lan_label.rs`, `link_setup_diag.rs` and
  `dial_ends.rs` (what a dial or an answer that comes to nothing leaves: the
  retry counted once its round has ended, the adopted transport left to the
  sweep of unused ones, and the link ids drawn).
- **Restarts, roaming and redials:** `peer_restart.rs`,
  `restart_dial.rs`, `restart_replay.rs`, `roam_gates.rs`,
  `roam_redial.rs`, `roam_rekey_unseen.rs`, `roam_replay.rs` and
  `redial_loop.rs` (the redial-loop rule: an emulated peer whose redials
  keep replacing its peering while its session frames cannot be read is
  disconnected and barred at the fourth, its msg1s, its msg2s and this
  node's dials to it refused until the bar lapses or is cleared; one whose
  redials alternate transports every 20 s with no session traffic, the
  field shape, is barred at the sixth, with multipath off and on at the
  node, as is a master peer failing over between transports a sixth time
  within ten minutes; five alternating swaps, alternating swaps eleven
  minutes apart, and a same-transport swap or an adoption between
  alternating ones restart nothing early; master peers that fail over five
  times or roam on one transport every 20 s with their own traffic, and a
  peer whose unreadable frames a transit peer forges, are never barred).
- **Link rekey:** `rekey_answer.rs`, `rekey_attempt_ceiling.rs`,
  `rekey_clock.rs`, `rekey_cutover_ceiling.rs`, `rekey_cutover_index.rs`,
  `rekey_msg2_cap.rs`, `rekey_parity.rs` and `link_session_diag.rs`.
- **Receive path and liveness:** `decrypt_failure.rs`,
  `decrypt_forged.rs`, `decrypt_replay.rs`, `short_plaintext.rs`,
  `connected_udp.rs`, `rx_stall.rs`, `multi_path.rs` and
  `multi_path_handshake.rs` (index-only demux), `heartbeat.rs`,
  `link_dead_floor.rs`, `disconnect.rs`, `netmon.rs` (the reaction to a
  network change), `mmp_accounting.rs` (what a link's MMP takes from
  the peer's reports, and what it leaves out of loss), `mmp_chartests.rs`
  (the report handlers, and the name their metrics lines carry) and
  `traffic_diag.rs`.
- **Tree, filters, routing and lookups:** `spanning_tree.rs`,
  `tree_gate.rs`, `tree_send_failure.rs`, `tree_mtu.rs` (TreeAnnounce
  sends the link refuses as too large), `tree_distance_json.rs`
  (`show_tree`'s distances readable by an `i64` JSON reader), `bloom.rs`,
  `bloom_echo.rs` (the child echo guard at one node), `bloom_moved.rs`
  (whole meshes ticked for 40 simulated seconds after a link is lost and a
  region moves under another child, once or back and forth, or after two are
  and two regions trade places: every node can be looked up again within 25 s,
  and no region is taken for a return; the random meshes are ignored as
  long-running), `bloom_loop.rs` (a mesh in which one node goes on taking a
  peer that moved away for its child, with entries leaving and joining every
  second: nothing that left goes round, with the guard at that node or at the
  root alone), `bloom_hold.rs`, `bloom_mtu.rs`, `bloom_pacing.rs`,
  `bloom_poison.rs`, `bloom_send.rs`, `routing.rs`, `forwarding.rs`,
  `coord_forgery.rs`,
  `coord_ttl_floor.rs`, `discovery.rs`, `lookup_echo.rs`, `lookup_floors.rs`
  (a request remembered for at least 10 s and a retry refused for at most
  2 s, whatever is configured), `lookup_sends.rs` (a copy of a request that
  cannot be sent among several, two retries in one tick, a retry and a lookup
  given up in one tick, a first attempt and a retry nobody was asked for, the
  settings a request goes out with, that a refused lookup allocates nothing, and
  when the lines about a full lookup table come),
  `lookup_answers.rs` (what an accepted answer changes beyond the route: the
  open session's coordinate warmup and the key cache) and
  `route_clock.rs` (the routing tables and pending native flows against
  steps of the wall clock, and the Unix-millisecond times the control
  socket shows for them).
- **End-to-end sessions:** `session.rs` (the largest file),
  `session_peer_coords.rs`, `session_admission.rs` (the node's own sessions
  held to the session table cap and not to the half-open share that bounds
  received setups), `session_handshake_size.rs` (a handshake message of the
  wrong size dropped before the session table is asked), `session_steps.rs`
  (what a step does first, where that is what it is for, and when a session says
  that it is up and is told of as gone), `session_packets.rs`
  (what a data message allocates each way, and what one sent from the hold does,
  that a frame moves its session to new
  keys before it is delivered, the size a session's own message is known by, and
  the counters a message that cannot leave spends and records),
  `session_idle_floor.rs` (an idle session held for at
  least 90 s, whatever is configured), `nested_signal.rs` (no routing signal
  answers a routing signal), `fsp_envelope.rs`, `held_tun.rs` (host packets
  held behind a lost route or a session in setup, their release, what is left
  of it when a send fails, and their end with an idle session), `held_native.rs`
  (what a flush of held native datagrams does when one of its sends fails or its
  event is dropped while one is out, the last for the host's packets too, and
  that a flush with nothing held allocates nothing) and `native_mtu.rs` (the
  native API's payload bound against a session's path MTU).
- **Multipath:** `paths.rs`, `path_accept.rs`, `path_control.rs`,
  `path_intake.rs`, `path_kinds.rs`, `path_load.rs`, `path_narrow_hop.rs`,
  `path_padding.rs`, `path_score.rs`, `send_report.rs` (also what a refused
  frame, rekey prompt or message on a redial's leg spends of its epoch's
  counters, and what it records as never sent) and `ble_queue.rs`.
- **Transports at node level:** `tcp.rs`, `late_connect.rs` (a TCP connect
  that opens after the node has given its dial up, or whose connection has
  closed again before the node looks), `ble.rs`, `ble_address.rs`
  (which radio and which link address a configured BLE peer address
  resolves to) and `ble_lifecycle.rs`.
- **Diagnostics:** `probe.rs` (probes of a direct peer, and of a target two
  hops away that only a lookup finds).
- **Measurements:** `link_bench.rs` (the instructions and time one frame
  costs the node's loop to send, receive and forward, inline and with crypto
  workers, session data by each door it comes in by among them, and the host's
  over a transport that refuses most sends, so that they are held and sent from
  the hold; an ignored test run by hand in a release build, whose module doc
  gives the command and the environment variables). The node calls its
  `added_clones` in `send_frame`, `process_packet` and
  `send_by_worker`, in test builds only, so a run can add
  clones to each frame and show what the measurement notices. It calls the
  node's methods and names no field of `Node`, so that one copy of the file
  can measure two builds whose fields differ.
- `settle/`: peer settlement on real nodes (crossings, restarts, rekey
  moves, the shell audit); its own README describes its files.

## Rules for this level

- A new node-level test goes in the file for its subject, or a new file
  declared in `mod.rs`; it does not go in an inline `mod tests` block in a
  source file.
- A module that opens a real socket, or starts a node or its receive loop,
  must be in the `node-synthetic` filters in `.config/nextest.toml`;
  `testing/check-node-test-groups.py` fails until it is. `settle` and
  `path_control` are the exception: they are in `node-settle`, and the
  guard holds them to the socket kinds that group allows.
- Prefer the loopback transport and the test clock (`crate::time`) over
  real sockets and real time; tests that drive a node on a frozen clock
  call `Node::tick` to run its timers in the daemon's order.
- Keep the shared fixtures in `mod.rs` and `spanning_tree.rs` rather than
  copying them into a new file.

## Known gaps

- No node test starts a node whose TUN device opens but whose TUN threads do
  not start. `refused_start.rs` reaches the other two places where `start()`
  gives up partway; this one needs a real device.
- No node test checks what the start of the Nostr engine (`Child::Nostr`
  in `lifecycle/mod.rs`) leaves in the engine. `order.rs` shows that a start
  calls `install_advert_protection` and `install_offer_peers`, and in which
  order; the restart tests in `bootstrap.rs` check what the two install,
  but call them themselves. Without the offer peer set, a node under
  `configured_only` or `disabled` drops every traversal offer, configured
  peers included, until its first tick pushes the set.
- `order.rs` cannot reach a TUN that opens (it needs privileges) or mDNS (it
  needs multicast), and says nothing about how long a later arm of the
  receive loop waits, or about the order inside any other step. On Windows
  it checks the tick, the adapter's attach and detach, the failed adoption
  and the start of Nostr rendezvous, but no whole start, stop or drain and
  not the arms of the receive loop.
