# crates/fips/src/node/handlers

Per-message and per-timer behaviour of the node, as `impl Node` methods:
the link handshake and promotion, the end-to-end session layer, both
layers' rekey executors, MMP, lookups, the path machines' executor and
operator view, the IPv6 adapter link, the native API, probes, redials,
timeouts and the reaction to a network change. The module is
`node::handlers`, private to `node` (`mod handlers;` in `../mod.rs`, which
re-exports `rekey::REKEY_HANDSHAKE`).

## How this level relates to the others

- **Who calls in.** The receive loop (`../dataplane/`) calls the message
  handlers: `process_packet` sends msg1 and msg2 to `handshake.rs`,
  `dispatch_link_message` sends MMP reports, lookups and path messages
  here, and `handle_session_datagram` hands locally addressed datagrams to
  `session.rs`. The loop's `tick` calls the periodic methods
  (`check_timeouts`, `drive_peer_timers`, `poll_link_rekeys`,
  `poll_session_rekeys`, `check_mmp_reports`, `check_link_heartbeats`,
  `check_pending_lookups`, `poll_probes`, `publish_mtu`,
  `sweep_identities` and others), and its other arms call `path_tick`,
  `handle_net_change`, `handle_datagram`, `handle_native` and the control
  requests served on the loop.
- **Who decides.** Most decisions are not made here. The link and session
  rekey machines (`fips_core::proto::rekey`), the link path machine
  (`fips_core::proto::path`), the settlement core
  (`fips_core::proto::settle` through `../settle/`), the lookups
  (`fips_core::proto::lookup::Lookups`), the probes (`../probes.rs`, on
  `fips_core::proto::probe`; fips-mesh names both cores through
  `crate::proto`, its re-export of `fips_core::proto`) and the native
  registry (`crate::native::link`) decide; the files here read the clocks
  and the node's state, step those machines, and carry out the outputs they
  return. Per-peer map writes go through the owners in `../settle/`.
- **What it builds on.** A peer's state is `crate::peer::ActivePeer`
  (`crates/fips/src/peer/`); a session's is `../session/`'s `SessionEntry`.

## Files

- `mod.rs`: the declarations and their visibility, with a comment on each
  less obvious one.
- `handshake.rs`: the link (FMP) Noise handshake. `handle_msg1` classifies
  the source before any crypto (established link or stranger,
  `should_admit_msg1`, `msg1_waiver`, the rate limiter, the silent-session
  back-off `refuse_silent`), steps the settlement core, answers on the
  right route (`answer_msg1`, `send_answer`) and promotes
  (`promote`, `install_handshake`). `handle_msg2` completes an outbound
  dial. A same-epoch msg1 from a held peer off its link goes to
  `redial.rs`. Each refusal keeps its own reject counter
  (`msg1_reject`, `msg1_refusal`), and repeated handshake lines are logged
  three times per session, then counted (`shown`, `log_withheld`).
- `redial.rs`: a held peer's msg1 from another address is answered by a
  leg beside the held peering (`arm_redial`); the first frame that
  authenticates under the leg's session replaces the peering
  (`redial_frame`, `settle_redial`, `swap_redial`), keeping the identity's
  tree declaration and filter. A leg no frame proves is reaped at the
  handshake timeout. The module doc explains why the wire cannot tell a
  roaming peer from a replayer until a frame arrives. At the proof the
  node hands the core what it saw of the peer's end-to-end traffic since
  its last promotion (`Swapping`), and when the core refuses the proof as
  a redial loop, by either rule, `bar_redial` logs the trip with the rule
  that tripped and counts it by rule, sends `Disconnect` on the leg
  (`send_on_leg`) and the held link, and removes the peer as an operator
  disconnect does (`admin_removal`, in `../lifecycle/`).
  `handshake.rs` refuses a barred peer's msg1 and its own dial's msg2
  (`refuse_barred`), and `session.rs` counts each held peer's readable and
  unreadable session frames on its entry (`note_session`).
- `session.rs`: the end-to-end (FSP) layer: dispatch of locally delivered
  session payloads by phase (SessionSetup, SessionAck, SessionMsg3, data,
  and the CoordsRequired, PathBroken and MtuExceeded signals), session
  admission (the table cap for every session, the half-open share for
  received setups only), initiation,
  sending data, the shim port (256) used by the IPv6 adapter, session
  messages and CoordsWarmup, datagram routing, the routing hold and the
  held TUN packets queued while a destination is looked up or while a
  session that lost its route looks it up again, and the node's
  clocks (`now_ms`, `session_now`, `interval_ms`, `settle_now`,
  `leg_stamp`). Its inline `held_tests` module covers the hold logic.
- `rekey.rs`: the executors of the link and session rekey machines:
  `link_params` and `session_params` map the configuration onto the machines'
  parameters; `poll_link_rekeys` and `poll_session_rekeys` poll them on the
  tick; `step_link` and `link_frame` step a link's machine with the node's
  cached keys and open buffer, `link_frame` answering a frame in steady state
  as its delivery alone, and `sync_epoch` holds the settlement core at the
  epoch the machine judges the peer by after either; `run_link_step` (which
  returns at once for an empty step), `run_link_outputs`,
  `run_session_outputs` and `send_rekey_message` carry out what they ask for;
  `poll_overdue` polls a session whose deadline has passed before a setup is
  stepped into it. `link_silence_ms` is the longest silence the node tolerates
  on a link, and stream transports' inbound idle timeout is set from it, but
  never below 64 s (`inbound_idle_timeout`).
  `REKEY_HANDSHAKE` (30 s) caps a link rekey attempt whatever the configured
  handshake timeout says, because a peer holding a pending rekey assumes an
  unanswered attempt is given up within it.
- `mmp.rs`: SenderReport and ReceiverReport handling, periodic report
  generation and operator logs, heartbeats, and the removal of a peer
  whose link is dead or whose bundle has no path left
  (`check_link_heartbeats`, `route_link_dead`).
- `lookup.rs`: the node's side of the lookups that the core's `Lookups` decides:
  starting, retrying and giving up one, passing on or answering a LookupRequest,
  and passing back a LookupResponse or acting on one this node asked for.
  `maybe_initiate_lookup`, `check_pending_lookups`, `handle_lookup_request` and
  `handle_lookup_response` build its `View` (the peers and their link sizes, the
  tree place, what is concluded about the tree children's filters and the
  identity), hand it the event and the node's counters, and run what it asks for
  through the work queue. `carry_lookup` carries each
  effect out, the writes of an answer to the coordinate cache, the path MTU map
  and the session among them, and `log_lookup` has the text of nearly every
  line. A lookup that is refused asks for nothing: its line is logged and the
  queue is not run.
- `path.rs`: the node's side of each link's path machine (FRC-1203):
  transport facts and parameters (`path_params`), path messages
  (`path_message`), the executor of the machine's decisions (`step_path`,
  `release_path`, `drain_closes`), the path tick, which runs only while some
  link has work (`armed`), and the local transport events the machines hear
  (carrier, read for each link where `carrier_uses` says, interface
  presence, transport removal, and through `send_failed` an unreachable send
  or one that found its connection gone). With multipath disabled nothing is
  armed and no carrier watcher is opened.
- `path_intake.rs`: turns what the node's sources say about a linked
  peer's addresses (beacons, configuration, Nostr adverts, mDNS) into the
  path machine's `Candidate` and `Unlisted` inputs, tracking per feed what
  it lists (`Listings`). A feed's repeat of an address it lists offers
  nothing, so an address a peer comes back to is offered again only
  because the listing learned that it had gone: from the mDNS browser
  (`withdraw`), or, for an address the peer is heard from, from the end or
  the move of the link's path there (`left`). Both are limited in how
  often they offer one address. Runs only with multipath enabled, except
  `mdns_lane`, the choice of the UDP instance an mDNS advert is dialled from
  or is a candidate on: the one bound to the interface it arrived on, if any.
- `path_control.rs`: the `paths` array of a `show_peers` row, built from
  the machine's view so the loop's render and the published snapshot's
  cannot drift, and the control socket's `path_show`, `path_pin` and
  `path_unpin`.
- `host_link.rs`: the node's end of the link to the IPv6 adapter
  (`crate::ipv6tun`): the attach in `start()`, the node-wide payload limit
  and per-peer limits it pushes, the keys it adds and removes, and
  `handle_datagram`, which sends, queues or refuses an adapter datagram
  in the order the TUN path always used (node-wide limit, identity, path
  MTU, send). A packet of at most 1280 bytes on a narrower path is sent
  as IPv6 fragments rather than refused. The destination's session is
  read once per datagram (`Toward`), and the path check and the send both
  judge by that reading; `sent_limit` is the payload limit an established
  session sends at, which `dest_limit` in `session.rs` shares.
- `native.rs`: serves the native API registry from inside the loop, so the
  registry takes no lock. The logic is in `crate::native::link`; this file
  supplies only the clock.
- `netmon.rs`: the reaction to a `NetChange` from `../netmon/`: drop the
  connected UDP sockets of the peers that moved and heartbeat those on
  connectionless transports, so the far side re-pins at once. Nothing is
  torn down. The reaction is limited to the peers the change names, which
  stops one roaming peer from driving every other peer's socket teardown.
- `probe.rs`: the `probe` diagnostic as a daemon-side job driven on the
  tick with start, poll and cancel control calls, because it outlasts one
  control round trip. The decisions are in `../probes.rs`; a job carries its
  own deadline, so it cleans itself up when the client goes. `api_probe_start`,
  `api_probe_cancel` and `poll_probes` hand it the event and run what it asks for
  through the work queue. `carry_probe` carries each effect out: it reads what a
  probe goes by (`see_for_probe`), starts a lookup, opens, warms up or closes a
  session, and logs.
- `timeout.rs`: the stale handshake sweep (`check_timeouts`,
  `cleanup_stale_connection`), the handshake legs' deadlines and msg1
  resends (`drive_peer_timers`), the drop of adopted NAT traversal
  transports nothing is on, the release of TUN packets nothing is
  still working to deliver, the idle session purge, and the expiry of
  path MTU entries nothing else releases. Its `stranded_tests` module is
  inline.

The tests for these handlers are in `../tests/`, largely one file per
subject (`handshake.rs`, `session.rs`, `lookup_echo.rs`, `discovery.rs`,
`host_link.rs`, `probe.rs`, `path_*.rs`, `rekey_*.rs`, `roam_*.rs`,
`heartbeat.rs`, `netmon.rs` and others). Three files still carry a small
inline test module: `mmp.rs`, `session.rs` and `timeout.rs`.

## Rules for this level

- A handler carries out decisions; it does not make one a core or an owner
  already makes. Changing what a rekey, path or settlement decision is means
  changing the core in `crates/fips-core/src/proto/`, a lookup decision its
  `lookup/`, and a probe decision `../probes.rs` or the core's `probe/`, not
  adding a branch here.
- Per-peer map writes go through the named writers in `../settle/`, and
  node entry points that can change those maps end with `audit_live`.
- Handshake leg timeouts and resends run on the monotonic interval clock
  (`interval_ms`, `settle_now`); the wall clock in `leg_stamp` is only
  for what operators are shown. A system clock step must not move a
  timer.
- Path work happens only with `node.path.enabled`; with it off, a path
  message is taken by the machine as a poll that answers nothing, and the
  path tick is never armed.
- New unit tests go in `../tests/` or a separate test file, not in a new
  inline block.
