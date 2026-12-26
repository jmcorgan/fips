# crates/fips/src/peer

What the node holds about each peer, in two phases: the entry for one
link's handshake, from the dial or the answered msg1 until the peer is
removed, and the active peer, once the Noise XX handshake has
authenticated it. The module is `crate::peer`, declared `pub` in
`../lib.rs`. The node (`../node/`) builds, holds and changes each peer,
and the settlement core decides every handshake, promotion, crossing and
removal (`fips_core::proto::settle`, carried out through
`../node/settle/`). Nothing at this level makes one of those decisions;
the code here holds the state they act on and steps the machines they
name.

## Files

- `mod.rs`: the module doc and declarations, the public re-exports of
  `ActivePeer` and `ConnectivityState` (the path machine's public types are
  named by their `fips_core::proto::path` paths), and the types every level
  of the node names a peer's parts by:
  - `PeerClock`, the host's monotonic clock a peer's rekey and path timers
    run on, with `PeerInstant`, `peer_now` and `since`;
  - `LinkProfile`, `LinkRekey`, `LinkOutputs` and `LinkOutput`, a link's
    rekey machine and what it asks of the node;
  - `PeerBundle` and `PeerPath`, a link's path machine and one of its
    paths, with each path's `UdpSlot`;
  - `LinkCaps`, what building a link's rekey machine borrows from the node
    (index allocator, static keys, address, parameters, starting replay
    record, whether decrypt workers run, the node's profile for a rekey's
    msg3, and `mark`, the node's next link id, by which a dial already in
    flight when a session was installed is told apart), and `PathCaps`,
    what building its path machine reads;
  - `unbound_caps`, the path machine of a peer bound by its first frame
    rather than a promotion, with multipath off and the facts of one plain
    transport;
  - `PeerError`.

  Compile-time assertions hold the link profile's jitter, drain window
  (10 s) and dampening (30 s) to the deployed link shell's values. Under
  `cfg(test)` it gives `test_link_params`, `test_caps` and the `PathSet`
  and `Admission` aliases. It still carries an older inline `mod tests`
  block.
- `active.rs`: `ActivePeer`, an authenticated peer: its identity, its
  send state (`PeerSendState`: the link id and the path machine the data
  plane reads by plain borrow), its link's rekey machine and its record.
  The settlement core's join (`fips_core::proto::settle::join`) builds,
  moves and closes the two machines, and each change is asked for from
  one function here: `with_session` to start, `rebuild` (reached through
  `adopt_dial`) to move, `stop` to close. The frame path seals, opens and
  steps the machines per frame here: `step_link` takes any input,
  `step_link_reply` a reply to this node's own rekey, and `step_frame`
  opens one frame through the machine's `step_frame`; each lends the
  caller's keys and open buffer, and epoch tags through `GlobalTags`.
  `account` gives each authentic frame to the path machine, which
  attributes it to its path and, while the link holds one path, may roam
  that path's address within its transport but never onto another; a peer
  with no path is bound by its first frame.
  Also `ConnectivityState`, derived by the node from the peer's silence
  and never stored.
- `data.rs`: `PeerData`, everything held about an authenticated peer but
  its identity and its two machines: tree position and announce pacing,
  the inbound bloom filter, link statistics, the peer's profile, MMP
  state, replay counts and the last failed decrypt index, heartbeat
  times, the stored msg2 and msg3, and the repeated handshake line
  counts. It sits in a private field of
  `ActivePeer`, so it is reachable only from `active.rs`, its tests and
  this file. `settle` applies the transition table's cell
  (`../node/settle/table.rs`) to each of its rows, and `depart` ends it at
  a removal, handing over what the removal reads as a `Departed`.
- `handshake.rs`: `Handshake`, the node's entry for one link, held in the
  handshake map (`../node/settle/maps.rs`) beside the core's leg
  (`../node/settle/decide.rs`). It carries what the core's leg does not:
  - `HandshakeCrypto`, the XX Noise handshake, the session it completes and
    an answer's msg3 read (`LinkFinal`) until the core decides whether it
    sets up a link or rekeys one;
  - the `ConnectionState` bookkeeping (direction, expected peer, indices,
    pair, epoch, stored msg1 and msg2, the `LegStamp` stamps);
  - `DialOrigin`, where a dial's expectation of its peer came from, which
    caps an mDNS advert's dial at `DISCOVERY_RESENDS` (5) msg1 resends;
  - `Phase`, which the pending connection view shows (`shown`) and the
    msg1 resend and the stale-connection sweep read, and the failure flag.

  It also defines `TimerKind`, the timers kept beside an entry, with
  `RETRANSMIT_MS` (1 s) and `TIMEOUT_MS` (30 s), and the outcomes of
  reading a msg2 (`DialMsg2Step`) and a msg3 (`Msg3Error`). A promoted
  entry stays as the peer's, with no crypto, until the peer is removed;
  every other end of the handshake drops it.
- `udp_slot.rs`: `UdpSlot`, the driver slot each of a peer's paths
  carries: the path's connected UDP socket and its drain thread on Linux
  and macOS, nothing on other targets. The path machine holds one per path
  and never touches it; the peer and the node install, read and clear it,
  and `ActivePeer::release_sockets` clears it on every path when the node
  stops.
- `tests/`: the unit tests of `active.rs`, `data.rs` and `handshake.rs`,
  each a child module of its source file; its own README names what each
  covers.

## Rules for this level

- A peer's rekey and path machines are built, moved and closed only
  through the settlement core's join, asked for only from `with_session`,
  `rebuild` and `stop`. The node reaches those from its executor, except
  for a crossing's move, which `adopt_dial` starts at its two sites (this
  node's dial's msg2 and the peer's msg3). `../node/settle/tests/scans.rs`
  holds the code to this, with its test-only exemptions and their
  reasons.
- The presence of an entry's `HandshakeCrypto`, not the handles inside it,
  is what marks a handshake as pending. The connection count, the
  stale-connection sweep, the transport-in-use check and the peering
  budget key on it, and a failed handshake keeps an empty carrier so the
  sweep can reclaim it. Deriving presence from the handles would hide
  every failed handshake from the sweep.
- A msg2 that does not read, or whose static the dial-identity decision
  rejects, and a msg3 that does not authenticate leave the entry as it
  was, so the genuine message can still complete the handshake.
- The rekey machine's parameters are the core's, with the node's
  configuration mapped onto them in `../node/handlers/rekey.rs`
  (`link_params`). This level holds no copy of them but the compile-time
  assertions in `mod.rs`, which the decision-input scan in
  `../node/settle/tests/scans.rs` lists.
- `data.rs` denies wildcard enum arms, and `settle` and `depart`
  destructure the record with no rest pattern, so a new field takes a side
  in each; its tests scan for both.
- New unit tests go in `tests/`, not in a source file.
- Keep the file list in step with the directory.
