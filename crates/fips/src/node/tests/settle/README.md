# crates/fips/src/node/tests/settle

Peer settlement tests on real nodes: how two nodes that dial each other,
restart, or rekey end up holding one session on one link, and what each node
keeps per peer across those changes. The module is `node::tests::settle`,
declared in `../mod.rs`; it runs in nextest's `node-settle` group with
`path_control` (an override in `.config/nextest.toml`), one test at a time,
because some of its files open real sockets. The group runs beside
`node-synthetic`, so what those sockets may be is limited (Rules, below).

## The multipath setting

Every test here states `node.path.enabled` and takes nothing from the daemon's
default, so a change of default changes none of them. The tests of
`crossing.rs`, `audit.rs`, `explore/` and `table/` run both ways: a test's
plain name runs multipath off, and its `_with_multipath_on` sibling runs it
on. They are two tests and not one loop, since a pin that fails in a loop's
first pass would never reach the second, and each pin has a line of its own
in `testing/ignored-tests.txt`. `readings.rs` runs on, but for its one test
named for off, and `cells.rs`'s heard crossing runs both ways, as do those
tests of `orders.rs` whose change can release a path. The other files run
off, which is what they test.

## Files

- `mod.rs`: the module declarations, the module doc, and the drivers the
  files share: the multipath setting (`with_path`, `loopback_node`), real TCP
  nodes on 127.0.0.1 (`tcp_node`, `tcp_pair`, `tcp_dial`, `resolve_connect`,
  `pool`), crossed TCP dials (`crossed_tcp`), the age a test backdates a
  session to for an aged link (`AGED`, kept within a fresh CI runner's
  uptime), a step just past the restart interval
  (`PAST_THE_RESTART_INTERVAL`, used by `clock.rs` and to seed an expired
  dampener in `table/`),
  delivery until idle for loopback and TCP nodes alike (`pump`), a fresh
  heartbeat check (`heartbeat_reaches`), the check that two nodes hold one
  session that carries a heartbeat each way (`settled`, over `indices` and
  `one_session`), the run that ends a split pair (`outlast`: `ride_out`
  runs every node past the link-dead timeout on a frozen test clock, a
  second at a time, each node's receive-loop tick and a full delivery
  between steps, and records when each end dropped the other; then
  `redial` dials again through `initiate_connection`), the split's shape
  (`assert_split`), and the wrappers
  over shared helpers whose signature or key multipath changed
  (`bind_index`, `alias`, `tap`): the session-index map keyed by the bare
  index, and loopback addresses registered under their transport. A
  wrapper's body is the one place such a change is made.
- `audit.rs`: the shell audit. `audit(nodes)` reports every breach
  of four properties over real nodes, after running
  `link_index_audit::audit` on each node (which panics on its own);
  `assert_coherent` fails the test, marked `defect:`, on any breach. The
  file's doc names each property and what it can and cannot see. Its tests
  show the audit passes coherent states and fires on a planted breach of
  each property it reports. Where a property is also a clause of the node's
  live audit (`crates/fips/src/node/settle/audit.rs`), it calls that clause.
  `assert_coherent` is visible to the rest of `node::tests`:
  the crossing, restart, rekey-move, stored-msg2 and BLE crossing tests
  call it at their end, where both nodes hold each other and are quiet.
- `bounds.rs`: a pending dial sprayed with 1000 forged msg2s, garbage or
  replayed: the dial is kept, no handshake or per-peer map grows, and the
  genuine msg2 still completes the dial. How many forged msg2s are read is
  not asserted.
- `carry.rs`: per-peer state across a change of the peer's link or
  session: a new or restart-replaced peer is sent a TreeAnnounce at once; a
  redial answered as a rekey, and this node's own rekey at a peer that had
  dropped it, resend the tree announce and the filter (both orders), after
  which the node is again in the filter its peer sends on; an ordinary rekey
  sends each of the two once, to that peer only, within the send limits and
  with no change to what any node holds, and once more at most when the two
  nodes' timers run apart and the first receiver report cannot confirm it.
  All these run with multipath off and on, but for the send limits, which
  run with it off. A rekey that reveals a restart sends no second pair; a
  restart,
  at the first frame of the leg its msg1 is held in, releases the clamp
  entry of the session it clears, and, over the BLE
  mock, the initiator's link is verified when it promotes on its msg2.
- `cells.rs`: five per-peer cells a settlement change has to decide:
  characterisation tests (`chartest_`) of three, each asserting what master
  does today, and the tests that replaced the other two's when those cells
  moved, with a coverage map in its module doc. The characterisation tests
  are evidence, not coverage: a red one means the reading of master was
  wrong, and a change that moves a cell replaces its test with a
  reproduction. Two cells have moved: the index, so that the held link is
  still named at its pair after a second own dial to its address; and a
  crossing's move counts the peering heard, which its tests assert at both
  settings, with the replay memory the move forgets and the restart floor
  it keeps.
- `clock.rs`: settlement intervals against steps of the wall clock:
  handshake timers against forward and backward steps, an inbound leg
  holding its msg2 reaped at its timeout, the shown start and idle times of
  a pending handshake left on the wall clock, a pending dial's shown state,
  expected peer and resend count on the loop and off it, the restart gate
  for heard and unheard peerings against a forward step with no time passing and
  against monotonic time passing, the shown promotion time left on the
  wall clock, the replay memory across a forward step and its entries'
  expiry on the monotonic clock across a backward one, and the
  TreeAnnounce rate limit against a backward step and at the monotonic
  clock's first instants. They step the wall clock with the thread-local
  `crate::time::step_wall` and advance the monotonic one with
  `crate::time::advance`, so they run safely beside other tests. It holds
  copies of three private items of `handshake_lines.rs` and two private
  helpers of `handshake.rs`, each naming its original.
- `crossing.rs`: crossed dials and a dialer's second dial. Crossed TCP dials
  (one working session; the smaller node on the link it dialed and its redial
  after a drop, with a single-dial control and a run that rewrites the
  record); crossed loopback dials won on another transport or address (the
  pair the winning msg2 came from, then the audit); a second msg1 more than 1
  s after the first (in order, on another transport, where it is a redial the
  dialer's first frame proves, the dialer left on its second dial's link, and
  with the second msg2 first, a split accepted as behaviour: checked by
  heartbeat and by the audit, it splits the pair until link-dead drops both
  ends and the dialer redials, with the control that a working pair run past
  the link-dead timeout the same way keeps its session); a move's link: the
  address dialed with the
  msg2's pair a path of it, and the
  pin a second dial ends after a crossing; a TCP crossing whose one msg1
  arrives inside the other's connect window, which reaches the larger node
  off its link as a redial and settles both ends on the smaller node's dial
  at its first frame; a larger node's dial on a quiet peer's aged link, which
  leaves the peer holding a responder pending the larger node cannot adopt
  (the larger node's rekeys are refused while it is held, with the pair's
  one session carrying traffic; its hold retires it, and a rekey of either
  end then completes); two msg1s of one node read before either answer, a
  rekey's beside its own dial's and two dials' of a node that dropped the
  peer, the second refused so both ends are left on one session; a crossed
  msg1 the smaller node reads after installing from its
  own dial and hearing nothing for longer than the heard floor, from another
  transport (one session) and on the same one (a split accepted as
  behaviour, ended by link-dead and the smaller node's redial), with a
  control inside the floor; a larger node's dial on the aged link after the
  smaller node's own rekey, past the heard floor (a split accepted as
  behaviour, ended by link-dead and the larger node's redial, with the same
  control); and two
  dials to one address with no peer held, the first reaped, leaving open the
  connection the second runs on, on loopback and on the BLE mock; and the
  close rule where another link's second path holds the pair, at the link a
  crossing retires and at a path released while its link lives, and where a
  link's one path roamed to the pair of a dial the crossing tears down; and
  what a move closes of the link it left: on TCP, the left link's connection,
  after the msg2 queued on it is read, and on loopback, nothing a dial still
  in flight uses. Each two-order case is one test per order. It holds copies
  of private helpers of `crossed_dial.rs` and `control.rs`, each naming its
  original.
- `explore/`: the real-node explorer and its world: two or three real nodes
  on the loopback, TCP or the BLE mock, driven by a schedule written as data,
  every dial through `initiate_connection`, each node's receive channel
  held by the world; and the core's named starts run on them, each scripted
  and then varied packet by packet. Its tests show each step does what it
  says on each transport, and that the explorer reaches each start's target;
  `crates/fips/src/node/tests/settle/explore/README.md` says what the world models, what
  it does not, and which starts run.
- `fsp.rs`: an end-to-end session whose responder restarts before its
  frames reach the initiator. At the smaller address the pair carries data
  within one exchange. At the larger address it recovers when the
  initiator's msg3 resends end and the repair rekey it then starts
  completes, an accepted ceiling the test asserts (32 s at the defaults,
  counted on a frozen clock); a sooner recovery passes too.
  Also a peer that was away for eight unanswered rekey attempts and
  restarts just after the last one's last resend: data reaches it again
  within the wait a session's backoff cap allows (39 s).
- `putoff.rs`: two msg1s of one peer that arrive close together, on two
  nodes joined by one or two paths with a delay each way, either of which
  may lose what is sent on it. Its rig taps both ends of each path, moves the
  frozen clock from one packet's arrival or one second's tick to the next,
  and runs every receive-loop timer, so a dialer resends as it does in
  service. The tests: a dial of two addresses with the second one-way, at
  four delays (the first answer's session kept); with the first one-way
  (linked by the second msg1's resend about 3 s in), on one transport and
  on two; dials with every answer lost, which leave one silent session
  each; a first answer lost once with the second path the quicker back; a
  healthy dial at three delays (every resend of the second msg1 a copy); an
  aged link redialled with its first address one-way, with multipath on;
  captured msg1s played at their worst around a genuine dial, one, two and
  three of them, with a copy of the live msg1, and around the dial of a
  restarted peer; a capture put off at the floor, a copy on every link
  once the peering is heard; a restarted peer's dial of two addresses while
  it is still held, either one-way, and two redials from new addresses, the
  second one-way, at two delays; a restart and a redial behind legs
  armed from captures, each linked at its second resend; two dials of a node
  that dropped the peer, one of them from a new address, on an aged link and
  on a young one gone silent, in every order they and their answers can be
  read in, answered once; a redial put off beside a rekey whose answer is
  lost, or that the peer moves to, and a rekey put off beside a redial the
  peer proves; each of the two still put off when the link-dead timeout
  removes the peering, answered on the next link within its dial, and the
  rekey a copy there once the peer proves the redial; the same two put off over paths of 1.4 s each way, whose first
  resend arrives between the rival's 2.5 s and the frame that proves it, and
  is still put off; and a rekey and a redial behind captures played to put them
  off for longer.
- `readings.rs`: what a move or a restart does with multipath on to state
  outside the peer's record. A connect still out when a move releases its
  path is closed as it opens, unless another live link uses the pair, and a
  connect the bundle still holds a path for is stepped into it as before. A
  restart's teardown leaves open the pair the new link runs on, since the
  restart is held as a leg and queues no close there, and still closes a pair
  nothing uses, with the control that with multipath off the teardown queues
  no close. A no-carrier reading stays across a move and goes with the peer.
  A characterisation test (`chartest_`, as in `cells.rs`) holds what a
  restart found at a rekey keeps of the bundle, and that the pin ends. Its
  `own_dial` and `restart_dial` also serve the replay tests of
  `decrypt_replay.rs`; `restart_dial` carries the restart through the
  restarted node's first frame, which replaces the peering the msg1 was
  held beside.
- `redialed.rs`: crossed TCP dials, then the larger node alone drops the
  smaller, as link-dead does at the end that stops hearing first after a
  flap, and dials it again once the connection the smaller node's link ran
  on has closed: the smaller node answers as a rekey on the msg1's
  connection, and the larger installs the answer as a peer it dialed. The
  larger node must then hold the link `Outbound` and the smaller `Inbound`:
  the smaller node's adoption of the answer turns its link `Inbound`. With
  multipath on the pair here holds one path, not the two the chaos run
  that found it held. A second test runs the other role, the larger node
  alone dialing and the smaller dropping and redialing, then has the
  larger node dial again: with its link turned, that dial is decided by
  the node address ordering, and the pair stays on the smaller node's dial.
- `rekey_cross.rs`: the core's start 9 scripted by hand on two loopback
  nodes with two transports each, outside the explorer's world: a pair
  settled on one transport, one node's rekey, crossed dials on the second
  transport, the packets read in the start's order (and a variant that
  loses the rekeying node's dial msg1 on the second transport), then the
  explorer's leaf heal run on to 60 s. Each run prints a record of the
  packets sent, the peer changes and their causes, and each node's peer,
  pending rekey session and live links with their index entries at each
  checkpoint; each test judges the pair at the explorer's leaf, at 31 s
  and at 60 s, and asserts it coherent at all three. In the larger order
  the smaller node puts the larger's dial off beside the rekey it has just
  answered, which the larger then adopts. With the dial msg1 lost, its
  resend is answered as a rekey into a responder pending the larger never
  adopts: accepted behaviour, since the pair's one session carries traffic
  and the pending's hold retires it. Those tests leave it out of the
  judgement, probe at the leaf that the larger node's next rekey is refused
  and the pending kept, and run on until a rekey of either end completes
  past the hold, with the pair on one session at every second; a control
  shows that with no rekey probed the hold retires it by 125 s. The
  explorer's start 9 pins it where it finds it. Beside them, with the dial
  read 3 s after the rekey, past the time it is put off: the larger order,
  whose crossed redials the dial tie-break settles at each leg's first
  frame, judged for a split alone, and a rekey msg1 at the pair the smaller
  order's pending redial leg, no longer young enough to be its rival,
  shares with the held link, judged on the held link; and the other
  arrival order of crossed dials, the larger dialing from a second address
  of its own, whose dial msg1 the smaller node answers after it has moved
  onto its own dial, ending on the smaller node's dial.
- `restart.rs`: a restarted node that reads a late rekey msg1 of its
  peer's previous run, past the unheard floor, after the peer has moved
  onto its new run: a split accepted as behaviour in every placement of the
  peer, which link-dead ends at both ends and the peer's redial turns into
  one session, with a control inside the floor. It drives the floor with
  `crate::time::advance`.
- `lane.rs`: six planted tests for the lanes' self-checks. The first five
  serve the known-defect lane (`testing/known-defect-lane.sh`), and each must
  be classified as its name says: failing at its precondition, at a bare
  `unwrap()`, at a plain `expect` in a setup helper, at its defect
  assertion, or passing. The mutation lane (`testing/mutations/run.sh`) runs
  the last, `a_planted_switch_reds_at_its_defect_assertion`, with the
  `PlantedRed` switch, which must red it at its `defect:` assertion, and the
  passing one with `PlantedGreen`, which has no site, so the lane must call
  it a miss. Each is ignored and inventoried as `helper`. The known-defect
  lane pins three of the file's line numbers, so a new test goes last. They
  are not tests of the node.
- `legacy_dialer.rs`: a deployed release's dialer on two transports, which
  wins the tie-break between its dials and moves onto its second dial's
  session without moving address, against this node as the responder. A
  test-only device makes a node of this tree send as one: a relay the
  driver applies as it hands packets over, off at the start of each cycle,
  engaged once the client holds the server on its transport-2 link (the
  client's transport-2 packets reach the server on transport 1 from its
  transport-1 address, the server's to the client's transport-1 address
  reach the client on transport 2, and the server's to the client's
  transport-2 address are lost), and off again once the client drops the
  server. The driver runs `roam_redial.rs`'s frozen clock and timer tick,
  and redials both transports at once where a test asks, in place of a
  configured peer's reconnect, since two loopback transports share a type.
  The tests: the reproduction at both address orders and multipath
  settings (the server keeps the held link and pair with the redial's
  session, the redial's link and entry go, the index allocators hold
  exactly the sessions' indices, the client is sent a tree announce and a
  filter, heartbeats and the audit); a 300 s run with the second transport
  4 s behind, one promotion and no drop at either end, and a link rekey at
  each; a dialer of this tree that moves to its second dial, swapped as
  before, multipath off and on; and the adopted redial's msg1 sent again,
  refused. Before the fix, a debug build stops at the node's live audit at
  the proof (`held-cache`), where the core and the node disagree about the
  peer's pair; a release test build reaches each test's `defect:`
  assertion.
- `links.rs`: the `(transport, address)` index derived from the link
  records, on real nodes: after a crossed dial won from another address or
  on another transport, the smaller node's link is named at the msg2's
  pair; a one-path roam names the new pair and keeps the setup pair named;
  and a second path proven by the peer's answers to its probes is named
  with no writer called after its state reached the record, the cache
  matching the records.
- `live.rs`: the node's live map audit on real nodes. A loopback and a TCP
  dial audit both nodes; a node a test wrote past the map writers is not
  audited and one written through them is; an index entry put in past the
  table fails at the next frame; a session a degraded decrypt-worker pool
  refused, and two started nodes on real pools, pass. The settlement core's record of a
  dialed link holds its original path Live, follows a one-path roam, the
  roam of a link's one path while it is not the active path among them,
  which moves the record and resets nothing, and records a switch to an
  acknowledged path Live, which `links-mirror` lets off for the active
  path alone; a record off its bundle fails the clause.
  Tests that need the audit to run carry `#[cfg(debug_assertions)]`.
- `orders.rs`: the written order of what a node does to a peer's connections
  in one step from a named state: a dial, its answer, a crossing, each way a
  dial or an answer comes to nothing, each way a peer goes, a redial or a
  restart's leg armed, proven, adopted, expired, given up or refused as a
  loop, a rekey, and a path closed, released or offered. A test records every
  packet sent, connection opened and closed, mark put on and taken off, failed
  dial counted and line logged (`crates/fips/src/node/order.rs`) and compares
  them, with the handshake counters that moved, with a list in the file. A
  list that has to change means the behaviour changed. The lists of a peer that
  goes or is replaced also have what nothing outside the node sees: each session
  index bound, unbound, taken from the decrypt workers and freed, the closed
  link's replay record filed, and each link and handshake entry dropped. A
  close on Bluetooth is not recorded; `table/paths.rs` covers it.
- `table/`: the transition table checked on real nodes. Its `mod.rs` is
  the harness: a reading of every row of a peer's state on one node
  (`Seen`), a writer that makes every row it can reach differ from a fresh
  peering's (`dirty`), the check of each row of a before and an after
  reading against the row's cell at the transition the test ran
  (`assert_cells`), and two BLE mock pairs for the BLE mark. Its other files
  check one column group each; `crates/fips/src/node/tests/settle/table/README.md` says
  what a test there must do.

## Markers: `defect:` and `precondition:`

Some tests here pin a defect: they assert the correct behaviour, fail today,
and are `#[ignore = "known defect: ..."]` with a `known-defect` line in
`testing/ignored-tests.txt`. The known-defect lane runs each one and
classifies the run with `testing/lib/test-verdict.sh`. It reads the test's
own panic, and counts the test as still failing only when the first message
line starts with `defect:`. So, in every test in this directory:

- the assertion that states the behaviour under test has a message starting
  `defect:`; an aggregated check is one assertion,
  `assert!(bad.is_empty(), "defect: {bad:#?}")`;
- a known-defect test has exactly one `defect:` assertion, so the lane's
  `defect` verdict is the test's stated reason and no other;
- every setup check has a message starting `precondition:`, including the
  `expect` that replaces a bare `unwrap()`.

A failure anywhere else (a bare `unwrap()`, a shared helper's plain
`expect`, an overflow, an unmarked `assert!`) is classified `unmarked`, and
the lane reds on it, as it does on `precondition`. That is the point: a pin
that breaks in its setup has stopped showing its defect, and a fix landing
elsewhere would go unseen.

## No exemptions

The audit takes none. The last two waived the inbound link record a
crossing or a node's own later dial left the mover on, and went when a
move came to hold the link it dialed. A green test that the audit reds is
a finding to report, not a reason to bring an exemption back.

## Rules for changing it

- A new file gets a `mod` line in `mod.rs` and an entry under Files above,
  in the same change.
- A new known-defect test gets its inventory line in the same change, naming
  its full path, `node::tests::settle::<file>::<fn>`. Run it through the lane
  (or `verdict`) and check it is classified `defect` for the reason it states.
- A test here may open only the sockets `node-settle` allows, because the
  group runs beside `node-synthetic`'s tests:
  - a TCP transport or listener on 127.0.0.1 (`TcpTransport`,
    `TcpListener`);
  - a connected UDP socket aimed at the discard port, which carries no
    handshake (`open_connected_fd`, `ConnectedPeerSocket`);
  - an Ethernet transport on an interface no host has
    (`EthernetTransport`).

  Anything else needs an entry in the `[[settle_allow]]` table of
  `testing/node-test-groups/exemptions.toml` that says why its traffic
  cannot drop a lone one-shot msg1 beside another test's and binds no
  shared control path. Two tests have one today:
  - `live::two_started_nodes_on_a_real_pool_pass_the_live_audit`, the one
    started UDP pair (`start()` and the receive loop), whose control socket
    is off;
  - `clock::a_forward_wall_clock_step_does_not_let_a_msg1_replace_a_peering_heard_just_now`,
    which reaches a UDP transport and socket through
    `link_setup_diag::established_from` and injects its msg1s rather than
    sending them.

  A call to a socket helper outside `settle` and `path_control` needs an
  entry naming that helper in `via`, whatever it opens.
  `testing/check-node-test-groups.py` reads the files `mod.rs` declares and
  fails on anything else; `testing/node-test-groups/README.md` describes the
  table.
- A test whose doc line says it records current behaviour is listed in the
  settlement core's `current.txt` (`crates/fips-core/src/proto/settle/`); rename, move or
  delete it only with its line there.
- Tracker IDs and planning labels stay out of names, comments and messages;
  a test's name states the behaviour it asserts.
