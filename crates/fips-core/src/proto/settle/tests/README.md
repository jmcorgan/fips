# crates/fips-core/src/proto/settle/tests

Tests of peer settlement in a deterministic world of two or three nodes.
Nothing here reads a real clock, opens a socket or draws a random value,
so one sequence of events always builds the same world, and the explorer
can rebuild any state by replaying the path that reached it.

## Files

- `mod.rs`: declares the files below, and holds the scans of the
  settlement sources, read through the rekey machine's code reader
  (`rekey::code_text`, `code_idents`) so comments and literals never
  count: the wildcard-arm deny at the module root, no `set_` method in a
  core file, no core file naming the model (only `mod.rs`'s declaration
  line may) and no model file naming a core module through `super` or
  `settle`, every core and model file in the scans' lists, every test
  under this directory named by a switch's row in `faults.rs` (either
  table) or listed there, every rekey row naming a switch of the
  rekey machine, and no test naming the rekey machine's transcription or
  the stand-in core's party, both retired once a joint node ran the real
  machine. Each scan also plants its own break and shows it is found.
  The world, the parties, the drive, the joint world, the legacy models,
  the starts and the switch tables are declared `pub(crate)`, as are the
  scan helpers (`files`, `fenced`, `setters`, `core_reaches`,
  `model_reaches`, `tests_in`), so a handshake flow's tests outside this
  directory reuse them: the model's declaration and the forbidden module
  list are parameters of `core_reaches` and `model_reaches`, which the
  scans here pass as `MODEL_DECLARATION` and `CORE_MODULES`, and
  `faults::uncovered` takes rows of any switch type.
- `faults.rs`: the table of every switch in `../faults.rs` and the tests
  it must turn red, a second table of the rekey machine's switches that
  a joint node's tests red, by their variants' names, the tests that
  plant their own break, and the characterisation tests with their
  reasons, which the coverage scan reads. Under `slow-tests`, the
  meta-test runs each row's tests in a child process with the switch on,
  under `FIPS_SETTLE_FAULTS` for the first table and `FIPS_REKEY_FAULTS`
  for the second, each must fail, and once with none, each must pass (an
  ignored test does not); its children report a failing seeded run
  unshrunk. Which tests the build compiles it reads from the test
  binary's own list (`crate::testutil::compiled_tests`), and every test a
  row names must be compiled, so a misspelled or renamed name fails it. A
  row names the cheapest tests its switch reds. A row whose switch the
  joint world reaches names a joint test or scripted start it reds there;
  a row whose switch no joint test or scripted start reds says why in a
  comment above it.
- `world.rs`: the world. Three transport models (connectionless;
  connection-oriented with a connect window, replies on the arrival
  connection and an end-of-stream to the far end; BLE-like, one
  connection per address pair, shared by every dial between the pair,
  with a verified mark), a monotonic clock, and a wall clock the world can
  step, which each packet's stamp carries. Stub crypto opens a frame only
  under a session the receiver holds. A packet carries its bytes beside
  its abstract fields, as an index into `Net.wires`, where equal bytes
  take one index (0 for none, which every party here sends), so a resend
  equals its original; the digest prints the bytes, never the index
  (switch `WireByNumber`). The packet, connection, flight, input, party,
  net and world types take a default type parameter, the packets a
  handshake flow's parties add (`Pkt::Flow`), `Infallible` for the IK
  flow every party here runs, so the world delivers a flow's packets as
  it delivers the others, and reads of each only what `Extra` says
  (whether it is a handshake message, whether it opens a handshake for
  the replay act, its bytes' index, and the packet with none named). A start may hold a candidate act, a feed's report of a peer's address
  with the node's own address it is reached from, and the acts of a
  node's transport losing or regaining carrier and being removed, which
  only a node with a real bundle takes; and a NAT's rebinding of a node's
  address on a connectionless transport, which the world applies in
  `Net::send` and in both directions, and no node is told of. The world
  notes each peer a node's liveness timer removed while the peer still
  held that node (`Party::expired`, `World.ended`). A delivered
  packet says whether it is a copy the explorer made. `Party` is what a
  node is to the world; `Net`
  is how a party acts on it. A party with path bundles names its wakes
  that are not a bundle's (`Party::paced`), and `World::leap` runs the
  bundles' wakes up to the next of those, delivering the frames each
  sends, since a probing bundle wakes every fraction of a second. A party
  with path bundles also names the pairs they hold acknowledged and not
  Live (`Party::lapsed`), which the joint world's exemption reads, and a
  joint node gives what the joint world's oracles read of its core, its
  machines and its shell (`Party::joint`), and its rekey machine for a
  peer, for the convergence of a pair's machines (`Party::rekey`). A
  party that keeps a count of a held peer heard gives it
  (`Party::heard`), which the shared schedules read. Its own
  tests check the stub crypto, the
  heartbeat, each transport model's guarantee, and that two orders of the
  same sends reach one key.
- `party.rs`: `ModelParty`, the reference model as a node: one `Judge`
  per peer identity. The model has no timers, so the party keeps them
  from the world's constants (msg1 resends, the handshake deadline, the
  reclaim of a stored msg2, the 10 s heartbeat, the reconnect, its own
  rekey's resends and its cutover one check after the reply), and
  announces itself with one frame after each peer change that leaves it a
  session, as the node's tree announce does.
- `starts.rs`: the named starts, each with the scripted schedule that
  reaches its target state (the start with two paths is written here
  with no paths, for the model, and rebuilt on real bundles in
  `joint/starts.rs`); `flipped` builds a thread's two-node
  starts with their identities exchanged, for the other address order.
  Start 26 is a late second dial on another transport after the
  responder has heard the dialer: node 0 dials node 1 on UDP, the pair
  settles, and node 0 dials node 1's TCP address, as a deployed release
  dials a peer on each of its transports.
- `explore.rs`: the breadth-first explorer, its events (the leap over the
  bundles' wakes offered only where a bundle wakes first) and budgets,
  which the replay test here and the joint world's digest and key checks
  run to a few events. No test explores a start exhaustively.
- `oracle.rs`: the seven settlement properties (`OneSession`,
  `RightLink`, `MapsAgree`, `ConnectionsInUse`, `Fresh`, `Classified`,
  `Bounded`), and at a joint node the joint world's own, read from what
  the node gives (`Party::joint`, checked in `joint/oracle.rs`): one view
  of each peer (`OneView`), the leases (`Leases`), no orphan machine
  (`NoOrphan`), the paths mirrored (`Mirrored`), every output delivered
  (`Delivered`), attribution (`Attributed`) and the machines' own
  (`Machine`), among them, once healed, each pair's two rekey machines
  converged, which the exemptions by shape take as they take a split, with
  the clauses pinned there counted; a split
  a joint node's liveness timer ended within the heal, by removing a peer
  that still held it, is a split all the same (`World.ended`); the second
  clause of `ConnectionsInUse` alone (`needs_open`), for a test that reads
  it at a step it names; the heal (every connect window opened, everything delivered,
  then 60 s wake by wake, below the 120 s pending hold). Its tests plant
  the two states only one clause sees, and show that a replacement closes
  the replaced link's connection. The `RightLink` clause does not accept a
  redial the node adopts at the frame that proves it; no kept test reaches
  that state.
- `shadow.rs`: a party's log replayed through one model `Judge` per peer,
  the first difference per peer reported as `Classified` or `Fresh`, with
  the named differences and their resyncs (the late second dial's
  fallback, the replay memory, the silent-session back-off, an ephemeral
  the rekey machine recorded when it refused it (switch
  `RecordedCompared`), and a msg1 from a pair the party's bundle holds
  proven, which the model reads as off the link and is compared as
  arriving at the setup pair (`ProvenCompared`)).
  `resync_close` gives the close a node with no fallback makes at a late
  second dial's move. Its tests show the late dial's close and the
  proven-path comparison on planted logs.
- `shapes.rs`: the shapes the model's convergence with itself exempts,
  each shown once on the schedule that found it, with the model of
  `master` converging on the same schedule, which stay on those models,
  since the shape is the model's; the previous-life shape, which the
  model's restart held as a leg no longer reaches, is asserted absent on
  the two schedules that showed it; the restarted node installed from the
  peer's rekey is still shown, with no split now that the peer cuts over
  at the restarted node's first frame; a control that each start's own script
  shows only the shape it carries by design, with the model and with joint
  nodes (none, except the late second dial answered in the other order and
  the dial on the peer's aged link); and a test that those two show their shapes with the
  models of the current and the deployed node.
- `drive.rs`: the one-node driver: one core and the real rekey machine
  and bundle of the peer it holds, at a multipath setting it is given, fed
  a model history event by event. Each message a history names is written
  as that peer writes it from the handshake's name (`joint/names.rs`), a
  history's exact msg1 bytes being the sender's index, which a copy with a
  rewritten header changes and the msg1's tag does not cover. It maps each
  event but a switch or a follow of a path, which its real bundle makes or
  does not on its own, to the core's inputs, builds a msg1's answer only
  once the core asks for it, hands a same-epoch msg1 to the machine with
  the core's arrival, routes what the machines ask back to the core by the
  joint world's routing, starts an own rekey through the machine's trigger
  and reports each step in the model step's fields. A held peer's
  reachability reads the bundle's active path, as a joint node's does.
- `cmp.rs`: the core and the machines through the driver against a model
  `Judge` on every history of the model's table tests (restated, since
  those tests are private to the model), the gates' own-msg2 history one
  second after a frame, five of a msg1 the unheard floor put off (judged
  again after its wait, a copy once the peering is heard or its dial has
  ended, and its wait kept past a replacement of the peering), a second
  redial and a second restart held to their own wait, a redial beside an
  answered rekey and a rekey or replacement beside an answered redial (each
  also at a resend the rival is old by and the msg1's own wait is not over
  at, the last two once the redial is installed, and the first two still
  waiting when the peer is lost, the first also lapsed by then, met by a
  heard peering, or held to its own wait), and two
  histories the model's tests lack (a move's new address, a roamed
  address), at both multipath settings. Class,
  refusal, reply, change and closes are compared with the named
  differences applied, and a copy of a held candidate's msg1 that the
  model discards and the core's memory of its ephemeral refuses is
  compared as an agreement; a second test asserts each named difference
  is still met where it should be. The one-node driver takes no
  adoption of a redial on the held link and tells the core of no
  adopted arrival-connection answer, so no history here reaches
  either. An own rekey in a history starts past the
  machine's start floors, one check beyond the ages a msg1 is judged by.
- `regress.rs`: the late second dial and the dial on the peer's aged
  link, with joint nodes at both ends, multipath off, each with a control
  that passes. A late second dial
  whose msg2s are read in the other order, both dialers, splits the pair,
  an accepted behaviour (FRC-1201 Section 5.6, "Late orderings that leave
  two sessions", ordering 1): its tests show that within one heal one end's
  link-dead timer removes the peer and the redial settles both ends on a
  handshake of its own (`TimerNever`, the timer that never fires, reds
  them); its control is the same dials answered in order. The larger
  node's dial on the smaller node's aged link, then its own rekey: the
  pair keeps one session and no timer fires, the smaller node refuses the
  larger node's rekey while it holds the pending the dial left, and a rekey
  completes on one new session once that pending's hold ends; its control
  dials on a link too young to rekey. Beside them,
  one schedule per earlier settlement defect the core can see, each
  reaching the state that defect broke and asserting it holds: a removed
  link's index entries, a crossing over two transports, a crossing's move
  and its reset, a stored answer whose send failed, a dial judged on one
  clock across a wall step, a replayed msg1 that promoted an unheard
  peering, an own dial answered by a restarted peer, and a second restart
  inside the dampener's interval. And start 26 with a model of the
  deployed release (`legacy/maint.rs`) dialing a joint node, in both
  address orders: once healed, one session at both nodes, no liveness
  timer ended anything, no oracle is broken, and where the release kept
  its address and moved onto its second dial's session (the smaller
  dialer, winning the tie-break) the joint node keeps the link it held
  (`RedialProofLeavesHeldLink` reds that order, `RedialInstallsAtSent`
  the other). The test hands the release's frames to the joint node
  before the close of its second connection, as the release sends them,
  for the reason the legacy README's transcription differences give.
- `sim.rs`: seeded long runs of joint nodes at both ends, multipath off,
  from a cold start on each transport model (connectionless,
  connection-oriented, BLE, one of each), with loss, duplication, a heavy-tailed delay (one past the next
  wake is a loss), a partition window, restarts, rekeys, frames,
  connection faults and wall steps, each decision a function of the seed
  and a stable key; clean runs with no fault; runs outside the sets that
  each reach a difference the comparison resyncs; a byte-identical replay
  check; and a planted failure shrunk to its cause. A split a liveness
  timer ended during the fault phase is what the faults did, and is not
  held against the run; one it ends in the heal is. A run is recorded as the
  explorer's events, so a failure shrinks by removing events while it
  fails with the same property at the same node (`FIPS_SETTLE_SIM_NOSHRINK`
  reports it unshrunk).
- `table.rs`: the unit tests of `../table.rs`, attached from it with
  `#[path]`: the path events, attribution by a proven path, a capable
  peer's setup pair off the link, a msg1 off the link from the pair the
  core holds the peer at, from a probing path and from a setup pair the
  index no longer names the link at, a punched
  dial, a failed msg2 send, a failed dial resend tried again once a
  tick by an executor that sleeps until the next wake and at the next
  poll by one that polls between ticks, but never past the dial's last
  resend, the stored msg2
  drawn by any msg1 from its address, an orphaned bundle, the admission
  cap, the links a crossing and a late second dial retire, the connection
  a move keeps open when the dial was answered from the pair the peer
  dialled from and the dial's own connection that move closes, the reset
  a move hands the per-peer data, the table and a record of its own
  reading the bundle's reports the same way through `Links::mirror`, a
  dial on a connection still to be opened: its address in the index and
  in use before its msg1, its link retired with no lease when the
  connection fails, and its leg started on that link, with that dial's
  resend cap, when its msg1 follows; whether a move onto this node's
  own dial ends an operator's pin, for a later dial to a peer held on the
  link it dialed, a dial made before the peer was held, and a second such
  dial answered after a crossing; a msg1's answer asked for only once
  it is admitted and after any teardown, with the link of an answer the
  shell refused retired; the max-peers cap at a msg1, at a sent
  answer and at a completed dial; the test hook's reap of one leg,
  which reaps that leg alone and only from its deadline; the facade's
  hold of a held peer on its link with an answer's session and lease,
  which no IK rule calls, and of a peer not held; and a redial answered on
  a second transport and proven by a frame from another transport at the
  held link's pair, which keeps the peer on the held link with the
  redial's session and lease, rebuilt from the carry, against a proof at
  the leg's own pair, at a path the held link holds on the leg's
  transport and at a third transport's pair, each of which replaces the
  peering, with the adopted msg1 sent again and a redial within the
  dampener of the adoption refused; and the redial-loop rule: the fourth
  split redial proof refused and the peer removed with its leg and dials,
  no chain instant for a proof that swapped nothing, adoptions, restart
  legs and a crossed leg that yields never counted, and a barred
  identity's msg1, msg2 and dial refused until `Unbar`; and its
  alternating trigger: the sixth alternating redial proof refused and the
  peer removed and barred, swaps on the held transport from new addresses
  never alternating, a swap on the held transport or an adoption between
  alternating ones starting the count again, a proof both chains trip
  refused once as a split loop with one bar clearing both, restart legs
  never counted, this node's own-dial moves counted and a removal not
  restarting the count, a transport the held link keeps a live path on
  never alternating after a switch away from it while a probing path does
  not count, and gaps up to seven minutes still joining; and dials of two and
  three addresses whose answers are lost, with the test playing the young
  link's record: each msg1 replaces the one before at its resend after the
  wait, and each dial leaves one silent session; a msg1 the dampener or
  the silent-session back-off refused beside an unheard peering, a copy at
  every resend, past the end of either too; and the slot rule: a second
  redial or restart held to its own wait, the edges of that wait, and a
  genuine msg1 answered at its second resend behind legs armed from
  captures.
- `links.rs`: the unit tests of `../links.rs`, attached from it with
  `#[path]` (so it is that module's child, not declared in `mod.rs`): the
  derived index, the close rule's cases with a link a leg holds, a
  live path, a probing path and a release marked keep, each question
  `Placement` answers, over a table of states, as the node answers it, and
  the transports a link is on (`LinkRec::on`).
- `gates.rs`: the unit tests of `../gates.rs`, attached from it with
  `#[path]`: each gate edge and source, the msg1s the unheard floor put off
  (the wait from the first refusal, the pair, the bound, the lapse, what
  forgets them, and which replacements they spare the silent count, at most
  eight in a row within a dial), the replay memory and its bound,
  the silent-session refusal and its doubling, the frame that forgets
  both, the memory holding no entry once an identity's state has lapsed
  (ten thousand identities asked about, a hundred with live state, then
  an hour), the default intervals against the model's, and the gates run
  beside a model `Judge` on the model's own gate histories, comparing
  the dampener's stamp while it counts, since the model keeps its last
  stamp for good; and the redial-loop chains (consecutive split swaps, the
  grace, the window, the epoch; consecutive alternating swaps, the trip at
  the sixth, the reset by a swap that does not alternate, the window, the
  epoch, the lapse) and their one bar (length, doubling across both rules,
  horizon, lapse, unbar, the gate's refusal of every source, and its
  memory kept through frames and lapses).
- `join.rs`: the unit tests of `../join.rs`, attached from it with
  `#[path]`: what each rekey output and each bundle output becomes, a
  removal's outputs reaching no link, a released path going to the link
  the peer moved off, a roam and a bind, a standby path's roam left
  unmarked, the order of a step's outputs,
  and a rekey step allocating nothing, counted by the crate's test
  allocator; and on stub keys, a move refused for a setup of another key
  leaving both machines as they were, a removal handing back what the
  rekey machine carried, and a start on a link telling the core of the
  original path as Live. None of those has a switch of its own, so each
  test's break is a scratch edit of the function, named in its doc
  comment.
- `legs.rs`: the unit tests of `../legs.rs`, attached from it with
  `#[path]`: a leg reaped at its deadline with its lease, the resend
  schedule within and past the deadline, the schedule at a configured
  multiplier as the node truncates it, a dial stopped at its own resend
  cap and never past the configured count, the stored answer to a resend,
  a poll before the next wake, a deadline at the end of a short clock's
  range, and `close` returning every lease with no leak.
- `parity.rs`: the unit tests of `../parity.rs` and its trace, attached
  from it with `#[path]`: the committed trace reads back exactly as
  written, and a line short of a field or with two fields exchanged does
  not; every shared script names only the nodes and transports it holds;
  the scripts and the trace's blocks match one to one, with a line for
  each step and end, a header with the script's settings and no `core`
  line restating the node's value; and every `core` line names a listed
  cause. Each plants its own bad input. And `NAMED_STARTS` is the numbers
  of the starts `starts.rs` defines, each once and in order, the list
  fips-mesh's real-node explorer maps; a characterisation test, whose
  break, a number added, is run by hand.
- `legacy/`: models of deployed settlement as nodes of the world. See its
  README.
- `joint/`: the joint world, whose nodes run the core, a real rekey
  machine and a real path bundle per held peer on the stub IK profile.
  See its README.
- `candidates.rs` (under `slow-tests`): the candidate rules for the late
  second dial and the dial on the peer's aged link (whose rekey the core's
  own rules refuse until the pending's hold ends), run on joint nodes at
  multipath off, which keep a session the core holds as the peer's machines
  left receive-only beside the ones built for its next session. Two scripted tests run the pins'
  schedules under each candidate. Comparing a candidate with the core's
  own rules across the starts, which the retired explorers did, is left
  to a later decision.

## Rules for changing it

- A test whose doc line says it records current behaviour asserts an
  incidental rule of `../rules.txt` and is listed in `../current.txt`;
  rename, move or delete it only with its line there, and change what it
  asserts of that rule only with the rule's line.
- The explorer's key is the world's digest. A connection's direction keeps
  its order there, and everything else in flight is a set, so deliveries
  that commute reach one state. It prints a packet's bytes, not its wire
  index, which depends on the order values were first sent in.
- Each guard here has a test-only switch in `../faults.rs`
  (`FIPS_SETTLE_FAULTS`), and the test that guards it must fail with the
  switch on. A new switch needs a row in `faults.rs`, and a new test a
  row, or a place on its self-checked or characterisation list; the scans
  in `mod.rs` fail until it has one.
- The model is the reference; the world's adapters supply what it lacks
  (timers, announces, the close of a connection nothing uses) and say so
  where they choose something FRC-1201 leaves open. One such choice: a
  replacement or restart over another connection closes the replaced
  link's connection when no link uses it (switch `ReplacedConnKept`). The
  model of `master` keeps `master`'s behaviour there. The core keeps it
  too, and a joint node's shell makes the same close, and at a dead
  link's removal closes the link's other paths' connections no link uses,
  under the same switch.
- A BLE connection is shared by dials between one pair of addresses, the
  local address included.
- A joint node's shell knows only its own end of a connection: one the
  far end closed is reachable until its end-of-stream arrives (switch
  `ReachablePeeks`).
- A node running the dialer's late-dial rule opens its log with
  `Entry::Fallback`, and its comparison keeps the model's fallback at a
  late second dial instead of clearing it.
- The shape that names a peer's own rekey msg1 asks the sender's view for
  its rekeys: the model and the model of `master` name the rekey in
  flight, a joint node every rekey sent in its life, since a replacement
  ends its rekey machine while the msg1 it sent is still the peer's rekey.
- Exemption by shape. Each shape is kept with what it left
  (`world::Left`): for `StaleFrame`, `RekeyInstall`, `OldLife` and
  `LaterDialFirst`, the origins of the two ends' sessions of each other
  just after the delivery that showed it; for `DialAsRekey`, the
  pending's handshake. Each breach of convergence carries the handshakes
  its clause is about (`Breach.about`): each end's session by its origin
  and its current handshake, and a pending's own. `oracle::by_shape`
  exempts a split that shares one of those with what a split shape left,
  and a frame that would not open or a pair's machines not converged only
  beside such a split of the same sessions; nothing else on the path is
  exempt: a split of other sessions, a pending, a configured peer not
  held. The two pinned shapes, `LaterDialFirst` (the accepted split
  that the link-dead timer and the redial end) and `DialAsRekey` (the
  pending the dial on the aged link leaves, held until its hold ends)
  (`Shape::pinned`), no exemption spares: the tests that reach
  one (`shapes.rs`, `joint/party.rs`) assert the breach it leaves
  instead. Switch `ExemptByPath` puts back the old rule, any breach of
  convergence on a shaped path. Every shape and what it left is part of
  the world's digest, so a shaped path is never folded into an unshaped
  one, nor two that left different sessions.
- The world's delivery delay is bounded: what is in flight is lost when the
  clock moves and when a node restarts (switch `DelayUnbounded`), and a
  restart drops what is addressed to the restarting node.
- The `slow-tests` feature gates the candidate rules' two scripted tests
  (`candidates.rs`) and the switches' meta-test (`faults.rs`); GitHub CI's
  Linux job runs them. Every other test here runs in every build, on every
  platform. No test here explores a start exhaustively: the settlement
  explorers were retired, and whether one returns is an open decision.
