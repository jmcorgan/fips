# crates/fips-core/src/proto/rekey/tests

The rekey machine's unit tests. They drive the real machine through its
public interface with synthetic instants (`testutil::TestInstant`,
milliseconds) and deterministic stub crypto, read no clock and never
sleep.

The module is `pub(crate)`, as are `stub` and `oracles`, because the
settlement tests run real machines on this stub and hold them to these
oracles.

## Files

- `mod.rs`: declares the files below, checks that the module root still
  denies wildcard match arms, and scans every source file of the machine
  for a state setter (a test must reach every state through inputs),
  with a planted setter to show the scan can find one and a count of the
  directory's files to show none is left out.
- `stub.rs`: the stub profiles and the test shell.
  - `Ik` (two messages, index-bearing: the link shape), `Xk` (three
    messages with candidates: the session shape), `XkFrame` (as `Xk`,
    with a responder that cuts over on the initiator's frame) and `Xx`
    (three messages, index-bearing, a delayed initiator cutover and a
    leg table's completions: the shape only next selects). `Ik`'s reply
    route is whether the reply arrived on the link, so its replies are
    capped as the link profile's are; the others cap none.
  - Stub handshakes: an ephemeral is an attempt identifier from a
    per-node counter, and every message carries a keyed hash over its
    transcript in place of an AEAD tag, so forged, replayed, corrupt and
    wrong-identity messages are all easy to build. `Local::name` sets
    the counter, for a shell whose ephemerals must follow from a name
    and not from the order of events. `read_msg1` stands
    for the node-level IK msg1 read; `leg_answer` and `leg_done` for a
    leg table; `forge3`, `ik_frame`, `seal_as`, `seal_to` and `leg_frame` build
    messages a peer or a third identity would send.
  - `Node`, the test shell: it owns one machine and the capabilities its
    `Env` lends, executes outputs as a shell does (returning leases to
    its pool, sealing each `Prompt` at once, putting sends and frames on
    its wire) and records each output as a comparable `Ev`. `pair`
    builds two machines that share a first epoch as link setup leaves
    them; `open_out` and `open_in` start first handshakes; `rebuild`
    makes a machine from what `close` carried.
  - The shell checks three properties on every call, so every test that
    drives a machine checks them: a poll before the instant the last
    call's `next_wake` named does nothing (a re-offer to a worker
    excepted, since it answers the shell's worker state); the machine
    holds no more candidates than its profile allows; and `close`
    retires every epoch held, abandons an own attempt as closed, unbinds
    every index and returns every lease.
  - `FrameRoute`: `Node::frame` feeds a frame through `step_frame`, the
    entry the production shells use, unless a test sets the node's route
    to `step`; `frame_routed` also says whether the steady branch answered
    it, and the node counts the frames that took it. Every suite that
    feeds frames through `Node::frame` therefore runs the production
    entry with its source unchanged.
  - `Mid`, the jitter source, draws the middle of the band (a zero
    jitter) unless a test queued draws. `failed` counts the frames this
    thread's stub sessions failed to open, which shows the order epochs
    were tried in.
- `fmp.rs`: the two-message tables: trigger, the `trigger` hook held by
  each condition of a scheduled start, attempt and ladder, every
  IK msg1 and msg2 cell, every cell of a msg1 the restart gates judge
  again, a msg1 put off beside a rival answer (a redial beside a rekey, a
  rekey or a replacement beside a redial, with this node's own rekey in
  flight, complete and cut over, or with none, the wait, the bound and the
  place an answered one gives up, the lapse, what makes it a copy, and what
  the record keeps of it at each `Close`), the
  cap on refused replies from off the link,
  the answer's route with arrival replies on and
  off (a msg1 accepted off an unreachable link is answered on the link,
  one on the link on its arrival path, and a resend follows the first
  answer), the poll cutover, adoption by frame, the drain, restart in a
  msg2, decrypt workers, the counter limits, the abandon backoff, the
  record, a cross-connection move and `close` in every cycle state.
- `fsp.rs`: the three-message tables: setups, acks and the msg3
  dispatcher, probes and the confirmation deadline, the assumed cutover
  and its revert, prompts answering probes, Karn's rule, the silence
  trigger and its doubling, restart, the trial order, the first
  handshake, a lost first msg3 and a crossing with no resends configured,
  the 41 s for which a responder prompts previous-epoch frames
  whatever its handshake timeout, and that a session reads every ack
  whatever the link's cap on refused replies.
- `next.rs`: the rows only next's profiles select: leg completions, the
  delayed cutover and its retained msg3, and a frame-driven session
  responder.
- `oracles.rs`: the simulator's oracles over one machine or one delivery
  as predicates, each with its message: O1, O3, O4, O5's comparison and
  the list of what a record owes, O6, O8 and O10. `sim.rs` and the
  settlement tests' joint world call them; `sim.rs` says what each means.
  The list says whether it owes an ephemeral, which a shell that cannot
  tell a copy's original reads to know a copy for a repeat, and the
  machine's `Peek` is re-exported from here for a shell that plants one.
- `sim.rs`: the deterministic two-party simulator. `World` holds two
  shells and the datagrams between them, executes outputs as a shell
  does, models a decrypt worker (indexed profiles) and next's leg table
  (`Xx`), and checks the oracles after every event: convergence once
  healed (O1), bounded outage of data frames (O2), index and lease
  conservation (O3), a next wake in the future after every poll and no
  own attempt past its deadline (O4), forged input changing nothing but
  candidates and copies nothing but candidates and the record (O5, with
  the replayed-msg1 residual, its sender index rewritten or not, reported
  and contained, O10; whether a msg1 is that residual is judged from the
  world's own list of the ephemerals each node answered or refused, never
  from the machine's record, so a lost replay defence fails O5 instead of
  passing as the residual), bounded memory (O6), cadence under forgery
  (O7), drain ceilings (O8), the worker's epochs (O9), no orphan machine
  (O11),
  and data sealed only under an epoch the peer has held. The channel draws
  loss, duplication, heavy-tailed delay, partitions, suspensions, worker
  losses and adversary actions from a seed; each decision is keyed by a
  stable identifier, so a run replays from its seed and a failing run's
  decisions are removed one at a time while it still fails (`shrink`).
  Scripted `Rule`s drop or withhold one class of datagram from one node
  in a window. `run_routed` and `clean_routed` run the same worlds with
  both nodes on a chosen frame route and an opt-in state trail, a hash
  chain of both machines' `state()` after every event, so `steady.rs` can
  show two runs passed through the same states. Its tests run faulty
  seed sets per profile, clean sets (no rejects, abandons, reverts or
  assumed cutovers, cadence-exact rotation; a healthy crossing's outcomes
  allowed), equal-jitter crossing sets, lossless runs under forgery, and
  the byte-identical replay check.
- `steady.rs`: `step_frame` against `step`. Each scenario is written once
  and run on twin pairs of stub nodes built alike, one feeding frames
  through `step` and one through `step_frame`, recording every input's
  events, both digests and the variant `step_frame` returned. The
  equivalence tests (`..._match_step_and_step_frame`, and
  `a_steady_frame_replayed_after_steady_delivery_is_refused_by_both_routes`)
  assert only that both twins produced the same events and digests after
  every input, so a red one means the twins diverged; the guard rows for
  `SteadyAlways` and `SteadySkipsMark` name these. The route tests
  (`..._take_the_steady_branch_only_in_steady_state` and the replay's)
  assert which variant each frame took, so they fail when the steady
  branch is skipped where it applies or taken where it must not be; no
  guard row names them. The scenarios cover steady frames on `Ik`, `Xk`
  and `XkFrame`, a frame whose key-epoch bit differs from the current
  epoch's, the first frames after a first handshake, after a session
  cutover at proof or on a frame, after a link cutover and its adoption by
  frame, after an assumed cutover, old-epoch frames beside a completed
  attempt waiting for evidence (inside and past the probe grace), blind
  probes before and after the initiator moved, a drained epoch's frame, a
  forged frame, a short plaintext, and a steady frame's replay. A frame
  buffer too short for its plaintext cannot be built with the stub keys,
  which put a tag after the ciphertext. The simulator test
  (`simulator_runs_are_identical_whether_frames_take_step_or_step_frame`)
  runs the faulty, clean, crossing and forged configurations of each
  profile on both routes and requires the same log and the same state
  trail, then that the `step_frame` runs took the steady branch at all.
- `explore.rs`: bounded exhaustive exploration. From each scenario's
  start, every sequence of events up to its depth (deliver, duplicate a
  handshake message, deliver a bit-flipped frame, advance to the next
  wake, poll one end late, seal data, third-identity msg3, a stranger's
  setup) is enumerated breadth first with states de-duplicated on a
  canonical key and the event budget the path spent, the simulator's
  oracles checked on every step, and every frontier state first fed
  seeded random byte strings of every input kind (which must change
  nothing and panic nowhere) and then healed to O1. A machine cannot be
  cloned (its leases are linear), so each state is rebuilt by replaying
  its path. Depths are 5 or 6; the scenarios run on threads of their own,
  four at a time (`bounded` in `crates/fips-core/src/testutil.rs`). Compiled only with
  the crate's `slow-tests` feature, with the simulator's steps only it
  uses, so GitHub CI's Linux job runs it on every push, and local CI with
  `--slow-tests` and at tiers 2 and 3.
- `legacy/`: executable models of the deployed releases v0.5.0 to
  v0.5.3, the interop simulation of new nodes on the production
  profiles against them, the same for the session node this release
  ships (the machine polled on the shell's tick), and the bounded
  explorer over the same pairs; its README describes it. It exists on master
  only: next's merge of the production profiles replaces it. Compiled only
  with the crate's `slow-tests` feature.
- `regress.rs`: scripted schedules of historical defects and adversarial
  traces, each run with a zero O2 bound and each asserting that it reached
  the state it targets, so a schedule that drifts tests nothing loudly.
- `survivors.rs`: two scans of the code of every non-test source file of
  the core. The first, for the peer control machine the settlement core
  replaced, holds the same list of names as fips-mesh's scan of its node
  and peer code and checks a planted line for each. The second looks for a
  name the deployed rekey code of either layer had: the
  session core's stateless decisions and snapshots, the timer cutover,
  the tie-break at a setup and the session's transitional moves; the link
  core's stateless poll, snapshots and their fields, configuration, rekey
  effects and the trait methods listing the peers it polled, the rekey arms
  of its inbound classification, the record of answered msg1s and its
  moves, the shell's rekey vocabulary, the drain and dampening constants, the
  link's transitional moves (the cross-connection replace, the offer at
  promotion, the worker acceptance and the epoch record outside `step`);
  and the policy both layers' deployed rules were held in, with its
  constants and every field it had, and the fault switches of the session
  policy. The protocol modules are also scanned for the link core's
  snapshot type, whose name the statistics history shares, the link core
  for its drain effect, whose name the machine's drain record shares, and
  this directory's parent for the transitional module's name and the
  deployed-rule reads the machine kept while a link ran those rules. Code is read
  through `rekey::code_idents`, which fips-mesh's scan of its shells
  shares, so comments and literals are not scanned; the scan also fails
  if that reader blanked a line opening an item. A planted line shows each
  list finds what it holds, and named files show the scan reaches both
  layers, their profiles, the machine, its link accessors and its
  parameters. A new transitional move or test seam must not take a
  banned name: rename it rather than removing the name from the list.
- `faults.rs`: the meta-test of the guard switches (`../faults.rs`). Each
  row's tests run in a child process of this test binary with its
  switches on and must fail; each named test runs once with none and must
  pass; a switch with no row fails the test. Compiled only with the
  crate's `slow-tests` feature, since it re-runs the slowest tests many
  times; GitHub CI's Linux job runs it on every push. Which tests the build
  compiles it reads from the test binary's own list, and every test a row
  names, the explorers included, must be compiled, so a misspelled or
  renamed name fails it.
- `access.rs`, `candidates.rs`, `keys.rs`, `ladder.rs`, `lease.rs`,
  `params.rs`, `proof.rs`, `reason.rs`, `record.rs`, `resolve.rs`: tests of one
  module's items, each attached from that module with `#[path]`, so their
  names are `proto::rekey::<module>::tests::...`. `access.rs` checks that
  the accessors reading one field of the view without building it
  (`identity`, `peer_epoch`) read what `view()` reports, for a key bond
  and a claimed bond, before and after the first epoch. `keys.rs` checks
  that the production keys' trial open leaves the plaintext alone in the
  caller's reused buffer and the buffer empty when the open fails.

## Conventions

- **A state digest is the machine's `Debug` rendering** (`Node::digest`),
  which names every field, the sessions' windows and counters included.
  A cell that must change nothing compares it before and after; a cell
  that may change only the replay record compares the rendered `view()`,
  which leaves the record out.
- **Leases are conserved:** `conserved` checks that the indices a shell's
  pool holds are exactly the ones the machine binds.
- **Test names say what they assert** and carry no tracker identifiers.
- **Every test must be able to fail.** Each guard has a switch, and the
  meta-test in `faults.rs` shows the tests named for it go red with it
  on; guards without a switch were broken by a temporary edit, reverted.
- **Debugging aids.** `FIPS_SIM_NOSHRINK=1` makes a failing faulty run
  print its whole log instead of shrinking it; `FIPS_EXPLORE_TRACE=1`
  prints each exploration's frontier per depth and a non-healing state's
  whole log. Both need `--nocapture`.
- **The leak counter is per thread in test builds**, so a test that
  leaks on purpose, or runs a guard switched off, cannot disturb another
  test thread's count.
