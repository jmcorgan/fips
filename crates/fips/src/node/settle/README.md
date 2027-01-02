# crates/fips/src/node/settle

One owner for each of the node's per-peer maps, and the table of what each
change to a held peer does to each piece of its state. The module is
`node::settle`, declared `pub(crate)` in `../mod.rs` so that `crates/fips/src/peer/` can
name the table; `Node`, or the peer table it holds, has each map as a field
whose type is a wrapper defined in `peers/`, and the wrappers stay
`pub(in crate::node)`.

Each wrapper keeps its map in a private field. It derefs to the map, so
every read in the node is written as it was against a plain `HashMap`, and
`&wrapper` iterates, but it has no `DerefMut`. A write goes through a named
method, one per event that changes the map, and each method transcribes the
statements its sites wrote before, in the same order: moving a write here
changes nothing a peer can see. The writers are methods on the field, not on
`Node`, so a handler can still borrow two maps, or a map and another `Node`
field, at once.

## Files

- `mod.rs`: the module doc, the `reads!` macro that gives each wrapper its
  `Deref`, its `&wrapper` iteration and, under `cfg(test)`, its `raw` and
  `planted`, the re-exports `Node` uses, `Core`, `Legs` and `Gates`, the
  settlement core's table, handshake legs and restart gates as the node holds
  them (the one copy of the table, in any build, is the peer table's `core`),
  and the `Node` methods of this level: `gates` and `legs`, which read those
  parts of it, and under `cfg(test)` `gates_mut`, for a test that plants a
  memory; `audit_live`, which each node entry that can change a map calls on its
  way out (the audit in a debug build, nothing in a release one); and, for
  tests, `plant` and `planted`.
- `peers/`: `PeerTable` (`Node.peers`), the owner of what the node holds of its
  peers: the authenticated peers, the settlement core with every step of it, the
  links with the lookup by pair, the handshakes in flight, the dials whose
  connection is still opening, the pending redials, the index allocator, the
  next link's number, the replay records of closed links and the limiter of
  msg1s; the lookup of a peer by our session index, with the indices whose
  sessions are on decrypt workers; and what is kept beside the links' path
  machines. It has a README of its own.
- `params.rs`: `settle_params`, the settlement core's parameters for a
  node's configuration: the core's defaults with the handshake timeout,
  the msg1 resend interval, multiplier and count, the cap on answers in
  flight and the max-peers cap taken from the configuration, and nothing
  else, so the gate constants stay the core's; and `leg_params`, the same
  for the node's own handshake legs (the core's), with the deadline one
  millisecond later, since the node reaps a leg once it has been idle
  longer than the timeout in whole milliseconds and the core reaps at its
  deadline. The node's restart gates (the core's `Gates`)
  read `settle_params`, and the node's one copy of the core's
  table is built with them. The handshake legs in that table are counted
  from `leg_params`' deadline, so a leg opened at the instant the node
  stamped it is reaped at the node's tick.
- `decide.rs`: the settlement core's decisions, taken by the node. Each decision
  site builds the core's `Input` after any Noise read and hands it to
  `Node::decide` (or `decide_at`, for an input that opens a leg the node stamped
  earlier), which steps the core through the peer table at `Node::settle_now`
  and returns the outputs for the site to run in order; `Node::core_tick` runs
  the legs' timers and `Node::reap` one leg's reap. `decide_removal` runs a
  removal the core decides (a dead link, an orphaned bundle, a `Disconnect`, an
  operator disconnect or a rekey teardown), `give_up` tells the core of a dial
  the node gave up for a cause the core has no timer for, and `close_each`
  closes the connections a close rule named. `unadopt`, in test builds only,
  stops holding a peer in the core after a test removed it by a removal of its
  own (`exec/remove.rs`), and `seen` gives how many inputs of a kind the core
  was handed.
- `audit.rs`: the coherence of the maps, one function per clause, each
  naming what breaks it, and `live`, which runs every clause and panics on
  the first that fails, naming the node entry and the clause. Compiled in
  test and debug builds only. The node tests' quiescent audit calls the
  clauses it shares rather than restating them; what holds only once a test
  is quiet stays there. In a test, `live` skips a node written past its
  writers, counts each audit on the node's link table, and records the
  audit's reach when `FIPS_AUDIT_REACH` names a file
  (`testing/check-audit-reach.py`). The `index-cache` clause, after the
  other index clauses, holds the link table's cached lookup to the one its
  records give now, and `link-cache` holds each held peer's link, which
  the send path reads per frame, to the link the core holds it on. The
  last clause, `links-mirror`, holds
  each held peer's core link record to its bundle, capable when the bundle
  is and holding its paths, each in the state the bundle holds it, a
  switched-to path too; it skips a peer a test mutator of the peer's paths
  changed past the feed (`ActivePeer::past_feed`, test builds only), and
  records each skip in the reach file, where the check holds them to a
  ceiling.
- `table.rs`: `Transition`, each thing the code does to a held peer; `Row`,
  each piece of what the node holds per peer, with `DataRow` for the peer's
  record; `Cell` and `DataCell`, what a transition does to a row; `Owner` and
  `Facet`, who holds a row; and `cell`, `data_cell` and `owner`, the rule as
  nested total matches. The peer's record settles by `data_cell`, and the
  executor's effects and the rekey handler's cutover read `cell`. Only the
  tests read `owner`, `Owner` and `Facet`, and the rows no effect reads,
  which is why those alone keep a dead-code allowance outside test builds.
  It also defines `listed!`, which gives an
  enum its list of variants in test builds, and `exec/plan.rs` uses it for
  `Effect`.
- `exec/`: the executor, what the node runs for a transition outside the
  peer's record, as a list of effects in their order (`exec/plan.rs`), and
  `Node::run`, which runs them. Its own README names each file.
- `tests/`: the unit tests of this level; its own README names each file.

## Rules for this level

- `peers/` only decides: no `async`, clock read, log line or use of `Node`
  there. `tests/owners.rs` scans every file of it.
- No wrapper implements `DerefMut`, and no wrapper hands out its inner map
  outside `cfg(test)`. `crates/fips/src/node/tests/survivors.rs` scans this directory for
  both; a direct write to an inner map does not compile.
- A new write to a map is a new writer here, named for the event, not a
  wider accessor. A writer transcribes; a change of what an event does to a
  map is a change of behaviour and is made, and tested, as one.
- The link table's lookup is derived from the core's link records, not
  written: each of the table's writers changes the records, through the
  core, and rebuilds the lookup before it returns, and the peer table hands
  neither the core nor the link table out to be written, so nothing else can
  change them. A new way to
  change a record is a new writer that rebuilds.
- `raw` and the other `raw_*` methods are for tests that build a state no
  writer builds. A wrapper's set its `planted` flag, which marks the node
  as written past its writers, and the live audit skips a marked node for
  the rest of the test. A test that can build its state through the writers
  uses them: every mark costs the audit that node. `testing/check-audit-reach.py`
  holds the share of audited nodes to a floor.
- A clause states a rule that holds between any two node entries, mid
  handshake included. A rule that holds only at quiescence belongs to the
  quiescent audit in `../tests/settle/audit.rs`, not here.
- `table.rs` denies wildcard match arms and holds none, so a new row,
  transition or cause does not compile until it has taken a side at each cell.
- A peer's rekey and path machines are built, moved and closed only through
  the settlement core's join, which only `crates/fips/src/peer/active.rs` asks for a
  change of machines, and only `exec/` asks the active peer, but for a
  crossing's move at its site and a redial proven on the held link at its
  site (`handlers/redial.rs`'s `adopt_redial`), each through the method of the
  same name of the peer table, which lends the machines its index allocator.
  `tests/scans.rs` holds the code to each, with its exemptions and their reasons.
  Its rule states what the code does today; a cell the code does not match is
  a wrong cell or a wrong site, and a change of what a transition does changes
  the cell and its golden line in the same commit.
- The settlement core's table is stepped, polled, reaped and closed only
  in `peers/step.rs`, by methods that rebuild the caches of its state. Those are
  called only from `decide.rs`, which hands the outputs back to the decision sites to
  run in order (its `hear` runs none of a heard frame's outputs), and from
  the two path feeds of `exec/`: `pathed_core`, which makes the core's link
  record follow a path input the bundle already decided and runs none of
  its outputs, and `release_core`, whose release names the connections the
  close rule closes. `tests/scans.rs` holds the code to it.
- The inputs of the settlement and rekey decisions stay in `fips-core`:
  the core's gate constants, the rekey machine's parameters and the
  node-address ordering. The node maps its configuration onto them
  (`params.rs`, `link_params`, the session's `session_params`) and decides
  nothing from them itself; `tests/scans.rs` holds fips-mesh to an
  exempt list, each item with its reason, and a new item there needs one.
- `exec/plan.rs` and `exec/mod.rs` deny wildcard arms as `table.rs` does,
  and a plan lists the statements it stands for in their old order: a
  reordering is a change of behaviour.
- Keep the file list in step with the directory.
