# crates/fips/src/node/settle/tests

Unit tests for the files of `crates/fips/src/node/settle/` and of `exec/` below it.
`mod.rs` is the module
`node::settle::tests`, declared in `../mod.rs`, and a file's own tests are
that file's child module, by `#[path]`. They run with the crate's other library
tests.

## Files

- `mod.rs`: each writer of the map wrappers against the statements it
  transcribes, the rule that only the ways past the writers mark a map, and
  each clause of the audit against a state, built through the writers, that
  breaks it alone.
- `table.rs`: the table's rule stated again as data, one line per row and case,
  against `cell`; that every row and case has a line; that a cause no code
  reaches has no cell outside the record; each row's owner; and the scan that
  `../table.rs` denies wildcard arms and holds none, with `wildcard_arms` and
  `denies_wildcards` for another file that does the same. It is a child module
  of `../table.rs`, declared there with `#[path]`, as `node::settle::table::tests`.
- `census.rs`: every field of `Node`, of its peer table, of its probes, of its
  sessions, of the supervisor, of its names, of the path driver, and of the
  node's runtime and its parts, each with
  what holds it (a map wrapper of this module, the facets of the table whose
  rows it holds, or an exemption with its reason), read against the structs'
  source; that every facet has a field and every map wrapper is the table's;
  that a struct inside another names the facets of the field that holds it, and
  an owner in `fips-core` too, whose fields are listed in `fips_core::scan` and
  read against its source by that crate's tests; that `ActivePeer` has no
  setter but the listed ones; and that every field of the peer's record is
  `pub(super)`. It also holds `Node` to declaring its transports before its
  peers, which is the order a node dropped without a stop drops them in.
  Each scan finds a planted line. The sources are read with LF
  line endings, and a test reads and plants in a CRLF copy, as a Windows
  checkout has. The census cannot tell a field put on the exempt list wrongly.
- `defaults.rs`: the link rekey and path settings the node derives at the
  default configuration, at each multipath setting, against the ones
  `fips_core::proto::settle::parity` states for the schedules a real node
  and the joint world both run, so the two run alike.
- `params.rs`: the settlement core's parameters a node's configuration
  gives, against the core's defaults at the default configuration, and
  against the node's own resend schedule (the first resend one interval
  after the dial, each later wait the interval times the multiplier to the
  power of the resends made, truncated to the millisecond) at four
  multipliers. It is a
  child module of `../params.rs`, declared there with `#[path]`, as
  `node::settle::params::tests`.
- `links.rs`: the settlement core's link records the link table keeps, from
  a link's open to its close or a dial's forget, and holding a link capable
  once its bundle turns capable through the core's join; and the live audit's
  `links-mirror` clause, which skips only a peer a test mutator changed past
  the feed, every other clause still reading it, with one row per mutator
  that it flags its peer; and the node's resync of the records, after each
  mutator, after a msg1 or msg2 refused at its parse and after a drain with
  nothing queued, and of a link and an index entry a test planted, the entry
  named by its link's records rather than held as a path; and of a peer a
  test planted on a link the map lacks, at the pair the peer is at, and of
  an entry naming such a link, which is no inbound leg until the link is
  put in the map. The clause on real nodes is in
  `../../tests/settle/live.rs`.
- `peers.rs`: the peer table: that links are numbered from one and no number is
  given twice, that an index it lent comes back from a session of another key
  and from a move of a peer it does not hold, where a move leaves a held peer,
  that a lease put in a handshake's entry frees the one it held, that a dropped
  handshake takes its entry and its link, that a dial still connecting is
  taken by its place and forgotten by its link, that a tree announce held back is
  owed until one is sent, that an unsent counter counts only for the session it
  was taken from, that a cutover starts a session's counts again, when the path
  tick has work, and that what the sources list for a peer goes once the peer is
  not held.
- `plan.rs`: each transition's plan against the statements its sites ran,
  in their order, written beside each effect; that every transition but a
  cutover has a list and every effect is in one; each announcing
  transition's failure line; that a redial proven on the held link runs
  the move's effects that keep the link, in the move's order, through a
  list no transition selects; and the scan that `../exec/plan.rs` and
  `../exec/mod.rs` deny wildcard arms and hold none, through `table.rs`'s.
  That scan reads both files with LF line endings, and a test runs it on
  CRLF copies. The tests read the cases of `table.rs`, so a new case is
  planned here too.
- `remove.rs`: that every way the node removes a peer runs the one removal
  routine of `../exec/remove.rs`, by a scan of the node's code outside its
  tests for a peer taken out of the peer map, with its exemptions and a
  planted line.
- `owners.rs`: that an owner, a part of the node that only decides and asks for
  the rest through the work queue (`../../work.rs`), has no `async` code, clock
  read, channel, log line or use of `Node`, and that its fields are private: its
  one file, or every source of its directory but the one named as the host's,
  which must still need to be left out, and offers only what is listed, since the
  scan does not follow a call into it; that no file of such a directory names the
  executor (`../exec/`); and
  that every module with effects of its own is on its list of owners, and every
  kind of effect the node's queue takes on that list or on `fips-core`'s, whose
  owners that crate's tests scan. An owner there that asks for nothing through
  the queue names no effects. The scan is `fips_core::scan`'s; it goes by
  names and finds a planted line of each kind.
- `scans.rs`: that no code of fips-mesh outside its tests builds,
  renews or closes a link's rekey or path machine but through the
  settlement core's join, with each exemption's reason and a check that
  each still names a call: a `.close(` with any argument counts, but in the
  files that close only flows and channels, and a path machine counts under
  either name, `Bundle` or `PeerBundle`; that the settlement core's table
  is stepped, polled, reaped and closed (`Table::step`, `poll`, `reap_leg`,
  `close`) only in `../peers/step.rs`, whose methods that do it are called only
  from `../decide.rs` and the two path feeds of `../exec/`,
  `pathed_core` and `release_core`, each with its reason; that only
  `crates/fips/src/peer/active.rs` asks the join for a change of machines, one function
  for each, and that only `../exec/` calls those functions in the node's
  code but for a crossing's move and a redial proven on the held link at
  their sites, and the peer table, which lends them the index allocator; and
  that the settlement
  core's gate constants, the rekey machine's parameters and constants and
  the node-address ordering (`cross_connection_winner`, and a comparison
  or `cmp` of a node address) appear in fips-mesh only on its exempt
  list, each item with its reason: the configuration mappings
  (`../params.rs`, `link_params`, the session's `session_params`), the
  core built and the gates' own parameters, the configuration's checks of
  the rekey jitter and cap, compile-time assertions, and the address
  comparisons of NAT traversal and the BLE transport, which choose before
  any handshake or below the link layer.
  Each scan finds planted lines of every shape it reads.
- `writers.rs`: that each method that changes the peer table, but for the steps
  `scans.rs` lists, is called only from the functions on its list, each of which
  still calls it; that `get_mut`, which hands out a peer to change in place, is
  called only from the few listed with a reason; the same of each function of
  `Node` that only passes such a change on; and that no code outside the table
  takes the whole of it to write, by a borrow, a pattern or an assignment, which a
  call through another name than `peers` takes.

`owners.rs`, `remove.rs`, `scans.rs` and `writers.rs` walk the source with `crates/fips/src/node/tests/survivors.rs`'s
`sources`, and name each file with its `label`: the file's path below `src/`,
its components joined with `/`, which is what their lists of allowed sites are
written in. They read each file as it is checked out; every scan in them reads
by line, so a CRLF checkout reads as an LF one.

## Rules for this level

- A new field of `Node`, of its probes, of the supervisor, of its names, of the
  path driver, or of the runtime or a part of it takes a line in `census.rs` in
  the same change, and a new part a list; a new field of an owner in `fips-core`,
  such as the lookups, takes one in `fips_core::scan::OWNERS`. A new exemption
  states why no change to a held peer writes the field.
- A test that builds a state no writer builds goes through `raw` and marks the
  map, as `crates/fips/src/node/settle/README.md` says; a test of a writer does not.
- A scan that compares a file with a path written in the test names it with
  `label`, never with the path's display form, which joins the components
  with `\` on Windows.
- Keep the file list in step with the directory.
