# crates/fips/src/node/settle/tests

Unit tests for the files of `crates/fips/src/node/settle/` and of `exec/` below it.
`mod.rs` is the module
`node::settle::tests`, declared in `../mod.rs`, and a file's own tests are
that file's child module, by `#[path]`. They run with the crate's other library
tests.

## Files

- `mod.rs`: each writer of the map wrappers against the statements it
  transcribes (the leg map's record of a candidate rekey among them: only
  such a leg is taken from another transport, and only for a pair its peer
  holds), the rule that only the ways past the writers mark a map, and each
  clause of the audit against a state, built through the writers, that
  breaks it alone.
- `table.rs`: the table's rule stated again as data, one line per row and case,
  against `cell`; that every row and case has a line; that a cause no code
  reaches has no cell outside the record; each row's owner; and the scan that
  `../table.rs` denies wildcard arms and holds none, with `wildcard_arms` and
  `denies_wildcards` for another file that does the same. It is a child module
  of `../table.rs`, declared there with `#[path]`, as `node::settle::table::tests`.
- `census.rs`: every field of `Node`, of its probes, of its sessions, of the
  supervisor, of its names, of the path driver, and of the node's runtime and its parts, each with
  what holds it (a map wrapper of this module, the facets of the table whose
  rows it holds, or an exemption with its reason), read against the structs'
  source; that every facet has a field and every map wrapper is the table's;
  that a struct inside another names the facets of the field that holds it, and
  an owner in `fips-core` too, whose fields are listed in `fips_core::scan` and
  read against its source by that crate's tests; that `ActivePeer` has no
  setter but the listed ones; and that every field of the peer's record is
  `pub(super)`. Each scan finds a planted line. The sources are read with LF
  line endings, and a test reads and plants in a CRLF copy, as a Windows
  checkout has. The census cannot tell a field put on the exempt list wrongly.
- `defaults.rs`: the link rekey and path settings the node derives at the
  default configuration, at each multipath setting, against the ones
  `fips_core::proto::settle::parity` states for the schedules a real node
  and the joint world both run, so the two run alike.
- `decide.rs`: the resync of a link a test put in the link map, a record
  held as a leg at its setup pair in the node's table, and of a peer a test
  planted on a link the map lacks, held on a record of its own at the
  peer's pair (the counterparts of master's planted-resync tests in
  `links.rs`).
- `params.rs`: the core's parameters from the node's configuration,
  against the core's defaults and against the node's own msg1 resend
  schedule.
- `links.rs`: the settlement core's link records the link table keeps, from
  a link's open to its close or a dial's forget, and holding a link capable
  once its bundle turns capable through the core's join; the node's resync
  of the records from a link, an index entry and a peer a test planted past
  the writers; and the live audit's
  `links-mirror` clause, which skips only a peer a test mutator changed past
  the feed, every other clause still reading it, with one row per mutator
  that it flags its peer. The clause on real nodes is in
  `../../tests/settle/live.rs`.
- `plan.rs`: each transition's plan against the statements its sites ran,
  in their order, written beside each effect; that every transition but a
  cutover has a list and every effect is in one; each announcing
  transition's failure line; and the scan that `../exec/plan.rs` and
  `../exec/mod.rs` deny wildcard arms and hold none, through `table.rs`'s.
  That scan reads both files with LF line endings, and a test runs it on
  CRLF copies. The tests read the cases of `table.rs`, so a new case is
  planned here too.
- `remove.rs`: that every way the node removes a peer runs the one removal
  routine of `../exec/remove.rs`, by a scan of the node's code outside its
  tests for a peer taken out of the peer map, with its one exemption and a
  planted line.
- `owners.rs`: that an owner, a part of the node that only decides and asks for
  the rest through the work queue (`../../work.rs`), has no `async` code, clock
  read, channel, log line or use of `Node`, and that its fields are private: its
  one file, or every source of its directory but the one named as the host's,
  which must still need to be left out, and offers only what is listed, since the
  scan does not follow a call into it; and
  that every module with effects of its own is on its list of owners, and every
  kind of effect the node's queue takes on that list or on `fips-core`'s, whose
  owners that crate's tests scan. An owner there that asks for nothing through
  the queue names no effects. The scan is `fips_core::scan`'s; it goes by
  names and finds a planted line of each kind.
- `scans.rs`: that no code of fips-mesh outside its tests builds,
  renews or closes a link's rekey or path machine but through the
  settlement core's join, with each exemption's reason and a check that
  each still names a call; that the settlement core's table is stepped,
  polled, reaped and closed (`Table::step`, `poll`, `reap_leg`, `close`)
  only from `../decide.rs`, the path inputs and the dial's quiet at its
  msg2 included; that only `crates/fips/src/peer/active.rs` asks the join for a change
  of machines, one function for each, and that only `../exec/` calls those
  functions in the node's code but for a crossing's move at its sites; and
  that the settlement core's gate constants, the rekey machine's
  parameters and constants and the node-address ordering
  (`cross_connection_winner`, and a comparison or `cmp` of a node address)
  appear in fips-mesh only on its exempt list, each item with its
  reason: the configuration mappings (`../params.rs`, `link_params`, the
  session's `session_params`), a test's leg parameters, the configuration's
  checks of the rekey jitter and cap, compile-time assertions, the
  transport's choice of connection at a promoted link's address, and the
  address comparisons of NAT traversal, which choose before any handshake.
  Each scan finds planted lines of every shape it reads.

`owners.rs`, `remove.rs` and `scans.rs` walk the source with `crates/fips/src/node/tests/survivors.rs`'s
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
