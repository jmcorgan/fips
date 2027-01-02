# crates/fips-core/src/tests

Unit tests for the files at the crate root. This directory is not a module
of its own: each file is attached from its source file with
`#[cfg(test)] #[path = "tests/<file>.rs"] mod tests;`, so it is a child
module of that file, sees its private items and keeps its test names.

- `faults.rs`: tests for `faults.rs` (`faults::tests::...`): the reading of
  `FIPS_NODE_FAULTS`, through the pure `parse` and `load` the process's set
  is built from, since a test in the shared binary cannot set the variable
  for the process. An unknown name panics; empty entries name nothing; every
  switch is found by its own name.

- `scan.rs`: tests for `scan.rs` (`scan::tests::...`): every owner of this
  crate (`scan::OWNERS`) only decides, in each source of its directory and
  of those below it but the tests, and has each of its fields listed; a struct
  made up for the test whose fields are listed passes, and one with a field
  no list names fails; an owner made up for the test passes, and one that
  reads a clock fails. No source outside `transport/` names more of it than
  the types its `mod.rs` re-exports from `types`; the ways to write such a
  path are each found when planted, and the check fails when it read nothing.
  No source in `transport/` but the tests reads a clock, opens a socket, logs, waits
  or asks which system it is built for; a planted line of each kind is found.

- `testutil.rs`: tests for `testutil.rs` (`testutil::tests::...`): the
  bounded runner the rekey explorer uses runs its most jobs at once and
  never more, returns their results in order, raises a job's panic once
  every job has run, and starts each job on a fresh thread.

## Rules for this level

- A file here is named for the source file it tests, one directory up, and
  holds only that file's tests.
- Keep this list in step with the directory.
