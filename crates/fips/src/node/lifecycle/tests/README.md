# crates/fips/src/node/lifecycle/tests

Unit tests of the files in `crates/fips/src/node/lifecycle/`, kept out of the
source files. Each is declared from the file it tests with `#[cfg(test)]` and a
`#[path = "tests/..."]` attribute, so it stays a child module of that file and
can reach its private items.

- `supervisor.rs`: declared from `../supervisor.rs` as `mod exit_tests`, because
  that file already has an inline `tests` module. What the state machine makes
  of a running node whose transports exit: one with none left still plans a
  stop and a drain; a later exit is published as `Faulted` again, once; a
  presence edge that comes after the last transport's exit moves the node to no
  other state; and an exit beside a transport that waits for its interface is
  `Degraded`.

The inline test blocks in `../supervisor.rs` and `../workers.rs` hold the older
tests and are not converted in passing. Tests that drive a whole node are in
`../../tests/`.
