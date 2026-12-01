# crates/fips/src/native/client/tests

Unit tests for files in `crates/fips/src/native/client/` that keep their
tests outside the source file. Each file here is a child module of the
source file it tests, declared from that file as
`#[cfg(test)] #[path = "tests/<file>.rs"] mod <name>;`, so it reaches that
file's private items.

- `codec_parse.rs` tests `../codec.rs` as module `parse_tests`: the
  `connect` and `listen` lines this client writes are read by the daemon's
  own line reader (`crate::control::protocol::Request`) and
  `crate::native::protocol::parse`, and parse as the commands they were
  built for. The daemon refuses any other request shape, so a change to
  the client's encoding that the daemon would refuse fails here rather
  than against a live daemon.

## Rules

- `../codec.rs` and `../mod.rs` keep their older inline `mod tests`
  blocks; new tests go here, declared under a different module name. The
  inline blocks are not converted in passing.
