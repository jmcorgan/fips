# crates/fips/src/node/handlers/session/tests

Unit tests for the files of `crates/fips/src/node/handlers/session/`. Whatever
needs a node with peers and sessions is tested in `crates/fips/src/node/tests/`.

- `mod.rs` is the module `node::handlers::session::tests`: every file of the
  directory logs under the one target, checked on a line each of two files logs
  and by a scan of the source.
- `hold.rs` is a child module of `../hold.rs`, declared there with `#[path]`:
  what a held packet's fate is after a lookup, what restarts its age, and how
  long the routing hold applies.
