# `crates/fips/src/node/dataplane/tests/`

Unit tests for the files in `crates/fips/src/node/dataplane/`, one file per
source file, each declared from its source file as a child module:

```rust
#[cfg(test)]
#[path = "tests/<file>.rs"]
mod tests;
```

so it keeps access to the source file's private items.

- `listeners.rs`: tests for `../listeners.rs`, on the guard that holds the
  local sockets' accept loops: `end` returns only once each task is gone,
  and dropping the guard aborts them.

The receive loop's own tests drive a whole node and are in
`crates/fips/src/node/tests/`; the restart of a node on one runtime, which
checks the sockets go with the loop, is in `status.rs` there.
