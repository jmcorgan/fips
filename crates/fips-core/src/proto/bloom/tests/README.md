# crates/fips-core/src/proto/bloom/tests

Unit tests for the bloom filter subsystem, declared from `bloom/mod.rs`
as `#[cfg(test)] mod tests;`.

- `mod.rs`: declares the test files.
- `core.rs`: `BloomFilter` operations and the false-positive estimate.
- `returns.rs`: children that give this node's filter back: when a filter
  counts as a return, the standings and what ends them, the pause, the
  limit, and what is merged in each.
- `state.rs`: `BloomState`, the outgoing filter, the send debounce, the
  history of filters sent to each peer, the spacing of the warnings about
  returns and the once-per-peering MTU warning.
- `wire.rs`: the `FilterAnnounce` codec and its bounds.
