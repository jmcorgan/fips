# crates/fips-core/src/proto/lookup/tests

Unit tests for mesh lookups, declared from `lookup/mod.rs` as
`#[cfg(test)] mod tests;`, with one exception noted below.

- `mod.rs`: declares the test files.
- `util.rs`: shared fixtures, among them the mock `RoutingView`, whose
  profile answers default to eligible (every peer Full and meeting the
  MTU, the node not a Leaf) unless a test names a peer in `not_full` or
  `mtu_fail` or sets `leaf`.
- `core.rs`: the planners, including a Leaf node that does not forward
  and the exclusion of non-Full peers and of peers below `min_mtu` from
  forwards and initiations, the classification of transit responses and
  the retry ladder in `poll_pending`.
- `forward_sender.rs`: a transit forward never goes back to the peer
  the request came from.
- `limits.rs`: the forward rate limiter and its bound.
- `wire.rs`: the request and response codecs, including TLV entries,
  which a transit's decode and re-encode keep even when their field
  numbers are unknown.
- `core_dedup_eviction.rs`: the dedup cache capacity tests. It is not
  declared in `mod.rs`: `core.rs` attaches it with
  `#[cfg(test)] #[path = "tests/core_dedup_eviction.rs"] mod
  dedup_eviction_tests;`, so it reaches the policy's private items and
  its tests are named `proto::lookup::core::dedup_eviction_tests::...`.
