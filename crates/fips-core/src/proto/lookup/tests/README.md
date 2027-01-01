# crates/fips-core/src/proto/lookup/tests

Unit tests for mesh lookups, declared from `lookup/mod.rs` as
`#[cfg(test)] mod tests;`, with two exceptions noted below.

- `mod.rs`: declares the test files.
- `util.rs`: shared fixtures: the node made up for a test (`MockView`, which
  also tallies what is counted, and which is no Leaf and has Full peers with
  links of one size unless a test sets `leaf` or names a peer in `not_full` or
  `links`), and
  helpers that hand a request in as the wire carries it and pick the lines and
  sends out of what comes back.
- `owner.rs`: what each event asks for in full, in order: the sends, the lines,
  the counts and the steps.
- `core.rs`: whom a request goes to, including that a Leaf passes none on and
  that peers that are not Full or are below `min_mtu` get none, what becomes of
  a request and of a response, and the retry ladder.
- `forward_sender.rs`: a transit forward never goes back to the peer
  the request came from.
- `limits.rs`: the forward rate limiter and its bound.
- `wire.rs`: the request and response codecs, including TLV entries,
  which a transit's decode and re-encode keep even when their field
  numbers are unknown.
- `core_dedup_eviction.rs`: the dedup cache capacity tests. It is not
  declared in `mod.rs`: `core.rs` attaches it with
  `#[cfg(test)] #[path = "tests/core_dedup_eviction.rs"] mod
  dedup_eviction_tests;`, so its tests are named
  `proto::lookup::core::dedup_eviction_tests::...`. The policy is
  `RecentRequests` in `state.rs`.
- `limits_sign.rs`: the signing budget, attached to `limits.rs` in the same way
  as `sign_limiter_tests`.
