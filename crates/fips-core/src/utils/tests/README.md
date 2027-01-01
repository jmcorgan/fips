# crates/fips-core/src/utils/tests

Unit tests for the files one level up.

- `bound_log.rs`: tests for `bound_log.rs`, attached from there with
  `#[cfg(test)] #[path = "tests/bound_log.rs"] mod tests;` (names
  `utils::bound_log::tests::...`). They check that the latch is set once, and
  cleared once, only after a full minute below the bound.
- `hash.rs`: tests for `hash.rs`, attached from there with
  `#[cfg(test)] #[path = "tests/hash.rs"] mod tests;` (names
  `utils::hash::tests::...`). They check that a `KeyedHasher` takes its
  key from the entropy source it is built with, and both of its 64-bit
  halves, not only the first.
- `index.rs`: tests for `index.rs`, attached from there with
  `#[cfg(test)] #[path = "tests/index.rs"] mod tests;`, so they keep
  their names (`utils::index::tests::...`). They check the byte
  round trip and the hex display, and the allocator: allocation, freeing,
  reserving, clearing and uniqueness, under `TestEntropy`, and that it
  draws its indices from its entropy source (under `FixedEntropy<1>`
  every draw is the same value, so the second allocation is exhausted).
- `onlink.rs`: tests for `onlink.rs`, attached from there with
  `#[cfg(test)] #[path = "tests/onlink.rs"] mod tests;` (names
  `utils::onlink::tests::...`). They check which addresses a set of
  prefixes holds (each family's ranges, IPv4-mapped addresses, a
  zero-length prefix discarded, the families kept apart, `share_link`
  and `contains_on`), and that a read is reported suspect only when it
  failed or left no usable prefix, not when some zero-length prefixes were
  dropped beside usable ones. The test of the system read stays in
  fips-mesh, in `crates/fips/src/utils/tests/onlink.rs`.
- `punch.rs`: the test for `punch.rs`, attached from there with
  `#[cfg(test)] #[path = "tests/punch.rs"] mod tests;` (names
  `utils::punch::tests::...`). It checks the punch-packet test against the
  two prefixes' bytes, another packet, and data too short to hold one.
- `routable.rs`: tests for `routable.rs`, attached from there with
  `#[cfg(test)] #[path = "tests/routable.rs"] mod tests;` (names
  `utils::routable::tests::...`). A table of addresses checks that the
  advert predicate is the three punch predicates plus the reserved term,
  and a documentation address is checked to be punchable but not
  advertisable. The IPv6 forms that carry an IPv4 address are checked in
  fips-mesh, in `crates/fips/src/nostr/machine/adverts/tests/ingest.rs`,
  beside the endpoint rule that uses the verdict.
