# crates/fips-core/src/transport/tests

Unit tests for the files one level up. `ethernet/`, `presence/`, `stream/` and
`udp/` have their own.

- `framing.rs`: tests for `framing.rs` (`transport::framing::tests::...`):
  where a frame of each kind ends, read from prefixes written by hand; the
  prefixes that are refused, for their version, phase or length, at the
  largest frame accepted and at each handshake message's own size; and the
  text of each refusal, which a host logs. Reading the bytes is fips-mesh's,
  and so are the tests of it.
- `mtu.rs`: tests for `mtu.rs` (`transport::mtu::tests::...`): a packet of exactly the
  MTU fits and one byte more does not, and the refusal has both numbers.
- `types.rs`: tests for `types.rs`, attached from there with
  `#[cfg(test)] #[path = "tests/types.rs"] mod tests;`, so they are a
  child module of `types` and keep their names
  (`transport::types::tests::...`). They check that clones share their
  bytes and that equality and hashing go by value.

The test of `TransportAddr::from_socket_addr` against `SocketAddr`'s own
`to_string` stays in fips-mesh's `transport` tests, which run
against this code.
