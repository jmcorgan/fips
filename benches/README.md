# benches

Criterion micro-benchmarks for hot paths of the root crate (`fips-mesh`, lib
`fips`). Each file is a separate bench target that links the library as an
outside crate would, so it can use only what `fips` exports publicly.

Run them with `cargo bench --bench <name>`; criterion writes its reports,
HTML included, under `target/criterion/`. Nothing runs them in CI. The
`--all-targets` clippy runs in `.github/workflows/ci.yml` and
`testing/ci-local.sh` compile and lint them, so a bench that stops building
fails there.

## Files

- `routing_next_hop.rs`: `find_next_hop`'s candidate selection, which runs
  once per forwarded data packet, comparing the former path (materialise a
  `Vec<NodeAddr>`, clone each surviving coordinate into a second vector, then
  select) with the current one (filter and select inline over borrowed
  peers), at several peer counts. A counting global allocator prints the heap
  allocations each path makes before the timings. The production selector
  and `RoutingView` are `pub(crate)`, so the file carries copies of both
  implementations over the public routing types rather than widening their
  visibility; a change to the real selector is not seen here until the copy
  is updated.
- `transport_addr_clone.rs`: `TransportAddr`, the shared address type,
  against the former `Vec<u8>` backing: cloning, building from a
  `SocketAddr` on the receive path and then cloning, and a producer cloning
  while a consumer on another thread drops. The cross-thread case includes
  the bounded channel's cost in both measurements.
- `coord_cache.rs`: `CoordCache::get`, which the forwarding path calls per
  routed packet, for hits and misses at a small cache and at the default
  capacity of 50,000 entries.
- `noise_aead.rs`: sealing and opening on the Noise transport paths at 64 and
  1400 bytes behind a 16-byte associated-data header: through
  `NoiseSession` as the node's own task does (`session/*`), as the Unix
  encrypt and decrypt workers do per packet with a handed-out key and an
  in-place seal or open (`worker/*`), and the key hand-out alone
  (`handout/send_cipher_clone`).

`coord_cache.rs` uses only API that existed both before and after the cache
moved into `fips-core`, so the same file runs against trees from either side
of that move for comparison. `noise_aead.rs` does not on this line: it builds
its session pair with the Noise XX handshake (`HandshakeState::new_initiator`
taking only the local keypair, then `write_message_1` to `read_message_3`),
which the trees from before the move lack, so it runs only against trees
that carry the XX handshake.

## Rules for changing it

- Each file is declared in the root `Cargo.toml` as a `[[bench]]` target with
  `harness = false`, because `criterion_main!` supplies `main`. A new file
  needs the same entry.
- Criterion is a dev-dependency, and benches compile with dev-dependency
  features, which include `fips-core`'s `test-hooks`.
- The published crate carries this directory (`/benches/**` in the
  package's `include` list), this README with it.
