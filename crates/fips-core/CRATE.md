# fips-core

The protocol core of [FIPS](https://fips.network), a distributed,
decentralized mesh routing protocol: node identities and their encodings,
the wire formats and their codecs, the Noise IK and XK handshakes and
sessions, and the sans-IO state machines of every protocol layer (links,
sessions, the spanning tree, bloom filters, routing, lookups, metrics).

It is for two kinds of user: a host that drives the protocol over its own
I/O, such as a daemon, a mobile app or a microcontroller firmware, and an
embedder that wants FIPS identities, addresses or wire formats without the
daemon. The daemon, its transports and the `fips` library it is built on
are published as [`fips-mesh`](https://crates.io/crates/fips-mesh), which
depends on this crate.

## Requirements

The crate is `no_std` and needs `alloc`. It has no async runtime, no OS
calls and no target `cfg`, so it builds for any target with an allocator.

The host supplies what the core cannot reach for itself:

- random bytes, through the `EntropySource` trait;
- the time, through the `time::Clock` and `time::Instant` traits.

## Features

None is on by default.

- `ring`: seal and open with `ring`'s AEAD instead of the RustCrypto
  ChaCha20-Poly1305. Hosted builds turn it on for `ring`'s assembly;
  bare-metal builds must leave it off, since `ring` does not build for
  those targets.
- `test-hooks` and `slow-tests`: for the project's own tests. They carry no
  stability promise, and a dependent should not enable them.

The `ring` feature changes the type behind `noise::aead::AeadKey`:
`ring::aead::LessSafeKey` with it, `chacha20poly1305::ChaCha20Poly1305`
without it. `fips-mesh` always enables `ring`, and cargo unifies features
across one build, so a crate that depends on `fips-core` with no features
still gets the `ring` type whenever `fips-mesh` is anywhere in the same
build. Code meant to build either way should not name the concrete type.

## Stability

The public items fall in two tiers, set out in the crate documentation's
"Stability" section. The items the documentation shows are covered by the
semver promise. Items hidden from the documentation, and items compiled
only with `test-hooks`, are outside it and may change in any release.

## Versioning

`fips-core` and `fips-mesh` are released together, from one tag, at the
same version, and `fips-mesh` requires exactly its own version of
`fips-core`.

The first version of this crate is 0.6.0. Versions of `fips-core` below
0.6.0 on crates.io were published from a separate code base and are not
compatible with this crate.

## License

MIT.
