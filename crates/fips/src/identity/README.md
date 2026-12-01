# crates/fips/src/identity

The fips-mesh crate's face of the identity types. The types themselves (the
node identity and keypair, `NodeAddr`, `Ipv6Address`, `PeerIdentity`,
the authentication challenge and response, and the npub and nsec
encodings) live in `fips-core` (`crates/fips-core/src/identity/`, whose README
explains how the identifiers derive from one key), and the rest of this
crate and library users name them there, as `fips_core::identity::...`.
This level binds the core's randomized types to the host's random source.
The module is declared `pub` in `../lib.rs`, which re-exports its two
aliases at the crate root.

## Files

- `mod.rs`, the only file:
  - brings in `ErasingKeypair` as `pub(crate)`, for this crate's own
    use; it publishes no core type;
  - defines `OsEntropy`, the host's `fips_core::entropy::EntropySource`:
    `rand`'s thread-local generator, seeded from the operating system.
    Every core type generic over an entropy source is bound to it in
    this crate by an alias: here, in
    `../utils/index.rs` (`IndexAllocator`), `../cache.rs` (`CoordCache`),
    `../noise.rs` (`HandshakeState`), `../peer/mod.rs` (`LinkProfile`)
    and `../node/session/mod.rs` (`SessionRekey`, `SessionOutputs`,
    `SessionOutput`);
  - defines the aliases `Identity` (`Identity<OsEntropy>`) and
    `AuthChallenge` (`AuthChallenge<OsEntropy>`), so fips-mesh code
    names them without a type parameter.

## Rules for this level

- **No identity logic here.** Derivations, signing and encodings belong
  in `crates/fips-core/src/identity/`; this file only binds.
- **`OsEntropy` is fips-mesh's one entropy source for core types.**
  A core type that needs randomness takes an `EntropySource` parameter,
  and fips-mesh fixes it to `OsEntropy` with an alias rather than
  drawing randomness of its own.
- **No core type is re-exported here.** Each has one public home, its
  `fips_core::identity` path; a library user reaches it through the crate
  root's `pub use fips_core;`. The former names `FipsAddress` and
  `FIPS_ADDRESS_PREFIX` were removed in v0.6.0 with the old-path
  re-exports (`docs/how-to/migrate-an-embedder-to-v0.6.md`).
