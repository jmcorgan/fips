# src/identity

The root crate's face of the identity types. The types themselves (the
node identity and keypair, `NodeAddr`, `Ipv6Address`, `PeerIdentity`,
the authentication challenge and response, and the npub and nsec
encodings) live in `fips-core` (`core/src/identity/`, whose README
explains how the identifiers derive from one key). This level re-exports
them at `crate::identity` and binds the core's randomized types to the
host's random source. The module is declared `pub` in `../lib.rs`, which
re-exports most of these names again at the crate root.

## Files

- `mod.rs`, the only file:
  - re-exports the core identity types, `init_secp` and the NIP-19
    encode and decode functions, and `ErasingKeypair` as `pub(crate)`
    only;
  - defines `OsEntropy`, the host's `fips_core::entropy::EntropySource`:
    `rand`'s thread-local generator, seeded from the operating system.
    Every core type generic over an entropy source is bound to it in
    this crate by an alias beside the type's re-export: here, in
    `../utils/index.rs` (`IndexAllocator`), `../cache.rs` (`CoordCache`),
    `../noise.rs` (`HandshakeState`), `../peer/mod.rs` (`LinkProfile`)
    and `../node/session/mod.rs` (`SessionRekey`, `SessionOutputs`,
    `SessionOutput`);
  - defines the aliases `Identity` (`Identity<OsEntropy>`) and
    `AuthChallenge` (`AuthChallenge<OsEntropy>`), so root crate code
    names them without a type parameter;
  - keeps the deprecated names `FipsAddress` (now `Ipv6Address`) and
    `FIPS_ADDRESS_PREFIX` (now `IPV6_ADDRESS_PREFIX`) so code written
    against them still builds.

## Rules for this level

- **No identity logic here.** Derivations, signing and encodings belong
  in `core/src/identity/`; this file only re-exports and binds.
- **`OsEntropy` is the root crate's one entropy source for core types.**
  A core type that needs randomness takes an `EntropySource` parameter,
  and the root crate fixes it to `OsEntropy` with an alias rather than
  drawing randomness of its own.
- **The deprecated aliases are public API.** `FipsAddress` is also
  re-exported at the crate root, under `#[allow(deprecated)]` in
  `../lib.rs`; `FIPS_ADDRESS_PREFIX` is public only as
  `fips::identity::FIPS_ADDRESS_PREFIX`. Removing either breaks downstream
  code that still names it.
