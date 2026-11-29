//! FIPS Identity System
//!
//! Node identity based on Nostr keypairs (secp256k1). The node_addr is derived
//! from the public key via SHA-256, and the node's IPv6 address is the 0xfd
//! prefix followed by the first 15 bytes of the node_addr.
//!
//! The identity types live in `fips_core::identity`; this module binds the
//! two that draw random bytes, [`Identity`] and [`AuthChallenge`], to
//! [`OsEntropy`].

pub(crate) use fips_core::identity::ErasingKeypair;

/// The local node's identity, drawing its random bytes from [`OsEntropy`].
pub type Identity = fips_core::identity::Identity<OsEntropy>;

/// A random authentication challenge, drawn from [`OsEntropy`].
pub type AuthChallenge = fips_core::identity::AuthChallenge<OsEntropy>;

/// The host's random source for the core's randomized types: `rand`'s
/// thread-local generator, seeded from the operating system.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsEntropy;

impl fips_core::entropy::EntropySource for OsEntropy {
    fn fill(dest: &mut [u8]) {
        rand::Rng::fill_bytes(&mut rand::rng(), dest);
    }
}
