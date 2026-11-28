//! Caching Entities
//!
//! The coordinate cache and its types live in `fips_core::cache`; this module
//! binds the cache's hasher to [`OsEntropy`](crate::identity::OsEntropy).

/// The coordinate cache, its hasher keyed from [`OsEntropy`](crate::identity::OsEntropy).
pub type CoordCache = fips_core::cache::CoordCache<crate::identity::OsEntropy>;
