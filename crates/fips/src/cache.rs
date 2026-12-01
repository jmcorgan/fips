//! Caching Entities
//!
//! The coordinate cache and its types live in `fips_core::cache`; this module
//! binds the cache's hasher to [`OsEntropy`](crate::identity::OsEntropy) and
//! its times to the host's monotonic clock, [`HostInstant`](crate::HostInstant).

/// The coordinate cache, its hasher keyed from
/// [`OsEntropy`](crate::identity::OsEntropy) and its times instants of
/// [`HostClock`](crate::HostClock).
pub type CoordCache =
    fips_core::cache::CoordCache<crate::identity::OsEntropy, crate::time::HostInstant>;
