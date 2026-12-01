//! Session Index Allocator
//!
//! The session index, its allocator and its error live in
//! `fips_core::utils::index`; this module binds the allocator to
//! [`OsEntropy`](crate::identity::OsEntropy).

/// The session index allocator, drawing its indices from
/// [`OsEntropy`](crate::identity::OsEntropy).
pub type IndexAllocator = fips_core::utils::index::IndexAllocator<crate::identity::OsEntropy>;
