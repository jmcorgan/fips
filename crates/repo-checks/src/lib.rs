//! Checks on the repository as a whole, run as this crate's unit tests.
//!
//! Each check reads files outside any one crate: the packaging files, the
//! configurations the packages ship, and the sources of both fips-mesh and
//! fips-core. They live here, in a crate that is never published, so that
//! the published crates' own tests read only what those crates carry. The
//! library is empty; the workspace's bare and workspace-wide test commands
//! run its tests, since every crate under `crates/` is a default member.

#[cfg(test)]
mod tests;
