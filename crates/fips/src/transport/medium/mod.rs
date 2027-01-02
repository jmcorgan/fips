//! The medium an interface-bound transport's interface runs over, wired or
//! wireless, as the operating system reports it: the fact a link's path
//! machine ranks paths by when their scores are within the switch margin of
//! each other.
//!
//! The classifiers are pure functions of what the operating system reports,
//! so they are tested on any host from captured facts. The reads are thin: on
//! Linux a few files in `sysfs`, on macOS the interface's media word. A transport
//! reads its medium when it binds its interface, at start and again after the
//! interface changes, never on the send path. Anything the read cannot settle is
//! [`Medium::Unknown`], which leaves a path's ranking to its score.

#[cfg(any(target_os = "macos", test))]
mod ifmedia;
#[cfg(any(target_os = "linux", test))]
mod sysfs;

#[cfg(target_os = "macos")]
use ifmedia as system;
#[cfg(target_os = "linux")]
use sysfs as system;

use fips_core::proto::path::Medium;

/// The medium of `interface`, read from the operating system. Unknown where
/// the read fails or the facts do not settle it.
pub(crate) fn read(interface: &str) -> Medium {
    if !plain_name(interface) {
        return Medium::Unknown;
    }
    system::read(interface)
}

/// Whether `interface` can name an interface without leaving the directory
/// that lists it: not empty, no `/`, and neither `.` nor `..`.
fn plain_name(interface: &str) -> bool {
    !interface.is_empty() && !interface.contains('/') && interface != "." && interface != ".."
}

#[cfg(test)]
mod tests;
