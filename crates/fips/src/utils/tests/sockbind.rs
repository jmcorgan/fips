//! The `fips` group lookup behind every socket bind, and who may open the
//! socket when the group is missing.

use super::{bind, fips_group_id, set_socket_access};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

/// Threads looking the group up at once.
const THREADS: usize = 8;

/// Lookups each of those threads makes.
const LOOKUPS: usize = 200;

/// Lookups from many threads at once all agree with one made alone, and
/// leave the heap intact.
///
/// Every socket bind looks the group up, and a process running several nodes
/// binds from several threads at once. A lookup through libc's static
/// buffers, as `getgrnam` makes, corrupts musl's heap under this load, so on
/// musl a regression fails this test by killing the test binary (a crash in
/// `free`) rather than by an assertion. glibc locks its static buffers, so
/// there the test guards only the agreement.
#[test]
fn group_lookups_on_many_threads_at_once_agree_and_leave_the_heap_intact() {
    let alone = fips_group_id();
    let start = std::sync::Barrier::new(THREADS);
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                start.wait();
                for _ in 0..LOOKUPS {
                    assert_eq!(fips_group_id(), alone);
                }
            });
        }
    });
}

/// The permission bits of `path`.
fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// A bound socket is open to a group only when that group is `fips`. On a
/// host with no such group, or where the daemon may not give the socket to
/// it, the socket still has the daemon's own group, whose members could
/// otherwise control the node.
///
/// Which case runs depends on the host and the user; both are checked.
#[tokio::test]
async fn a_bound_socket_is_open_to_its_group_only_when_that_group_is_fips() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run").join("control.sock");
    let _listener = bind(&path, "test").unwrap();
    let group = std::fs::metadata(&path).unwrap().gid();
    let expected = if fips_group_id() == Some(group) {
        0o770
    } else {
        0o700
    };
    assert_eq!(
        mode_of(&path),
        expected,
        "mode of a socket with group {group}, where the fips group is {:?}",
        fips_group_id()
    );
}

/// The socket is its owner's alone until its group is known to be `fips`,
/// and stays so when the group cannot be changed.
#[test]
fn a_socket_stays_its_owners_alone_until_and_unless_its_group_becomes_fips() {
    let dir = tempfile::tempdir().unwrap();
    for (changed, expected) in [(false, 0o700), (true, 0o770)] {
        let path = dir.path().join(format!("{changed}.sock"));
        std::fs::File::create(&path).unwrap();
        let mut during = None;
        set_socket_access(&path, None, |socket| {
            during = Some(mode_of(socket));
            changed
        })
        .unwrap();
        assert_eq!(during, Some(0o700), "mode while the group is changed");
        assert_eq!(mode_of(&path), expected, "group changed: {changed}");
    }
}
