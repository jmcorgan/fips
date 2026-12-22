//! Bind a Unix domain socket under the FIPS access policy.
//!
//! Every FIPS Unix socket needs the same four things before it can listen: a
//! parent directory that exists and whose ownership is known, any stale socket
//! file removed, a listener bound, and group access applied so members of the
//! `fips` group can reach it. Without that group the socket stays its owner's
//! alone.
//!
//! The policy lives in one place so a change to it reaches every socket rather
//! than whichever copy an author happened to be looking at. All four sockets
//! use it: the control socket, the IPv6 adapter's status socket beside it,
//! the gateway control socket and the native datagram API socket. The gateway
//! previously kept its own copy, which had already drifted in that it never
//! set the parent's mode at all.

#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use tokio::net::UnixListener;
#[cfg(unix)]
use tracing::{debug, warn};

/// Bind a Unix listener at `path` under the FIPS access policy.
///
/// `what` names the socket for diagnostics: it is the noun in the "already in
/// use" error a caller sees when another process is listening there, and a
/// structured field on the directory and stale-socket log lines. The caller
/// emits its own "listening" line, so each socket keeps its own wording.
///
/// Creates missing ancestors, removes a stale socket file, binds, then gives
/// the socket to the `fips` group with mode `0o770`, or leaves it at `0o700`
/// when that cannot be done, and applies `0o750` to the parent when this bind
/// owns the parent. An `AddrInUse` error means a live listener already holds
/// the path.
#[cfg(unix)]
pub fn bind(path: &Path, what: &str) -> Result<UnixListener, std::io::Error> {
    // Creation is useful for diagnostics, but ownership is keyed to directory
    // identity as well: systemd pre-creates /run/fips on every Linux service
    // start and initially owns it as root:root.
    let managed_parent = match path.parent() {
        Some(parent) => {
            let created = ensure_socket_parent(parent)?;
            if created {
                debug!(path = %parent.display(), socket = what, "Created private socket directory");
            }
            (created || crate::config::is_managed_socket_parent(parent)).then(|| parent.to_owned())
        }
        None => None,
    };

    if path.exists() {
        remove_stale_socket(path, what)?;
    }

    // Bound through `sockperm` rather than `UnixListener::bind` directly:
    // bind(2) creates the socket inode as `0777 & !umask`, so under an
    // ordinary umask others could connect in the window between the bind and
    // the `set_socket_access` chmod below. That chmod stays the authority on
    // the final mode; this only closes the window.
    let listener = crate::utils::sockperm::bind(path)?;

    set_socket_access(path, managed_parent.as_deref(), chown_to_fips_group)?;

    Ok(listener)
}

/// Ensure the socket's parent exists and report whether this call created the
/// leaf directory.
///
/// `create_dir` gives us an atomic ownership decision: an `AlreadyExists`
/// result means another actor owns the existing directory, while success means
/// it is safe for this bind to apply FIPS ownership and mode. Missing ancestors
/// are created recursively, but only the requested leaf is later treated as the
/// socket's private directory.
#[cfg(unix)]
fn ensure_socket_parent(parent: &Path) -> Result<bool, std::io::Error> {
    use std::os::unix::fs::DirBuilderExt;

    if parent.as_os_str().is_empty() {
        return Ok(false);
    }

    // Mode carried on creation rather than applied afterwards. A directory
    // made by plain `create_dir` is `0777 & !umask`, and an intermediate
    // ancestor is never chmodded by anything below, so under a permissive
    // umask it would stay world-writable for the life of the host — and a
    // world-writable parent lets an unprivileged account plant an entry at
    // the socket path. 0750 is what `set_socket_access` applies to a managed
    // parent anyway, and what the systemd unit and FreeBSD rc script already
    // use.
    match std::fs::DirBuilder::new().mode(0o750).create(parent) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if parent.is_dir() {
                Ok(false)
            } else {
                Err(error)
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let ancestor = parent.parent().ok_or(error)?;
            ensure_socket_parent(ancestor)?;
            ensure_socket_parent(parent)
        }
        Err(error) => Err(error),
    }
}

/// Apply access policy to a newly bound socket.
///
/// The socket is opened to its group only once `chown_to_fips_group` reports
/// that the group is `fips`. Until then, and for good when there is no such
/// group or the change fails, it has the daemon's own group, and that group's
/// members were never given control of the node. `managed_parent` is either a
/// private directory this bind created or a canonical FIPS runtime directory. A
/// shared or operator-owned existing parent is omitted so it retains its
/// ownership and mode.
///
/// `chown_to_fips_group` is a parameter so the policy can be tested without
/// requiring the `fips` group to exist on the machine running the tests.
#[cfg(unix)]
fn set_socket_access(
    socket_path: &Path,
    managed_parent: Option<&Path>,
    mut chown_to_fips_group: impl FnMut(&Path) -> bool,
) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o700))?;
    if chown_to_fips_group(socket_path) {
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o770))?;
    }

    if let Some(parent) = managed_parent {
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o750))?;
        chown_to_fips_group(parent);
    }

    Ok(())
}

/// Remove a stale socket file.
///
/// If the file exists but no one is listening, remove it so we can bind. This
/// handles unclean daemon exits. A live listener yields `AddrInUse` instead, so
/// two daemons cannot silently take the same path.
///
/// The gap between the connect probe and the bind that follows is accepted
/// rather than closed. Reaching it needs write access to the socket's parent
/// directory, which the packaged layouts give to root alone (0750 and
/// root-owned under both systemd and the FreeBSD rc script), and an account
/// holding it can deny the daemon its socket more simply by squatting the path
/// before the daemon starts. The removal itself unlinks a symlink rather than
/// its target, so it is not an arbitrary delete.
#[cfg(unix)]
fn remove_stale_socket(path: &Path, what: &str) -> Result<(), std::io::Error> {
    match std::os::unix::net::UnixStream::connect(path) {
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            format!("{what} socket already in use: {}", path.display()),
        )),
        Err(_) => {
            debug!(path = %path.display(), socket = what, "Removing stale socket");
            std::fs::remove_file(path)?;
            Ok(())
        }
    }
}

/// Set group ownership of a path to the `fips` group (best-effort), and
/// report whether the path now has that group.
///
/// A missing group is not an error: a source build on a developer machine has
/// no `fips` group, and the socket is still usable by its owner.
#[cfg(unix)]
fn chown_to_fips_group(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Some(gid) = fips_group_id() else {
        debug!(
            "'fips' group not found, skipping chown for {}",
            path.display()
        );
        return false;
    };

    let c_path = match CString::new(path.as_os_str().as_bytes()) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let ret = unsafe { libc::chown(c_path.as_ptr(), u32::MAX, gid) };
    if ret != 0 {
        warn!(
            path = %path.display(),
            error = %std::io::Error::last_os_error(),
            "Failed to chown socket to 'fips' group"
        );
    }
    ret == 0
}

/// The largest buffer [`fips_group_id`] grows to for one group entry.
#[cfg(unix)]
const GROUP_BUF_MAX: usize = 1 << 20;

/// The `fips` group's id, or `None` when the host has no such group or the
/// lookup fails.
///
/// Looked up with `getgrnam_r` into a buffer of this call's own, never with
/// `getgrnam`. Every socket bind asks, and binds run on as many threads as
/// there are nodes in the process. `getgrnam` keeps its result in static
/// storage, and musl also reads `/etc/group` into static line and member
/// buffers that it reallocates with no lock, so two lookups at once can free
/// one buffer twice and corrupt the heap.
#[cfg(unix)]
fn fips_group_id() -> Option<libc::gid_t> {
    let mut buf: Vec<libc::c_char> = vec![0; 1024];
    loop {
        // SAFETY: `group` is a plain C struct of integers and pointers, for
        // which all zeros is a valid value.
        let mut group: libc::group = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::group = std::ptr::null_mut();
        // SAFETY: the name is a NUL-terminated literal, `group` and `found`
        // are live locals, and `buf` is `buf.len()` writable bytes. The
        // entry's strings point into `buf`, and only `gr_gid`, a plain
        // integer, is read from it.
        let rc = unsafe {
            libc::getgrnam_r(
                c"fips".as_ptr(),
                &mut group,
                buf.as_mut_ptr(),
                buf.len(),
                &mut found,
            )
        };
        match rc {
            0 if found.is_null() => return None,
            0 => return Some(group.gr_gid),
            libc::ERANGE if buf.len() < GROUP_BUF_MAX => buf.resize(buf.len() * 2, 0),
            _ => return None,
        }
    }
}

/// The largest buffer [`fips_user_id`] grows to for one passwd entry.
#[cfg(unix)]
const PASSWD_BUF_MAX: usize = 1 << 20;

/// The `fips` account's uid, or `None` when the host has no such account or
/// the lookup fails.
///
/// The control clients trust a server running as this account, which is how
/// the documented unprivileged daemon runs. Looked up with `getpwnam_r` into
/// a buffer of this call's own, for the same reason [`fips_group_id`] uses
/// `getgrnam_r`: `getpwnam` keeps its result in static storage.
#[cfg(unix)]
pub(crate) fn fips_user_id() -> Option<libc::uid_t> {
    let mut buf: Vec<libc::c_char> = vec![0; 1024];
    loop {
        // SAFETY: `passwd` is a plain C struct of integers and pointers, for
        // which all zeros is a valid value.
        let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: the name is a NUL-terminated literal, `passwd` and `found`
        // are live locals, and `buf` is `buf.len()` writable bytes. The
        // entry's strings point into `buf`, and only `pw_uid`, a plain
        // integer, is read from it.
        let rc = unsafe {
            libc::getpwnam_r(
                c"fips".as_ptr(),
                &mut passwd,
                buf.as_mut_ptr(),
                buf.len(),
                &mut found,
            )
        };
        match rc {
            0 if found.is_null() => return None,
            0 => return Some(passwd.pw_uid),
            libc::ERANGE if buf.len() < PASSWD_BUF_MAX => buf.resize(buf.len() * 2, 0),
            _ => return None,
        }
    }
}

/// Remove a socket file at teardown, ignoring a path that is already gone.
#[cfg(unix)]
pub fn cleanup(path: &PathBuf, what: &str) {
    if !path.exists() {
        return;
    }
    match std::fs::remove_file(path) {
        Ok(()) => debug!(path = %path.display(), socket = what, "Socket file removed"),
        Err(error) => {
            warn!(path = %path.display(), socket = what, error = %error, "Failed to remove socket file")
        }
    }
}

#[cfg(all(test, unix))]
#[path = "tests/sockbind.rs"]
mod lookup_tests;

#[cfg(all(test, unix))]
mod tests {
    use super::{ensure_socket_parent, set_socket_access};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn parent_setup_distinguishes_existing_and_created_directories() {
        let temp = tempfile::tempdir().unwrap();
        let existing = temp.path().join("existing");
        std::fs::create_dir(&existing).unwrap();
        assert!(!ensure_socket_parent(&existing).unwrap());

        let nested = temp.path().join("missing").join("fips");
        assert!(ensure_socket_parent(&nested).unwrap());
        assert!(nested.is_dir());
        assert!(!ensure_socket_parent(&nested).unwrap());
    }

    #[test]
    fn access_setup_leaves_an_existing_shared_parent_unchanged() {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().join("shared");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o711)).unwrap();
        let socket = parent.join("control.sock");
        std::fs::File::create(&socket).unwrap();

        let mut chowned = Vec::new();
        set_socket_access(&socket, None, |path| {
            chowned.push(path.to_path_buf());
            true
        })
        .unwrap();

        assert_eq!(chowned, vec![socket.clone()]);
        assert_eq!(
            std::fs::metadata(&parent).unwrap().permissions().mode() & 0o777,
            0o711
        );
        assert_eq!(
            std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
            0o770
        );
    }

    #[test]
    fn access_setup_secures_a_new_private_parent() {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().join("fips");
        std::fs::create_dir(&parent).unwrap();
        let socket = parent.join("control.sock");
        std::fs::File::create(&socket).unwrap();

        let mut chowned = Vec::new();
        set_socket_access(&socket, Some(&parent), |path| {
            chowned.push(path.to_path_buf());
            true
        })
        .unwrap();

        assert_eq!(chowned, vec![socket, parent.clone()]);
        assert_eq!(
            std::fs::metadata(&parent).unwrap().permissions().mode() & 0o777,
            0o750
        );
    }

    #[test]
    fn access_setup_secures_an_existing_managed_parent() {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().join("managed");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = parent.join("control.sock");
        std::fs::File::create(&socket).unwrap();

        let mut chowned = Vec::new();
        set_socket_access(&socket, Some(&parent), |path| {
            chowned.push(path.to_path_buf());
            true
        })
        .unwrap();

        assert_eq!(chowned, vec![socket, parent.clone()]);
        assert_eq!(
            std::fs::metadata(&parent).unwrap().permissions().mode() & 0o777,
            0o750
        );
    }
}
