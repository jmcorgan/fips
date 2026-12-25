//! Tests for a key save that fails part way (`write_key_file`, `mod.rs`): it
//! leaves what was at the path before it, no file or the old key, and no
//! temporary file. A failed first save therefore does not stop the next start.
//!
//! The write is made to fail, after the open has succeeded, by a file size
//! limit of zero. The limit holds for the whole process, so a test that sets
//! one runs in a child process of its own. Unix only.

use super::*;
use crate::testutil::shortage::run_in_child;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use tempfile::TempDir;

/// Run `f` in a process that may not grow any file: every write to one fails
/// with `EFBIG`, as a write to a full disk fails with `ENOSPC`.
fn with_no_file_growth<T>(f: impl FnOnce() -> T) -> T {
    // SAFETY: setting a signal to be ignored installs no handler. The signal
    // would otherwise end the process at the first refused write.
    assert_ne!(
        unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) },
        libc::SIG_ERR,
        "ignore SIGXFSZ"
    );
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid rlimit for the call to fill in.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit) },
        0,
        "getrlimit"
    );
    let set = |soft| {
        let limit = libc::rlimit {
            rlim_cur: soft,
            ..limit
        };
        // SAFETY: `limit` is a valid rlimit; only the soft limit differs from
        // the one read, so it can be raised again.
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limit) },
            0,
            "setrlimit"
        );
    };
    set(0);
    let result = f();
    set(limit.rlim_cur);
    result
}

/// A fresh secret key in bech32.
fn new_nsec() -> String {
    fips_core::identity::encode_nsec(&Identity::generate().keypair().secret_key())
}

/// The names in `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// The permission bits of the file at `path`.
fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().mode() & 0o7777
}

#[test]
fn a_first_start_that_cannot_write_its_key_leaves_no_key_file_and_the_next_start_saves_one() {
    const TEST: &str = "config::key_save::a_first_start_that_cannot_write_its_key_leaves_no_key_file_and_the_next_start_saves_one";
    if run_in_child(TEST) {
        return;
    }
    let dir = TempDir::new().unwrap();
    let config_path = dir.path().join("fips.yaml");
    let key_path = dir.path().join("fips.key");
    fs::write(&config_path, "node:\n  identity:\n    persistent: true\n").unwrap();
    let config = Config::load_file(&config_path).unwrap();
    let start = || resolve_identity(&config, std::slice::from_ref(&config_path));

    let first = with_no_file_growth(start).unwrap();
    assert!(
        matches!(first.source, IdentitySource::Ephemeral),
        "the key could not be written, so the first start runs unsaved"
    );
    assert_eq!(names(dir.path()), ["fips.yaml"], "after the failed save");

    let second = match start() {
        Ok(resolved) => resolved,
        Err(e) => panic!("the start after a failed save was refused: {e}"),
    };
    assert!(matches!(&second.source, IdentitySource::Generated(path) if path == &key_path));
    assert_eq!(read_key_file(&key_path).unwrap(), second.nsec);
    assert_eq!(names(dir.path()), ["fips.key", "fips.pub", "fips.yaml"]);
}

#[test]
fn a_failed_overwrite_keeps_the_old_key_and_leaves_no_temporary_file() {
    const TEST: &str =
        "config::key_save::a_failed_overwrite_keeps_the_old_key_and_leaves_no_temporary_file";
    if run_in_child(TEST) {
        return;
    }
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("fips.key");
    let old = new_nsec();
    write_key_file(&key_path, &old).unwrap();

    let err = with_no_file_growth(|| write_key_file(&key_path, &new_nsec())).unwrap_err();

    // EFBIG comes from the write, so the open before it succeeded.
    assert!(
        matches!(
            &err,
            ConfigError::WriteKeyFile { path, source }
                if path == &key_path && source.raw_os_error() == Some(libc::EFBIG)
        ),
        "expected the failed write naming the key path, got {err:?}"
    );
    assert_eq!(
        fs::read_to_string(&key_path).unwrap(),
        format!("{old}\n"),
        "the old key must survive a failed overwrite"
    );
    assert_eq!(mode(&key_path), 0o600);
    assert_eq!(names(dir.path()), ["fips.key"]);
}

#[test]
fn a_save_that_cannot_replace_the_path_leaves_no_temporary_file() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("fips.key");
    fs::create_dir(&key_path).unwrap();

    let err = write_key_file(&key_path, &new_nsec()).unwrap_err();

    assert!(
        matches!(&err, ConfigError::WriteKeyFile { path, .. } if path == &key_path),
        "{err:?}"
    );
    assert_eq!(names(dir.path()), ["fips.key"]);
    assert!(key_path.is_dir());
}

#[test]
fn a_temporary_file_left_by_an_interrupted_save_does_not_stop_the_next_one() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("fips.key");
    let temp_path = dir.path().join("fips.key.tmp");
    fs::write(
        &temp_path,
        "nsec1partial and longer than any key ".repeat(4),
    )
    .unwrap();
    fs::set_permissions(&temp_path, fs::Permissions::from_mode(0o644)).unwrap();
    // A descriptor opened on the old file must not see the new key.
    let held = fs::File::open(&temp_path).unwrap();
    let before = held.metadata().unwrap().len();

    let nsec = new_nsec();
    write_key_file(&key_path, &nsec).unwrap();

    assert_eq!(fs::read_to_string(&key_path).unwrap(), format!("{nsec}\n"));
    assert_eq!(mode(&key_path), 0o600);
    assert_eq!(names(dir.path()), ["fips.key"]);
    assert_eq!(held.metadata().unwrap().len(), before);
}

#[test]
fn a_symlink_at_the_temporary_path_is_replaced_and_its_target_left_alone() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("fips.key");
    let victim = dir.path().join("victim");
    fs::write(&victim, "victim contents\n").unwrap();
    symlink(&victim, dir.path().join("fips.key.tmp")).unwrap();

    let nsec = new_nsec();
    write_key_file(&key_path, &nsec).unwrap();

    assert_eq!(read_key_file(&key_path).unwrap(), nsec);
    assert!(key_path.symlink_metadata().unwrap().is_file());
    assert_eq!(fs::read_to_string(&victim).unwrap(), "victim contents\n");
    assert_eq!(names(dir.path()), ["fips.key", "victim"]);
}

/// Root replacing the key of a daemon that runs as another user must leave it
/// a key that daemon can read, as writing into the old file did.
#[test]
#[ignore = "needs root, to own a file as another user"]
fn an_overwrite_by_root_keeps_the_old_key_files_owner() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("fips.key");
    write_key_file(&key_path, &new_nsec()).unwrap();
    std::os::unix::fs::chown(&key_path, Some(1), Some(1)).unwrap();

    let nsec = new_nsec();
    write_key_file(&key_path, &nsec).unwrap();

    let meta = fs::metadata(&key_path).unwrap();
    assert_eq!((meta.uid(), meta.gid()), (1, 1));
    assert_eq!(mode(&key_path), 0o600);
    assert_eq!(read_key_file(&key_path).unwrap(), nsec);
}
