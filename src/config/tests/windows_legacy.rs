//! Tests for what Windows no longer reads from the drive-relative
//! `\etc\fips`: the files left there that a start reports (`etc_files`,
//! `mod.rs`), now the peer lists as well as the config and key; the config
//! search, which no longer probes it; and the key directory of a start that
//! loads no config, which is the system config directory.
//!
//! The search-path tests are `cfg(windows)`, so they run only in GitHub CI's
//! Windows job: a coverage gap on every other host.

use super::*;

/// A presence check that reports exactly `files` as existing.
fn present(files: &[PathBuf]) -> impl Fn(&Path) -> bool + '_ {
    move |p| files.iter().any(|f| f == p)
}

#[test]
fn etc_files_reports_peer_lists_left_in_etc_fips() {
    let etc = Path::new("/etc-legacy/fips");
    let allow = etc.join("peers.allow");
    let deny = etc.join("peers.deny");
    let loaded = [Path::new("/sys-cfg/fips").join(CONFIG_FILENAME)];

    assert_eq!(
        etc_files(&loaded, None, etc, present(&[allow.clone(), deny.clone()])),
        [allow.clone(), deny.clone()],
        "peer lists left in \\etc\\fips are no longer applied and must be reported"
    );
    assert_eq!(
        etc_files(&loaded, None, etc, present(std::slice::from_ref(&deny))),
        [deny],
        "a deny list left alone there must be reported"
    );
}

#[cfg(windows)]
#[test]
fn windows_config_search_never_probes_etc_fips() {
    let probed = PathBuf::from(LEGACY_SYSTEM_CONFIG_DIR).join(CONFIG_FILENAME);
    for path in Config::search_paths() {
        assert!(
            !same_windows_path(&path, &probed),
            "{} is probed, but \\etc\\fips must not be read",
            path.display()
        );
    }
}

/// A start that loads no config takes its key directory from the first
/// search path. That must be the system config directory, where
/// `fipsctl keygen` writes and the service runs, not a directory another
/// account can write. macOS and FreeBSD still probe `/etc/fips` first.
#[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
#[test]
fn a_start_with_no_config_keeps_its_key_in_the_system_config_dir() {
    let first = Config::search_paths()
        .first()
        .cloned()
        .expect("the search has a first path");
    assert_eq!(
        key_file_path(&first),
        Path::new(SYSTEM_CONFIG_DIR).join(KEY_FILENAME)
    );
}
