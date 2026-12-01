//! Tests for the config search a start without `--config` makes (`search_for`,
//! `mod.rs`): a root start reads only the system paths, refuses a file there
//! that root does not own or that its group or any user can write, and names
//! the user files it passes over; any other start reads every search path.
//! `load_as` is the load built on it. Both take the effective uid and a file
//! lookup (owner and mode) as parameters, because the tests do not run as root
//! and cannot write the system paths.

use super::{Config, ConfigError, FileStat, search_for, stat_of};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// The user config, `~/.fips.yaml` and `./fips.yaml`, as root's search
/// would name them.
fn user_paths() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/root/.config/fips/fips.yaml"),
        PathBuf::from("/root/.fips.yaml"),
        PathBuf::from("./fips.yaml"),
    ]
}

/// The system paths followed by [`user_paths`], as the search lists them.
fn every_path() -> Vec<PathBuf> {
    let mut paths = Config::system_paths();
    paths.extend(user_paths());
    paths
}

/// A file lookup that reports every file present, owned by `uid`, mode 0644.
fn owned_by(uid: libc::uid_t) -> impl Fn(&Path) -> std::io::Result<Option<FileStat>> {
    with_mode(uid, 0o644)
}

/// A file lookup that reports every file present, owned by `uid`, with
/// permission bits `mode`.
fn with_mode(uid: libc::uid_t, mode: u32) -> impl Fn(&Path) -> std::io::Result<Option<FileStat>> {
    move |_| Ok(Some(FileStat { uid, mode }))
}

#[test]
fn a_root_start_reads_only_the_system_paths_never_home_the_user_dir_or_the_working_dir() {
    let search = search_for(0, every_path(), &Config::system_paths(), owned_by(0)).unwrap();
    assert_eq!(search.read, Config::system_paths());
    for user in user_paths() {
        assert!(!search.read.contains(&user), "{} is read", user.display());
    }
}

#[test]
fn a_root_start_lists_each_user_file_present_as_skipped_and_none_that_is_absent() {
    let search = search_for(0, every_path(), &Config::system_paths(), owned_by(0)).unwrap();
    assert_eq!(search.skipped, user_paths());

    let present = PathBuf::from("./fips.yaml");
    let search = search_for(0, every_path(), &Config::system_paths(), |p: &Path| {
        Ok((p == present).then_some(FileStat {
            uid: 1000,
            mode: 0o644,
        }))
    })
    .unwrap();
    assert_eq!(search.skipped, vec![present]);
}

#[test]
fn a_root_start_refuses_a_system_config_root_does_not_own_naming_the_file_and_owner() {
    let system = Config::system_paths();
    let err = search_for(0, every_path(), &system, owned_by(1000)).unwrap_err();
    match &err {
        ConfigError::NotRootOwned { path, uid } => {
            assert_eq!(path, &system[0]);
            assert_eq!(*uid, 1000);
        }
        other => panic!("expected the ownership refusal, got {other}"),
    }
    let text = err.to_string();
    assert!(text.contains(&system[0].display().to_string()), "{text}");
    assert!(
        text.contains("uid 1000") && text.contains("--config"),
        "{text}"
    );
}

#[test]
fn a_root_start_passes_over_a_system_path_with_nothing_there() {
    let system = Config::system_paths();
    let search = search_for(0, every_path(), &system, |_| Ok(None)).unwrap();
    assert_eq!(search.read, system);
    assert!(search.skipped.is_empty(), "{:?}", search.skipped);
}

#[test]
fn a_root_start_refuses_a_system_config_whose_owner_cannot_be_read() {
    let err = search_for(0, every_path(), &Config::system_paths(), |_| {
        Err(std::io::ErrorKind::PermissionDenied.into())
    })
    .unwrap_err();
    assert!(matches!(err, ConfigError::ReadFile { .. }), "{err}");
}

#[test]
fn a_non_root_start_reads_every_search_path_whoever_owns_it_and_skips_nothing() {
    for euid in [1, 1000, 65534] {
        let search =
            search_for(euid, every_path(), &Config::system_paths(), owned_by(4242)).unwrap();
        assert_eq!(search.read, every_path(), "euid {euid}");
        assert!(
            search.skipped.is_empty(),
            "euid {euid}: {:?}",
            search.skipped
        );
    }
}

#[test]
fn the_search_puts_the_system_paths_first() {
    let search = Config::search_paths();
    let system = Config::system_paths();
    assert!(search.starts_with(&system), "{search:?}");
    assert!(
        search[system.len()..].contains(&PathBuf::from(".").join("fips.yaml")),
        "{search:?}"
    );
}

#[test]
fn stat_of_reads_a_files_owner_and_permission_bits_and_none_for_nothing_there() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("fips.yaml");
    std::fs::write(&path, "").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    assert_eq!(
        stat_of(&path).unwrap(),
        Some(FileStat {
            uid: euid,
            mode: 0o640
        })
    );
    assert_eq!(stat_of(&dir.path().join("absent.yaml")).unwrap(), None);
}

#[test]
fn stat_of_follows_a_symlink_and_reports_the_target_files_mode_not_the_links() {
    let dir = tempfile::TempDir::new().unwrap();
    let target = dir.path().join("target.yaml");
    std::fs::write(&target, "").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = dir.path().join("fips.yaml");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    assert_eq!(stat_of(&link).unwrap().unwrap().mode, 0o600);
}

#[test]
fn a_root_start_refuses_a_group_writable_system_config_naming_the_file_the_bit_and_the_mode() {
    let system = Config::system_paths();
    let err = search_for(0, every_path(), &system, with_mode(0, 0o664)).unwrap_err();
    match &err {
        ConfigError::Writable { path, mode, kind } => {
            assert_eq!(path, &system[0]);
            assert_eq!(*mode, 0o664);
            assert_eq!(*kind, "group-writable");
        }
        other => panic!("expected the writable refusal, got {other}"),
    }
    let text = err.to_string();
    assert!(text.contains(&system[0].display().to_string()), "{text}");
    assert!(
        text.contains("group-writable") && text.contains("mode 0664"),
        "{text}"
    );
    assert!(
        text.contains("chmod 600") && text.contains("chmod 640") && text.contains("--config"),
        "{text}"
    );
}

#[test]
fn a_root_start_refuses_a_world_writable_system_config_naming_the_bit_and_the_mode() {
    let system = Config::system_paths();
    for (mode, kind, shown) in [
        (0o646, "world-writable", "mode 0646"),
        (0o602, "world-writable", "mode 0602"),
        (0o666, "group- and world-writable", "mode 0666"),
    ] {
        let err = search_for(0, every_path(), &system, with_mode(0, mode)).unwrap_err();
        assert!(
            matches!(&err, ConfigError::Writable { kind: k, .. } if *k == kind),
            "mode {mode:o}: {err}"
        );
        let text = err.to_string();
        assert!(text.contains(kind) && text.contains(shown), "{text}");
    }
}

#[test]
fn a_root_start_reads_a_root_owned_system_config_of_mode_0600_0640_0644_or_0400() {
    let system = Config::system_paths();
    for mode in [0o600, 0o640, 0o644, 0o400] {
        let search = search_for(0, every_path(), &system, with_mode(0, mode))
            .unwrap_or_else(|e| panic!("mode {mode:o} refused: {e}"));
        assert_eq!(search.read, system, "mode {mode:o}");
    }
}

#[test]
fn a_root_start_names_the_owner_not_the_mode_for_a_writable_file_root_does_not_own() {
    let err = search_for(
        0,
        every_path(),
        &Config::system_paths(),
        with_mode(1000, 0o666),
    )
    .unwrap_err();
    assert!(
        matches!(err, ConfigError::NotRootOwned { uid: 1000, .. }),
        "{err}"
    );
}

#[test]
fn a_root_start_skips_a_writable_user_config_without_refusing_the_start() {
    let system = Config::system_paths();
    let search = search_for(0, every_path(), &system, |p: &Path| {
        Ok(Some(if system.iter().any(|s| s == p) {
            FileStat {
                uid: 0,
                mode: 0o600,
            }
        } else {
            FileStat {
                uid: 1000,
                mode: 0o666,
            }
        }))
    })
    .unwrap();
    assert_eq!(search.read, system);
    assert_eq!(search.skipped, user_paths());
}

#[test]
fn a_non_root_start_reads_a_writable_config_as_before() {
    for euid in [1, 1000, 65534] {
        let search = search_for(
            euid,
            every_path(),
            &Config::system_paths(),
            with_mode(0, 0o666),
        )
        .unwrap();
        assert_eq!(search.read, every_path(), "euid {euid}");
        assert!(search.skipped.is_empty(), "euid {euid}");
    }
}

/// A system and a user config in a temporary directory, each setting
/// `node.rekey.after_secs` to its own value, as the search would list them.
struct Planted {
    _dir: tempfile::TempDir,
    system: PathBuf,
    user: PathBuf,
}

impl Planted {
    /// Write the two files: the system one sets 300, the user one 900. The
    /// system file is set to mode 0644 whatever the umask.
    fn new() -> Self {
        let dir = tempfile::TempDir::new().unwrap();
        let system = dir.path().join("system.yaml");
        let user = dir.path().join("fips.yaml");
        std::fs::write(
            &system,
            "node:\n  rekey:\n    after_secs: 300\ntransports:\n  udp: {}\n",
        )
        .unwrap();
        std::fs::write(
            &user,
            "node:\n  rekey:\n    after_secs: 900\ntransports:\n  udp: {}\n",
        )
        .unwrap();
        std::fs::set_permissions(&system, std::fs::Permissions::from_mode(0o644)).unwrap();
        Self {
            _dir: dir,
            system,
            user,
        }
    }

    /// Load the pair through `load_as` under `euid`, every file owned by
    /// root, and return what loaded with the log the load wrote.
    fn load(&self, euid: libc::uid_t) -> ((Config, Vec<PathBuf>), crate::testutil::LogCapture) {
        let (loaded, logs) = crate::testutil::capture_logs(|| self.try_load(euid));
        (loaded.expect("the planted configs must load"), logs)
    }

    /// Load the pair through `load_as` under `euid`, each file reported as
    /// owned by root with its real permission bits.
    fn try_load(&self, euid: libc::uid_t) -> Result<(Config, Vec<PathBuf>), ConfigError> {
        let paths = vec![self.system.clone(), self.user.clone()];
        let system = [self.system.clone()];
        Config::load_as(euid, paths, &system, |p: &Path| {
            stat_of(p).map(|found| found.map(|stat| FileStat { uid: 0, ..stat }))
        })
    }

    /// Set the system file's permission bits to `mode`.
    fn chmod_system(&self, mode: u32) {
        std::fs::set_permissions(&self.system, std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

#[test]
fn a_root_load_does_not_apply_a_planted_user_config_and_warns_naming_it() {
    let planted = Planted::new();
    let ((config, loaded), logs) = planted.load(0);

    assert_eq!(loaded, vec![planted.system.clone()]);
    assert_eq!(config.node.rekey.after_secs, 300);
    let named: Vec<String> = logs
        .warnings()
        .into_iter()
        .filter(|w| w.contains(&planted.user.display().to_string()))
        .collect();
    assert!(
        named.len() == 1 && named[0].contains("--config"),
        "one warning must name the skipped file and --config, got {:?}",
        logs.warnings()
    );
}

#[test]
fn a_non_root_load_layers_the_user_config_over_the_system_one_without_a_warning() {
    let planted = Planted::new();
    let ((config, loaded), logs) = planted.load(1000);

    assert_eq!(loaded, vec![planted.system.clone(), planted.user.clone()]);
    assert_eq!(config.node.rekey.after_secs, 900);
    assert!(
        !logs.warnings().iter().any(|w| w.contains("not read")),
        "{:?}",
        logs.warnings()
    );
}

#[test]
fn a_root_load_refuses_a_system_config_file_whose_group_or_any_user_can_write_it() {
    let planted = Planted::new();
    for (mode, kind) in [(0o664, "group-writable"), (0o646, "world-writable")] {
        planted.chmod_system(mode);
        let err = planted.try_load(0).unwrap_err();
        assert!(
            matches!(&err, ConfigError::Writable { path, mode: m, kind: k }
                if path == &planted.system && *m == mode && *k == kind),
            "mode {mode:o}: {err}"
        );
    }
}

#[test]
fn a_root_load_reads_a_system_config_file_of_mode_0600_or_0640() {
    let planted = Planted::new();
    for mode in [0o600, 0o640] {
        planted.chmod_system(mode);
        let ((config, loaded), _) = planted.load(0);
        assert_eq!(loaded, vec![planted.system.clone()], "mode {mode:o}");
        assert_eq!(config.node.rekey.after_secs, 300, "mode {mode:o}");
    }
}

#[test]
fn a_non_root_load_reads_a_world_writable_system_config_file_as_before() {
    let planted = Planted::new();
    planted.chmod_system(0o666);
    let ((config, loaded), _) = planted.load(1000);
    assert_eq!(loaded, vec![planted.system.clone(), planted.user.clone()]);
    assert_eq!(config.node.rekey.after_secs, 900);
}

#[test]
fn a_config_file_named_with_config_is_read_as_given_even_when_world_writable() {
    let planted = Planted::new();
    planted.chmod_system(0o666);
    let config = Config::load_file(&planted.system).expect("--config reads the file as given");
    assert_eq!(config.node.rekey.after_secs, 300);
}
