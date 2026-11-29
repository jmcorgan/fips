//! Tests for an ephemeral start over an existing key file: it is refused
//! before anything is written, naming the key path and
//! `node.identity.persistent`, and leaves the key as it was. A clean
//! ephemeral start and a persistent one are unaffected.
//!
//! Also the reads that label an earlier identity's npub in a log line
//! (`key_file_npub`), which no longer have an ephemeral start to run under:
//! they still refuse a symlink, a file that is not a key and one over the
//! read limit.

use super::*;
use std::fs;
use tempfile::TempDir;

/// A config that leaves the identity ephemeral, with a transport so it is
/// not refused as configuring nothing.
const EPHEMERAL: &str = "node:\n  identity: {}\ntransports:\n  udp: {}\n";

/// Write [`EPHEMERAL`] to `dir/fips.yaml` and resolve the identity for it.
fn resolve_ephemeral(dir: &Path) -> Result<ResolvedIdentity, ConfigError> {
    let config_path = dir.join("fips.yaml");
    fs::write(&config_path, EPHEMERAL).unwrap();
    let config = Config::load_file(&config_path).unwrap();
    resolve_identity(&config, std::slice::from_ref(&config_path))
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

#[test]
fn ephemeral_start_over_a_key_file_is_refused_and_leaves_the_key_as_it_was() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("fips.key");
    write_key_file(&key_path, &new_nsec()).unwrap();
    let planted = fs::read(&key_path).unwrap();

    let err = match resolve_ephemeral(dir.path()) {
        Err(e) => e,
        Ok(_) => panic!("an ephemeral start over a key file must be refused"),
    };

    assert!(
        matches!(&err, ConfigError::EphemeralKeyPresent { path } if path == &key_path),
        "expected the refusal naming {}, got {err}",
        key_path.display()
    );
    let text = err.to_string();
    assert!(text.contains(&key_path.display().to_string()), "{text}");
    assert!(text.contains("node.identity.persistent"), "{text}");
    assert_eq!(fs::read(&key_path).unwrap(), planted);
    assert_eq!(
        names(dir.path()),
        ["fips.key", "fips.yaml"],
        "nothing may be written or moved before the refusal"
    );
}

#[cfg(unix)]
#[test]
fn ephemeral_start_over_a_dangling_symlink_at_the_key_path_is_refused() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("fips.key");
    let target = dir.path().join("absent-target");
    std::os::unix::fs::symlink(&target, &key_path).unwrap();

    let err = match resolve_ephemeral(dir.path()) {
        Err(e) => e,
        Ok(_) => panic!("a dangling symlink at the key path must refuse the start"),
    };

    assert!(
        matches!(err, ConfigError::EphemeralKeyPresent { .. }),
        "{err}"
    );
    assert!(
        key_path
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(
        !target.exists(),
        "nothing may be written through the symlink"
    );
}

#[test]
fn repeated_clean_ephemeral_starts_are_not_refused_and_leave_no_key() {
    let dir = TempDir::new().unwrap();
    let mut npubs = Vec::new();
    for start in 1..=3 {
        let resolved = resolve_ephemeral(dir.path())
            .unwrap_or_else(|e| panic!("start {start} was refused: {e}"));
        assert!(matches!(resolved.source, IdentitySource::Ephemeral));
        npubs.push(Identity::from_secret_str(&resolved.nsec).unwrap().npub());
        assert_eq!(
            names(dir.path()),
            ["fips.pub", "fips.yaml"],
            "after start {start}"
        );
    }
    npubs.dedup();
    assert_eq!(
        npubs.len(),
        3,
        "each ephemeral start runs as a new identity"
    );
}

#[test]
fn persistent_start_over_a_key_file_still_uses_it() {
    let dir = TempDir::new().unwrap();
    let config_path = dir.path().join("fips.yaml");
    let key_path = dir.path().join("fips.key");
    fs::write(&config_path, "node:\n  identity:\n    persistent: true\n").unwrap();
    let nsec = new_nsec();
    write_key_file(&key_path, &nsec).unwrap();

    let config = Config::load_file(&config_path).unwrap();
    let resolved = resolve_identity(&config, std::slice::from_ref(&config_path)).unwrap();

    assert!(matches!(&resolved.source, IdentitySource::KeyFile(p) if p == &key_path));
    assert_eq!(resolved.nsec, nsec);
}

#[test]
fn key_file_npub_names_the_key_in_an_ordinary_key_file() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("fips.key.unused");
    let identity = Identity::generate();
    write_key_file(
        &key_path,
        &fips_core::identity::encode_nsec(&identity.keypair().secret_key()),
    )
    .unwrap();

    assert_eq!(key_file_npub(&key_path), Some(identity.npub()));
}

#[test]
fn key_file_npub_reads_nothing_from_a_file_that_is_not_a_key() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("fips.key.unused");
    fs::write(&key_path, "not a key\n").unwrap();

    assert_eq!(key_file_npub(&key_path), None);
}

#[test]
fn key_file_npub_does_not_read_a_file_over_the_size_limit() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("fips.key.unused");
    let padding = " ".repeat(IDENTITY_FILE_READ_LIMIT as usize);
    fs::write(&key_path, format!("{}{padding}", new_nsec())).unwrap();

    assert_eq!(key_file_npub(&key_path), None);
}

#[cfg(unix)]
#[test]
fn key_file_npub_does_not_follow_a_symlink() {
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("real.key");
    let link = dir.path().join("fips.key.unused");
    write_key_file(&target, &new_nsec()).unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    assert_eq!(key_file_npub(&link), None);
}
