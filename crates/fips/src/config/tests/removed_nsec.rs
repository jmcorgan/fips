//! Tests for the removed `node.identity.nsec` key: both loaders refuse a
//! config file that still sets it, before the empty-config check, and name
//! the key file the key belongs in. A null value set no key and still loads.

use super::*;
use std::fs;
use tempfile::TempDir;

/// A key a config written for an earlier release might carry.
const KEY: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

/// A config that sets `node.identity.nsec` beside settings that load.
fn with_nsec() -> String {
    format!(
        "node:\n  identity:\n    nsec: \"{KEY}\"\n    persistent: true\ntransports:\n  udp: {{}}\n"
    )
}

/// Assert `err` is the refusal for `path`, naming `key` as the key file.
fn assert_refused(err: &ConfigError, path: &Path, key: &Path) {
    match err {
        ConfigError::RemovedNsec { path: p, key: k } => {
            assert_eq!(p, path);
            assert_eq!(k, key);
        }
        other => panic!("expected the nsec refusal, got {other}"),
    }
}

#[test]
fn load_file_refuses_a_config_that_sets_nsec() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("fips.yaml");
    fs::write(&path, with_nsec()).unwrap();

    let err = Config::load_file(&path).unwrap_err();
    assert_refused(&err, &path, &dir.path().join("fips.key"));
}

#[test]
fn load_from_paths_refuses_a_config_that_sets_nsec() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("fips.yaml");
    fs::write(&path, with_nsec()).unwrap();

    let err = Config::load_from_paths(std::slice::from_ref(&path)).unwrap_err();
    assert_refused(&err, &path, &dir.path().join("fips.key"));
}

#[test]
fn load_from_paths_names_the_key_file_beside_the_last_config_loaded() {
    let low = TempDir::new().unwrap();
    let high = TempDir::new().unwrap();
    let low_path = low.path().join("fips.yaml");
    let high_path = high.path().join("fips.yaml");
    fs::write(&low_path, with_nsec()).unwrap();
    fs::write(&high_path, "node:\n  leaf_only: true\n").unwrap();

    let err = Config::load_from_paths(&[low_path.clone(), high_path]).unwrap_err();
    assert_refused(&err, &low_path, &high.path().join("fips.key"));
}

#[test]
fn a_config_whose_only_setting_is_nsec_is_refused_for_the_key_not_as_empty() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("fips.yaml");
    fs::write(&path, format!("node:\n  identity:\n    nsec: {KEY}\n")).unwrap();
    let key = dir.path().join("fips.key");

    assert_refused(&Config::load_file(&path).unwrap_err(), &path, &key);
    assert_refused(
        &Config::load_from_paths(std::slice::from_ref(&path)).unwrap_err(),
        &path,
        &key,
    );
}

#[test]
fn the_refusal_says_where_the_key_goes_and_how() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("fips.yaml");
    fs::write(&path, with_nsec()).unwrap();

    let text = Config::load_file(&path).unwrap_err().to_string();
    for want in [
        path.display().to_string(),
        dir.path().join("fips.key").display().to_string(),
        "node.identity.nsec".to_string(),
        "0600".to_string(),
        "node.identity.persistent: true".to_string(),
    ] {
        assert!(text.contains(&want), "{text:?} does not name {want:?}");
    }
    assert!(!text.contains(KEY), "the refusal must not print the key");
}

#[test]
fn a_null_nsec_set_no_key_and_still_loads() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("fips.yaml");
    fs::write(
        &path,
        "node:\n  identity:\n    nsec:\n    persistent: true\n",
    )
    .unwrap();

    assert!(Config::load_file(&path).unwrap().node.identity.persistent);
    let (config, _) = Config::load_from_paths(std::slice::from_ref(&path)).unwrap();
    assert!(config.node.identity.persistent);
}
