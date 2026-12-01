//! Each configuration section's `Default` matches what serde fills in for a
//! file that names none of its keys, so the two paths cannot drift apart.
//! `NodeConfig` and `Config` are also checked with every nested section
//! named, since a section a file leaves out comes from `Default` on both
//! paths.

use std::fmt::Debug;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_yaml::{Mapping, Value};

use super::node::EcnConfig;
use super::tests::ENV_MUTEX;
use crate::config::{
    BloomConfig, BuffersConfig, CacheConfig, Config, ControlConfig, LimitsConfig, LookupConfig,
    MmpConfig, NativeApiConfig, NetmonConfig, NodeConfig, NostrRendezvousConfig, PathConfig,
    PeerConfig, ProbeConfig, RateLimitConfig, RekeyConfig, RetryConfig, SessionConfig,
    SessionMmpConfig, SwitchConfig, TreeConfig,
};
use crate::ipv6tun::config::DnsConfig;
use crate::mdns::LanRendezvousConfig;

/// Assert that `T::default()` and a parse of `yaml` give the same value.
fn agree<T: Default + DeserializeOwned + Debug>(yaml: &str) {
    let found = {
        let _env = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        render::<T>(yaml.to_owned())
    };
    check::<T>(found);
}

/// Assert that `T::default()` equals a parse of a file that names every
/// section of `T`, at every depth, with no keys under any of them.
///
/// A section the file leaves out is filled from its `Default` on both paths,
/// so a parse of `{}` compares nothing below the top level. Naming each
/// section makes serde build it from its own field defaults. The sections
/// are those `T::default()` writes, plus `extra`, the ones skipped when
/// written back at their defaults, each as a dotted path.
fn agree_nested<T: Default + Serialize + DeserializeOwned + Debug>(extra: &[&str]) {
    let found = {
        let _env = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        sections::<T>(extra).and_then(render::<T>)
    };
    check::<T>(found);
}

/// A file naming every section of `T`, at every depth, and each dotted path
/// in `extra`, with no keys under any of them.
fn sections<T: Default + Serialize>(extra: &[&str]) -> Result<String, String> {
    let value = serde_yaml::to_value(T::default()).map_err(|e| format!("serialize: {e}"))?;
    let mut tree = skeleton(value);
    for path in extra {
        let mut node = &mut tree;
        for key in path.split('.') {
            let Value::Mapping(map) = node else {
                return Err(format!("{path}: not a section"));
            };
            node = map
                .entry(Value::from(key))
                .or_insert_with(|| Value::Mapping(Mapping::new()));
        }
    }
    serde_yaml::to_string(&tree).map_err(|e| format!("write: {e}"))
}

/// The mappings of `value`, at every depth, with every other value removed.
fn skeleton(value: Value) -> Value {
    match value {
        Value::Mapping(map) => Value::Mapping(
            map.into_iter()
                .filter(|(_, v)| v.is_mapping())
                .map(|(k, v)| (k, skeleton(v)))
                .collect(),
        ),
        other => other,
    }
}

/// `T::default()` and a parse of a file, each as `Debug` output, with the
/// file they came from.
struct Rendered {
    yaml: String,
    expected: String,
    parsed: String,
}

/// Render `T::default()` and a parse of `yaml` by `Debug` output, which
/// covers every field, including the ones never written back, and needs no
/// `PartialEq` on the section.
///
/// It reports a failure as an error rather than a panic. The callers hold
/// `ENV_MUTEX` while it runs, since the default socket paths read
/// `XDG_RUNTIME_DIR`, and a panic there would poison the lock for the other
/// tests that take it.
fn render<T: Default + DeserializeOwned + Debug>(yaml: String) -> Result<Rendered, String> {
    let parsed: T = serde_yaml::from_str(&yaml).map_err(|e| format!("parse: {e}\n{yaml}"))?;
    Ok(Rendered {
        expected: format!("{:?}", T::default()),
        parsed: format!("{parsed:?}"),
        yaml,
    })
}

/// Fail the test if `found` is an error or its two renderings differ. Call
/// it only once `ENV_MUTEX` is released.
fn check<T>(found: Result<Rendered, String>) {
    let name = std::any::type_name::<T>();
    let found = found.unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(
        found.expected, found.parsed,
        "{name}: Default differs from a parse of\n{}",
        found.yaml
    );
}

/// The `node` sections not written back at their defaults.
const NODE_SKIPPED: [&str; 5] = ["netmon", "native_api", "path", "path.switch", "path.probe"];

#[test]
fn limits_default_matches_empty_yaml() {
    agree::<LimitsConfig>("{}");
}

#[test]
fn rate_limit_default_matches_empty_yaml() {
    agree::<RateLimitConfig>("{}");
}

#[test]
fn retry_default_matches_empty_yaml() {
    agree::<RetryConfig>("{}");
}

#[test]
fn netmon_default_matches_empty_yaml() {
    agree::<NetmonConfig>("{}");
}

#[test]
fn cache_default_matches_empty_yaml() {
    agree::<CacheConfig>("{}");
}

#[test]
fn lookup_default_matches_empty_yaml() {
    agree::<LookupConfig>("{}");
}

#[test]
fn nostr_rendezvous_default_matches_empty_yaml() {
    agree::<NostrRendezvousConfig>("{}");
}

#[test]
fn lan_rendezvous_default_matches_empty_yaml() {
    agree::<LanRendezvousConfig>("{}");
}

#[test]
fn tree_default_matches_empty_yaml() {
    agree::<TreeConfig>("{}");
}

#[test]
fn bloom_default_matches_empty_yaml() {
    agree::<BloomConfig>("{}");
}

#[test]
fn session_default_matches_empty_yaml() {
    agree::<SessionConfig>("{}");
}

#[test]
fn mmp_default_matches_empty_yaml() {
    agree::<MmpConfig>("{}");
}

#[test]
fn session_mmp_default_matches_empty_yaml() {
    agree::<SessionMmpConfig>("{}");
}

#[test]
fn control_default_matches_empty_yaml() {
    agree::<ControlConfig>("{}");
}

#[test]
fn native_api_default_matches_empty_yaml() {
    agree::<NativeApiConfig>("{}");
}

#[test]
fn buffers_default_matches_empty_yaml() {
    agree::<BuffersConfig>("{}");
}

#[test]
fn rekey_default_matches_empty_yaml() {
    agree::<RekeyConfig>("{}");
}

#[test]
fn ecn_default_matches_empty_yaml() {
    agree::<EcnConfig>("{}");
}

#[test]
fn path_default_matches_empty_yaml() {
    agree::<PathConfig>("{}");
}

#[test]
fn path_switch_default_matches_empty_yaml() {
    agree::<SwitchConfig>("{}");
}

#[test]
fn path_probe_default_matches_empty_yaml() {
    agree::<ProbeConfig>("{}");
}

#[test]
fn node_default_matches_empty_yaml() {
    agree::<NodeConfig>("{}");
}

#[test]
fn node_default_matches_yaml_naming_every_section_empty() {
    agree_nested::<NodeConfig>(&NODE_SKIPPED);
}

#[test]
fn dns_default_matches_empty_yaml() {
    agree::<DnsConfig>("{}");
}

/// `npub` has no serde default, so the parse names it with the `Default`
/// value and leaves every other key out.
#[test]
fn peer_default_matches_yaml_naming_only_an_empty_npub() {
    agree::<PeerConfig>("npub: \"\"");
}

#[test]
fn whole_config_default_matches_yaml_naming_every_section_empty() {
    let extra = NODE_SKIPPED.map(|section| format!("node.{section}"));
    let extra: Vec<&str> = extra.iter().map(String::as_str).collect();
    agree_nested::<Config>(&extra);
}
