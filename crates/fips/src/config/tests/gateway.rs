//! Tests for the gateway's start-up warnings about its configuration: a port
//! forward whose target is routed into the mesh
//! (`GatewayConfig::warn_mesh_forwards`), and the removed `gateway.conntrack`
//! section, which never had an effect and is ignored
//! (`GatewayConfig::warn_conntrack`).

use super::*;
use crate::testutil::capture_logs;

/// A gateway with two forwards: 8080/tcp to a mesh address and 8081/tcp to
/// a LAN address.
fn two_forwards() -> GatewayConfig {
    serde_yaml::from_str(
        r#"
pool: "fd01::/112"
lan_interface: "lan0"
port_forwards:
  - listen_port: 8080
    proto: tcp
    target: "[fd99::5]:80"
  - listen_port: 8081
    proto: tcp
    target: "[2001:db8:5::2]:80"
"#,
    )
    .unwrap()
}

/// The address written as `text`.
fn addr(text: &str) -> Ipv6Addr {
    text.parse().unwrap()
}

#[test]
fn a_forward_whose_target_is_routed_out_of_the_mesh_interface_gets_one_warning_naming_it() {
    let config = two_forwards();
    let routes = [
        (addr("fd99::5"), "fips0".to_string()),
        (addr("2001:db8:5::2"), "lan0".to_string()),
    ];
    let (found, logs) = capture_logs(|| config.warn_mesh_forwards(&routes, "fips0"));
    assert_eq!(found, 1);
    let warnings = logs.warnings();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let line = &warnings[0];
    assert!(line.contains("listen_port=8080"), "{line}");
    assert!(line.contains("[fd99::5]:80"), "{line}");
    assert!(line.contains("routed into the mesh"), "{line}");
}

#[test]
fn forwards_routed_out_of_the_lan_draw_no_warning() {
    let config = two_forwards();
    let routes = [
        (addr("fd99::5"), "lan0".to_string()),
        (addr("2001:db8:5::2"), "lan0".to_string()),
    ];
    let (found, logs) = capture_logs(|| config.warn_mesh_forwards(&routes, "fips0"));
    assert_eq!(found, 0);
    assert!(logs.warnings().is_empty(), "{:?}", logs.warnings());
}

#[test]
fn the_mesh_interface_is_the_name_given_not_fips0() {
    let config = two_forwards();
    let routes = [(addr("fd99::5"), "fips0".to_string())];
    let (found, _) = capture_logs(|| config.warn_mesh_forwards(&routes, "fipsx"));
    assert_eq!(
        found, 0,
        "a route out of fips0 is not the mesh when the TUN is fipsx"
    );
    let routes = [(addr("fd99::5"), "fipsx".to_string())];
    let (found, _) = capture_logs(|| config.warn_mesh_forwards(&routes, "fipsx"));
    assert_eq!(found, 1);
}

#[test]
fn a_target_with_no_route_looked_up_is_not_warned_about() {
    let config = two_forwards();
    let (found, logs) = capture_logs(|| config.warn_mesh_forwards(&[], "fips0"));
    assert_eq!(found, 0);
    assert!(logs.warnings().is_empty());
}

/// A gateway config with `conntrack` set to `block`, a YAML mapping.
fn with_conntrack(block: &str) -> GatewayConfig {
    serde_yaml::from_str(&format!(
        "pool: \"fd01::/112\"\nlan_interface: \"lan0\"\nconntrack:\n{block}"
    ))
    .unwrap()
}

#[test]
fn a_config_setting_the_removed_conntrack_keys_still_loads_and_draws_one_warning_naming_each_key() {
    let config = with_conntrack("  tcp_established: 3600\n  icmp_timeout: 10\n");
    let (keys, logs) = capture_logs(|| config.warn_conntrack());
    assert_eq!(
        keys,
        [
            "gateway.conntrack.tcp_established",
            "gateway.conntrack.icmp_timeout"
        ]
    );
    let warnings = logs.warnings();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let line = &warnings[0];
    for key in [
        "gateway.conntrack.tcp_established",
        "gateway.conntrack.icmp_timeout",
    ] {
        assert!(line.contains(key), "{line}");
    }
    assert!(!line.contains("udp_timeout"), "{line}");
    assert!(line.contains("removed and ignored"), "{line}");
}

#[test]
fn every_conntrack_key_is_named_when_set() {
    let config = with_conntrack(
        "  tcp_established: 1\n  udp_timeout: 2\n  udp_assured: 3\n  icmp_timeout: 4\n",
    );
    let (keys, logs) = capture_logs(|| config.warn_conntrack());
    assert_eq!(keys.len(), 4, "{keys:?}");
    assert_eq!(logs.warnings().len(), 1);
}

#[test]
fn a_conntrack_section_that_is_not_a_mapping_still_loads_and_is_named_whole() {
    let config = with_conntrack("  5\n");
    let (keys, logs) = capture_logs(|| config.warn_conntrack());
    assert_eq!(keys, ["gateway.conntrack"]);
    assert_eq!(logs.warnings().len(), 1);
}

#[test]
fn a_config_without_conntrack_keys_draws_no_warning() {
    for config in [
        two_forwards(),
        with_conntrack("  {}\n"),
        with_conntrack("  tcp_established: null\n"),
        with_conntrack("  null\n"),
    ] {
        let (keys, logs) = capture_logs(|| config.warn_conntrack());
        assert!(keys.is_empty(), "{keys:?}");
        assert!(logs.warnings().is_empty(), "{:?}", logs.warnings());
    }
}

#[test]
fn a_config_written_back_carries_no_conntrack_section_whether_or_not_it_set_one() {
    for section in ["", "  conntrack:\n    tcp_established: 3600\n"] {
        let yaml = format!(
            "gateway:\n  enabled: true\n  pool: \"fd01::/112\"\n  lan_interface: \"lan0\"\n{section}"
        );
        let config: crate::Config = serde_yaml::from_str(&yaml).unwrap();
        let written = config.to_yaml().unwrap();
        assert!(
            !written.contains("conntrack"),
            "the removed gateway.conntrack section is written back:\n{written}"
        );
    }
}
