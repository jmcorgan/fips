//! Tests for `gateway.global_prefix` and `gateway.enabled`, the keys the
//! OpenWrt init script reads.

use super::GatewayConfig;

const WITHOUT_KEY: &str = "pool: \"fd01::/112\"\nlan_interface: \"br-lan\"\n";

#[test]
fn global_prefix_is_off_when_the_key_is_absent() {
    let config: GatewayConfig = serde_yaml::from_str(WITHOUT_KEY).unwrap();
    assert!(!config.global_prefix);
}

/// The spellings serde_yaml reads as a boolean. The OpenWrt init script reads
/// `gateway.global_prefix` and `gateway.enabled` from the same file, and
/// takes exactly this set, so a value means the same to the script as to
/// the daemon.
const BOOLEANS: [(&str, bool); 6] = [
    ("true", true),
    ("True", true),
    ("TRUE", true),
    ("false", false),
    ("False", false),
    ("FALSE", false),
];

/// Spellings that are not a YAML 1.2 boolean, which serde_yaml refuses for a
/// bool field: YAML 1.1's yes, no, on and off, numbers, mixed case, and a
/// quoted string.
const NOT_BOOLEANS: [&str; 9] = [
    "yes", "Yes", "no", "on", "off", "1", "tRUE", "\"true\"", "'true'",
];

#[test]
fn global_prefix_reads_true_and_false() {
    for (value, expected) in BOOLEANS {
        let yaml = format!("{WITHOUT_KEY}global_prefix: {value}\n");
        let config: GatewayConfig = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(config.global_prefix, expected, "global_prefix: {value}");
    }
}

#[test]
fn global_prefix_refuses_yaml_1_1_and_quoted_spellings() {
    for value in NOT_BOOLEANS {
        let yaml = format!("{WITHOUT_KEY}global_prefix: {value}\n");
        assert!(
            serde_yaml::from_str::<GatewayConfig>(&yaml).is_err(),
            "global_prefix: {value}"
        );
    }
}

#[test]
fn enabled_reads_true_and_false() {
    for (value, expected) in BOOLEANS {
        let yaml = format!("{WITHOUT_KEY}enabled: {value}\n");
        let config: GatewayConfig = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(config.enabled, expected, "enabled: {value}");
    }
}

#[test]
fn enabled_refuses_yaml_1_1_and_quoted_spellings() {
    for value in NOT_BOOLEANS {
        let yaml = format!("{WITHOUT_KEY}enabled: {value}\n");
        assert!(
            serde_yaml::from_str::<GatewayConfig>(&yaml).is_err(),
            "enabled: {value}"
        );
    }
}

#[test]
fn enabled_and_global_prefix_ignore_a_trailing_comment() {
    let yaml = format!("{WITHOUT_KEY}enabled: true # on\nglobal_prefix: True  # note\n");
    let config: GatewayConfig = serde_yaml::from_str(&yaml).unwrap();
    assert!(config.enabled);
    assert!(config.global_prefix);
}

#[test]
fn global_prefix_survives_being_written_back() {
    let yaml = format!("{WITHOUT_KEY}global_prefix: true\n");
    let config: GatewayConfig = serde_yaml::from_str(&yaml).unwrap();
    let written = serde_yaml::to_string(&config).unwrap();
    let reread: GatewayConfig = serde_yaml::from_str(&written).unwrap();
    assert!(reread.global_prefix);
}

#[test]
fn global_prefix_refuses_a_value_that_is_not_a_boolean() {
    let yaml = format!("{WITHOUT_KEY}global_prefix: \"2001:2:f1b5::1/64\"\n");
    assert!(serde_yaml::from_str::<GatewayConfig>(&yaml).is_err());
}
