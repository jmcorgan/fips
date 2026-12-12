//! The classifier on an OpenWrt router, where fw4's `fips` zone filters the
//! TUN and no `inet fips` table is loaded.
//!
//! The fixtures are `nft -j list chain inet fw4 input` from an OpenWrt 23.05.6
//! VM after the package's setup created the `fips` zone, once with `fips0` as
//! the zone's only device and once with a second device added.

use super::*;
use serde_json::json;

/// fw4's input chain with the `fips` zone holding `fips0` only.
fn fw4_input() -> Value {
    serde_json::from_str(include_str!("fixtures/fw4-input.json")).unwrap()
}

/// fw4's input chain with the `fips` zone holding `fips0` and `mesh1`.
fn fw4_input_two_devices() -> Value {
    serde_json::from_str(include_str!("fixtures/fw4-input-two-devices.json")).unwrap()
}

/// `fw4_input()` with every jump to `input_fips` sent to `target` instead.
fn fw4_input_jumping_to(target: &str) -> Value {
    let text = include_str!("fixtures/fw4-input.json").replace(
        "\"target\": \"input_fips\"",
        &format!("\"target\": \"{target}\""),
    );
    serde_json::from_str(&text).unwrap()
}

/// `fw4_input()` with the rule that hands traffic to the `fips` zone removed,
/// as on a router with no `fips` zone.
fn fw4_input_without_fips_zone() -> Value {
    let mut json = fw4_input();
    json["nftables"]
        .as_array_mut()
        .unwrap()
        .retain(|e| !e.to_string().contains("input_fips"));
    json
}

#[test]
fn fw4_fips_zone_holding_the_tun_counts_as_an_active_firewall_that_polices_it() {
    let c = FilterClassifier::from_input(&fw4_input());
    assert!(
        c.is_active(),
        "fw4's fips zone filters fips0, so a firewall is active"
    );
    assert!(c.polices("fips0"), "fw4's fips zone holds fips0");
}

#[test]
fn fw4_fips_zone_rules_are_not_read_so_every_listener_is_unknown() {
    let c = FilterClassifier::from_input(&fw4_input());
    assert_eq!(c.classify(Proto::Tcp, 22), FilterState::Unknown);
    assert_eq!(c.classify(Proto::Udp, 5353), FilterState::Unknown);
}

#[test]
fn fw4_fips_zone_has_no_inet_fips_scope_so_the_startup_warning_stays_quiet() {
    let c = FilterClassifier::from_input(&fw4_input());
    assert_eq!(c.scope(), None);
    assert_eq!(c.foreign_scope("fips0"), None);
    assert_eq!(c.foreign_scope("mesh0"), None);
}

#[test]
fn fw4_fips_zone_holding_two_devices_polices_each_of_them() {
    let c = FilterClassifier::from_input(&fw4_input_two_devices());
    assert!(c.is_active());
    assert!(c.polices("fips0"));
    assert!(c.polices("mesh1"));
    assert!(!c.polices("mesh0"));
}

#[test]
fn fw4_fips_zone_does_not_police_a_tun_it_does_not_hold() {
    let c = FilterClassifier::from_input(&fw4_input());
    assert!(!c.polices("mesh0"));
    assert!(!c.polices("br-lan"));
}

#[test]
fn tun_handed_to_another_fw4_zone_is_not_policed() {
    // fips0 in the lan zone, the layout packages up to 0.5.2 made: lan
    // accepts input, so the listeners are exposed.
    let c = FilterClassifier::from_input(&fw4_input_jumping_to("input_lan"));
    assert!(!c.is_active());
    assert!(!c.polices("fips0"));
    assert_eq!(c.classify(Proto::Tcp, 22), FilterState::NoFirewall);
}

#[test]
fn fw4_without_a_fips_zone_is_no_firewall() {
    let c = FilterClassifier::from_input(&fw4_input_without_fips_zone());
    assert!(!c.is_active());
    assert!(!c.polices("fips0"));
    assert_eq!(c.classify(Proto::Tcp, 22), FilterState::NoFirewall);
}

#[test]
fn no_fw4_chain_is_no_firewall() {
    let c = FilterClassifier::from_input(&json!({}));
    assert!(!c.is_active());
    assert!(!c.polices("fips0"));
    assert_eq!(c.classify(Proto::Udp, 5353), FilterState::NoFirewall);
}

#[test]
fn fw4_dispatch_by_wildcard_is_not_taken_to_hold_the_tun() {
    // `iifname "fips*" jump input_fips`: a wildcard is not read, so the TUN is
    // reported as unfiltered rather than assumed to be in the zone.
    let text = include_str!("fixtures/fw4-input.json")
        .replace("\"right\": \"fips0\"", "\"right\": \"fips*\"");
    let c = FilterClassifier::from_input(&serde_json::from_str(&text).unwrap());
    assert!(!c.polices("fips0"));
}

#[test]
fn fw4_dispatch_with_a_further_match_is_not_taken_to_hold_the_tun() {
    // A zone restricted by family or subnet adds a match to its dispatch
    // rule, so the zone sees only part of the TUN's traffic.
    let mut json = fw4_input();
    for entry in json["nftables"].as_array_mut().unwrap() {
        if entry.to_string().contains("input_fips") {
            let expr = entry["rule"]["expr"].as_array_mut().unwrap();
            expr.insert(
                0,
                json!({"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv6"}}),
            );
        }
    }
    let c = FilterClassifier::from_input(&json);
    assert!(!c.polices("fips0"));
}
