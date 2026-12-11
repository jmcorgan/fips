//! The listening-sockets reply on an OpenWrt router, where fw4's `fips` zone
//! filters the TUN and no `inet fips` table is loaded. The fixture is the
//! fw4 input chain `tests/firewall_state.rs` describes.

use crate::control::firewall_state::FilterClassifier;
use crate::control::listening::{ListeningSocket, Proto};
use serde_json::{Value, json};

/// A classifier as a router whose `fips` zone holds `fips0` gives one.
fn fw4_zone_classifier() -> FilterClassifier {
    let json: Value = serde_json::from_str(include_str!("fixtures/fw4-input.json")).unwrap();
    FilterClassifier::from_input(&json)
}

/// A TCP and a UDP wildcard listener.
fn listeners() -> Vec<ListeningSocket> {
    vec![
        ListeningSocket {
            proto: Proto::Tcp,
            local_addr: std::net::Ipv6Addr::UNSPECIFIED,
            port: 22,
            pid: Some(100),
            process: Some("dropbear".into()),
            wildcard_bind: true,
        },
        ListeningSocket {
            proto: Proto::Udp,
            local_addr: std::net::Ipv6Addr::UNSPECIFIED,
            port: 53,
            pid: Some(200),
            process: Some("dnsmasq".into()),
            wildcard_bind: true,
        },
    ]
}

fn fips0_addr() -> std::net::Ipv6Addr {
    "fd97::1".parse().unwrap()
}

#[test]
fn listening_sockets_on_a_tun_in_the_fw4_fips_zone_report_an_active_firewall_and_unknown_rows() {
    let out = super::render(&fw4_zone_classifier(), "fips0", fips0_addr(), &listeners());

    assert_eq!(
        out["firewall_active"],
        json!(true),
        "fw4's fips zone filters fips0, so fipstop must not say every \
         listener is exposed; got {out}"
    );
    let rows = out["sockets"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(
            row["filter"],
            json!("unknown"),
            "the zone's rules are not read, so no row is accept or drop; got {row}"
        );
    }
}

#[test]
fn listening_sockets_on_a_tun_outside_the_fw4_fips_zone_report_no_firewall() {
    let out = super::render(&fw4_zone_classifier(), "mesh0", fips0_addr(), &listeners());

    assert_eq!(out["firewall_active"], json!(false), "got {out}");
    for row in out["sockets"].as_array().unwrap() {
        assert_eq!(row["filter"], json!("no_firewall"), "got {row}");
    }
}
