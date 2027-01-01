//! What a configured BLE peer address (`adapter/device`) resolves to: the
//! radio its adapter names, and the one form of the address that radio's
//! scanner and listener give the same peer.
//!
//! The radios are the in-process mock.

use super::ble::{base_config, ble_addr, peered_pair};
use super::spanning_tree::cleanup_nodes;
use super::*;
use crate::config::{BleConfig, PeerAddress, TransportInstances};
use crate::transport::ble::BleTransport;
use crate::transport::ble::io::MockBleIo;
use crate::transport::{TransportHandle, packet_channel};
use std::collections::HashMap;

/// A node built from `config` with one started BLE transport per adapter
/// named, ids counting from 1.
async fn node_with(config: Config, adapters: &[&str]) -> Node {
    let mut node = make_node_with(config);
    for (n, adapter) in (1u8..).zip(adapters) {
        let id = TransportId::new(n.into());
        let io = MockBleIo::new(adapter, ble_addr(n));
        let (tx, _rx) = packet_channel(8);
        let mut radio = BleTransport::new(id, None, base_config(), io, tx);
        radio.start_async().await.unwrap();
        node.runtime
            .transports
            .insert(id, TransportHandle::Ble(radio));
    }
    node
}

/// The transport id and address `addr` resolves to on `node`.
fn resolved(node: &Node, addr: &str) -> Option<(u32, String)> {
    node.resolve_peer_address(&PeerAddress::new("ble", addr))
        .map(|(id, addr)| (id.as_u32(), addr.to_string()))
}

/// Each address is asserted on each radio: a choice that ignores the adapter
/// can pass on one of them by luck.
#[tokio::test]
async fn the_adapter_a_peer_address_names_chooses_the_radio() {
    let node = node_with(Config::new(), &["hci0", "hci1"]).await;
    for (id, addr) in [(1, "hci0/AA:BB:CC:DD:EE:10"), (2, "hci1/AA:BB:CC:DD:EE:10")] {
        assert_eq!(resolved(&node, addr), Some((id, addr.to_string())));
    }
}

#[tokio::test]
async fn a_lower_case_address_resolves_to_the_form_the_radio_gives_its_peers() {
    let node = node_with(Config::new(), &["hci0"]).await;
    assert_eq!(
        resolved(&node, "hci0/aa:bb:cc:dd:ee:10"),
        Some((1, "hci0/AA:BB:CC:DD:EE:10".to_string()))
    );
}

/// A node with one radio reaches a peer configured under another adapter
/// name, at the address its scanner would give the peer.
#[tokio::test]
async fn the_only_radio_takes_a_peer_configured_under_another_adapter() {
    let node = node_with(Config::new(), &["hci1"]).await;
    assert_eq!(
        resolved(&node, "hci0/AA:BB:CC:DD:EE:10"),
        Some((1, "hci1/AA:BB:CC:DD:EE:10".to_string()))
    );
}

#[tokio::test]
async fn an_adapter_neither_of_two_radios_has_resolves_to_none() {
    let node = node_with(Config::new(), &["hci0", "hci1"]).await;
    assert_eq!(resolved(&node, "hci2/AA:BB:CC:DD:EE:10"), None);
}

/// An adapter that failed to start leaves one radio of the two configured.
/// That one is not the only radio, and does not take the other's peers.
#[tokio::test]
async fn a_radio_does_not_take_the_peers_of_a_configured_one_that_failed_to_start() {
    let mut config = Config::new();
    let named = |adapter: &str| {
        let radio = BleConfig {
            adapter: Some(adapter.to_string()),
            ..base_config()
        };
        (adapter.to_string(), radio)
    };
    config.transports.ble =
        TransportInstances::Named(HashMap::from([named("hci0"), named("hci1")]));
    let node = node_with(config, &["hci0"]).await;
    assert_eq!(resolved(&node, "hci1/AA:BB:CC:DD:EE:10"), None);
    assert!(resolved(&node, "hci0/AA:BB:CC:DD:EE:10").is_some());
}

#[tokio::test]
async fn an_address_that_is_not_an_adapter_and_a_device_resolves_to_none() {
    let node = node_with(Config::new(), &["hci0"]).await;
    for addr in ["AA:BB:CC:DD:EE:10", "hci0/AA:BB:CC", "/AA:BB:CC:DD:EE:10"] {
        assert_eq!(resolved(&node, addr), None, "{addr}");
    }
}

/// An address that names the link a peer is on, in another letter case or
/// under another adapter name on a node with one radio, is no other way to
/// reach the peer.
#[tokio::test]
async fn a_linked_peers_configured_address_names_its_link_in_either_letter_case() {
    let mut nodes = peered_pair().await;
    let peer = *nodes[1].node.node_addr();
    let link = nodes[1].addr.to_string();
    let device = link.split_once('/').unwrap().1.to_string();
    let node = &nodes[0].node;
    assert_eq!(
        node.get_peer(&peer)
            .and_then(|p| p.current_addr())
            .map(ToString::to_string),
        Some(link.clone()),
        "precondition: node 0 is on that link"
    );
    for same in [
        link.clone(),
        format!("hci0/{}", device.to_lowercase()),
        format!("hci5/{device}"),
    ] {
        assert!(
            node.active_peer_matches_candidate(&peer, &PeerAddress::new("ble", &same)),
            "{same} was taken for another way to the peer on {link}"
        );
    }
    let other = ble_addr(99).to_transport_addr().to_string();
    assert!(!node.active_peer_matches_candidate(&peer, &PeerAddress::new("ble", &other)));
    cleanup_nodes(&mut nodes).await;
}

/// A pin takes the address as it may be configured, not only as `path_show`
/// prints it.
#[tokio::test]
async fn a_pin_on_a_linked_peers_lower_case_address_is_in_force_on_its_link() {
    let mut nodes = peered_pair().await;
    let npub = nodes[1].node.npub();
    let link = nodes[1].addr.to_string();
    let device = link.split_once('/').unwrap().1.to_lowercase();
    let reply = nodes[0]
        .node
        .pin_path(&npub, "1", Some(&format!("hci0/{device}")))
        .await
        .expect("the pin is taken");
    assert_eq!(reply["pinned"]["addr"], link);
    assert_eq!(reply["pinned"]["in_force"], true, "{reply}");
    cleanup_nodes(&mut nodes).await;
}
