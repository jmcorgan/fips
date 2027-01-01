//! A node whose UDP instance is bound to an interface that is missing at
//! start comes up and waits for the interface, as it does for an Ethernet
//! transport, instead of failing to start.
//!
//! The interfaces named here never exist, so the tests need no privilege.
//! Binding when the interface appears, and again after it goes and returns,
//! is tested at the transport, in `transport/udp/tests/binder.rs`, which
//! needs root.

use super::*;
use crate::config::{Config, TransportInstances, UdpConfig};

/// The base config: the control socket and DNS off.
fn base() -> Config {
    let mut config = Config::new();
    config.node.control.enabled = false;
    config.dns.enabled = false;
    config
}

#[tokio::test]
async fn a_node_whose_only_transport_is_udp_on_a_missing_interface_starts_degraded() {
    let mut config = base();
    config.transports.udp = TransportInstances::Single(UdpConfig {
        bind_addr: Some("0.0.0.0:0".to_string()),
        interface: Some("fipsr-none0".to_string()),
        ..Default::default()
    });
    let mut node = make_node_with(config);
    let started = node.start().await;
    assert!(
        started.is_ok(),
        "a node whose only transport waits for its interface should start: {started:?}"
    );
    assert_eq!(node.state(), NodeState::Degraded);
    assert!(
        node.runtime.transports.values().all(|t| !t.is_bound()),
        "the instance has no socket while its interface is missing"
    );
    node.stop().await.ok();
}

/// The same shape with an Ethernet transport, which has always waited.
#[tokio::test]
async fn a_node_whose_only_transport_is_ethernet_on_a_missing_interface_starts_degraded() {
    let mut config = base();
    config.transports.ethernet = TransportInstances::Single(crate::config::EthernetConfig {
        interface: "fipsr-none1".to_string(),
        ..Default::default()
    });
    let mut node = make_node_with(config);
    let started = node.start().await;
    assert!(started.is_ok(), "{started:?}");
    assert_eq!(node.state(), NodeState::Degraded);
    node.stop().await.ok();
}

/// A root network namespace of its own, deleted on drop. Needs root.
#[cfg(target_os = "linux")]
struct Netns(String);

#[cfg(target_os = "linux")]
impl Netns {
    /// Create a uniquely named namespace with its loopback up.
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("fipsuif-{}-{seq}", std::process::id());
        crate::testutil::run_ok("ip", &["netns", "add", &name]);
        crate::testutil::run_ok("ip", &["-n", &name, "link", "set", "lo", "up"]);
        Self(name)
    }

    /// Create the dummy interface `name` in the namespace and bring it up.
    fn add(&self, name: &str) {
        crate::testutil::run_ok("ip", &["-n", &self.0, "link", "add", name, "type", "dummy"]);
        crate::testutil::run_ok("ip", &["-n", &self.0, "link", "set", name, "up"]);
    }
}

#[cfg(target_os = "linux")]
impl Drop for Netns {
    /// Delete the namespace, ignoring a failure so a panicking test still unwinds.
    fn drop(&mut self) {
        let _ = std::process::Command::new("ip")
            .args(["netns", "del", &self.0])
            .status();
    }
}

/// Drive the node's receive loop for `d`, so presence edges are handled.
#[cfg(target_os = "linux")]
async fn drive(node: &mut Node, d: Duration) {
    let r = tokio::time::timeout(d, node.run_rx_loop_with_shutdown(std::future::pending())).await;
    assert!(r.is_err(), "the rx loop must still be running: {r:?}");
}

/// The node of the first test, with a second UDP instance on loopback, in
/// a namespace of its own: the bound instance binds once its interface is
/// created, and node health goes from `Degraded` back to `Running`.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root: creates network namespaces"]
fn a_udp_instance_whose_interface_appears_after_start_is_bound_and_health_recovers() {
    let ns = Netns::new();
    let name = ns.0.clone();
    crate::testutil::in_netns(&name, move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("node runtime");
        runtime.block_on(async move {
            let mut config = base();
            let mut named = std::collections::HashMap::new();
            named.insert(
                "plain".to_string(),
                UdpConfig {
                    bind_addr: Some("127.0.0.1:0".to_string()),
                    ..Default::default()
                },
            );
            named.insert(
                "bound".to_string(),
                UdpConfig {
                    bind_addr: Some("0.0.0.0:0".to_string()),
                    interface: Some("fipsr0".to_string()),
                    ..Default::default()
                },
            );
            config.transports.udp = TransportInstances::Named(named);
            let mut node = make_node_with(config);
            node.start().await.expect("the node starts");
            let bound = |node: &Node| {
                node.runtime
                    .transports
                    .values()
                    .any(|t| t.name() == Some("bound") && t.is_bound())
            };
            assert!(!bound(&node), "precondition: fipsr0 is missing at start");
            assert_eq!(node.state(), NodeState::Degraded);

            ns.add("fipsr0");
            drive(&mut node, Duration::from_secs(5)).await;
            assert!(
                bound(&node),
                "the instance on fipsr0 should bind once it exists"
            );
            assert_eq!(
                node.state(),
                NodeState::Running,
                "health should recover when the interface binds"
            );
            node.stop().await.ok();
        });
    });
}
