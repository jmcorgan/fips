//! Tests of an interface-bound UDP instance whose interface is missing at
//! start, or goes away and returns while the instance runs.
//!
//! The instance comes up without a socket when its interface is missing,
//! binds when the interface appears, unbinds and binds again when the
//! interface is deleted and recreated, and binds again when the interface is
//! replaced by a new one of the same name before it looks. The first test
//! needs no privilege. The others create and delete a dummy interface in a
//! network namespace of their own, so they need root: they are `#[ignore]`d
//! and run by `testing/root-tests.sh`; by hand, run the test binary under
//! `sudo` with `--ignored transport::udp::binder::tests::`. The module is
//! Linux only: on macOS the same binder is compiled by the cross-check and
//! not run.

use crate::config::UdpConfig;
use crate::transport::udp::UdpTransport;
use crate::transport::udp::io::{bound_interface, interface_index};
use crate::transport::{PacketRx, PresenceRx, Transport, TransportState, packet_channel};
use fips_core::transport::TransportId;
use std::time::Duration;

/// The interface the tests bind to, created and deleted by them.
const IFACE: &str = "fu0";

/// How long the binder is given to report an interface coming or going.
const BOUND: Duration = Duration::from_secs(5);

/// A UDP instance bound to `interface`, not yet started.
fn bound_to(interface: &str) -> (UdpTransport, PacketRx) {
    let (tx, rx) = packet_channel(64);
    let config = UdpConfig {
        bind_addr: Some("0.0.0.0:0".to_string()),
        interface: Some(interface.to_string()),
        ..Default::default()
    };
    (UdpTransport::new(TransportId::new(1), None, config, tx), rx)
}

/// The interface `udp`'s socket is bound to, read back from the kernel.
fn socket_interface(udp: &UdpTransport) -> Option<String> {
    udp.raw_fd().and_then(|fd| bound_interface(fd).ok())
}

/// The index of the interface `udp`'s socket was bound to, as the binding
/// recorded it.
fn bound_index(udp: &UdpTransport) -> Option<u32> {
    udp.binding.get().and_then(|bound| bound.if_index)
}

/// Install a presence channel on `udp`, returning its receiver.
fn watch(udp: &mut UdpTransport) -> PresenceRx {
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    udp.set_presence_tx(tx);
    rx
}

/// The next presence edge on `rx` within [`BOUND`]: whether it says present.
async fn edge(rx: &mut PresenceRx) -> bool {
    let edge = tokio::time::timeout(BOUND, rx.recv())
        .await
        .expect("a presence edge within the bound")
        .expect("the channel is open");
    assert!(
        edge.health_relevant,
        "a UDP interface's absence degrades health"
    );
    edge.present
}

#[tokio::test]
async fn an_instance_whose_interface_is_missing_starts_without_a_socket_and_reports_it_absent() {
    let (mut udp, _rx) = bound_to("fipsu-none0");
    let mut presence = watch(&mut udp);
    udp.start_async()
        .await
        .expect("a missing interface is waited for, not a start failure");
    assert_eq!(udp.state(), TransportState::Up);
    assert_eq!(
        udp.local_addr(),
        None,
        "no socket while the interface is missing"
    );
    assert!(
        !edge(&mut presence).await,
        "the start reports the interface absent"
    );
    udp.stop_async().await.unwrap();
}

/// A root network namespace of its own, deleted on drop. Needs root.
struct Netns(String);

impl Netns {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("fipsudp-{}-{seq}", std::process::id());
        crate::testutil::run_ok("ip", &["netns", "add", &name]);
        let ns = Self(name);
        ns.ip(&["link", "set", "lo", "up"]);
        ns
    }

    /// Run `ip -n <ns> <args>`, failing the test when it fails.
    fn ip(&self, args: &[&str]) {
        let mut full = vec!["-n", self.0.as_str()];
        full.extend_from_slice(args);
        crate::testutil::run_ok("ip", &full);
    }

    /// Create the dummy interface [`IFACE`] and bring it up.
    fn add(&self) {
        self.ip(&["link", "add", IFACE, "type", "dummy"]);
        self.ip(&["link", "set", IFACE, "up"]);
    }

    /// Delete [`IFACE`].
    fn delete(&self) {
        self.ip(&["link", "del", IFACE]);
    }

    /// Run the async test body inside the namespace, on a current-thread
    /// runtime built there, so every socket the instance opens, then or
    /// later, is made in the namespace.
    fn run<F, Fut>(self, body: F)
    where
        F: FnOnce(Netns) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()>,
    {
        let name = self.0.clone();
        crate::testutil::in_netns(&name, move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("udp runtime");
            runtime.block_on(body(self));
        });
    }
}

impl Drop for Netns {
    fn drop(&mut self) {
        let _ = std::process::Command::new("ip")
            .args(["netns", "del", &self.0])
            .status();
    }
}

#[test]
#[ignore = "needs root: creates network namespaces"]
fn an_instance_binds_when_its_interface_appears_after_start() {
    Netns::new().run(|ns| async move {
        let (mut udp, _rx) = bound_to(IFACE);
        let mut presence = watch(&mut udp);
        udp.start_async()
            .await
            .expect("a missing interface is waited for, not a start failure");
        assert_eq!(udp.local_addr(), None, "precondition: {IFACE} is missing");
        assert!(!edge(&mut presence).await);

        ns.add();
        assert!(edge(&mut presence).await, "the bind is reported present");
        assert_eq!(
            socket_interface(&udp).as_deref(),
            Some(IFACE),
            "the instance should bind to {IFACE} once it exists"
        );
        udp.stop_async().await.unwrap();
    });
}

#[test]
#[ignore = "needs root: creates network namespaces"]
fn an_instance_unbinds_when_its_interface_goes_and_binds_again_when_it_returns() {
    Netns::new().run(|ns| async move {
        ns.add();
        let (mut udp, _rx) = bound_to(IFACE);
        let mut presence = watch(&mut udp);
        udp.start_async()
            .await
            .expect("start on a present interface");
        assert!(edge(&mut presence).await);
        assert_eq!(socket_interface(&udp).as_deref(), Some(IFACE));

        ns.delete();
        assert!(!edge(&mut presence).await, "the detach is reported absent");
        assert_eq!(
            udp.local_addr(),
            None,
            "the instance should drop its socket when {IFACE} goes"
        );

        ns.add();
        assert!(edge(&mut presence).await, "the rebind is reported present");
        assert_eq!(
            socket_interface(&udp).as_deref(),
            Some(IFACE),
            "the instance should bind again when {IFACE} returns"
        );
        udp.stop_async().await.unwrap();
    });
}

#[test]
#[ignore = "needs root: creates network namespaces"]
fn an_instance_binds_again_when_its_interface_is_replaced_by_one_of_the_same_name() {
    Netns::new().run(|ns| async move {
        ns.add();
        let (mut udp, _rx) = bound_to(IFACE);
        let mut presence = watch(&mut udp);
        udp.start_async()
            .await
            .expect("start on a present interface");
        assert!(edge(&mut presence).await);
        let old = interface_index(IFACE);
        assert!(old.is_some());
        assert_eq!(bound_index(&udp), old, "precondition: bound to {IFACE}");

        // The test and the binder share one current-thread runtime, and `ip`
        // blocks it, so the binder never sees the name missing: only that it
        // now names another interface.
        ns.delete();
        ns.add();
        let new = interface_index(IFACE);
        assert_ne!(new, old, "precondition: the new {IFACE} has a new index");

        let deadline = tokio::time::Instant::now() + BOUND;
        while bound_index(&udp) != new && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            bound_index(&udp),
            new,
            "the instance should bind to the new {IFACE}, not keep the old one's socket"
        );
        assert_eq!(socket_interface(&udp).as_deref(), Some(IFACE));
        udp.stop_async().await.unwrap();
    });
}
