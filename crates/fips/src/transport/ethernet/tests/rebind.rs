//! Tests that an Ethernet transport whose interface is deleted and recreated
//! (as an OpenWrt network or wifi reload rebuilds `br-lan` or a mesh vif)
//! goes on sending and receiving on the new interface without a restart.
//!
//! The tests build a network namespace holding a bridge with two veth pairs,
//! one for the node's transport and one for a peer transport, and recreate
//! the node's veth under the same name, which gives it a new index, or move
//! it to another namespace and back, which keeps its index. They need
//! root, so they are `#[ignore]`d and run by `testing/root-tests.sh`, which
//! GitHub CI's `test-root` job and `testing/ci-local.sh --root-tests` run
//! under `sudo`, and `ci-local.sh --tier` as uid 0 in a container; by hand, run the test binary under `sudo` with `--ignored
//! rebind_tests`. macOS (BPF)
//! is compiled by the cross-check and not run; there the same check would be
//! a transport on `bridge9`, `ifconfig bridge9 destroy; ifconfig bridge9
//! create`, and a frame from a peer. The module is Linux only.

use super::*;
use crate::transport::{PacketRx, packet_channel};
use fips_core::transport::TransportId;
use std::time::Duration;

/// The node transport's interface, recreated by the tests.
const NODE_IF: &str = "fn0";
/// The peer transport's interface, left alone.
const PEER_IF: &str = "fp0";

/// A root network namespace of its own, deleted on drop: bridge `br0` with
/// the veth pairs `fn0`/`fn0b` and `fp0`/`fp0b`, the `b` ends enslaved to the
/// bridge. Needs root.
struct BridgeNetns(String);

impl BridgeNetns {
    fn new() -> Self {
        let ns = Self::bare();
        ns.ip(&["link", "set", "lo", "up"]);
        ns.ip(&["link", "add", "br0", "type", "bridge"]);
        ns.ip(&["link", "set", "br0", "up"]);
        ns.veth(NODE_IF);
        ns.veth(PEER_IF);
        ns
    }

    /// An empty namespace, with no bridge or interfaces of its own.
    fn bare() -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("fipseth-{}-{seq}", std::process::id());
        crate::testutil::run_ok("ip", &["netns", "add", &name]);
        Self(name)
    }

    /// Run `ip -n <ns> <args>`, failing the test when it fails.
    fn ip(&self, args: &[&str]) {
        let mut full = vec!["-n", self.0.as_str()];
        full.extend_from_slice(args);
        crate::testutil::run_ok("ip", &full);
    }

    /// Add the veth pair `<name>`/`<name>b`, enslave the `b` end to `br0`,
    /// and bring both up.
    fn veth(&self, name: &str) {
        let bridged = format!("{name}b");
        self.ip(&[
            "link", "add", name, "type", "veth", "peer", "name", &bridged,
        ]);
        self.ip(&["link", "set", &bridged, "master", "br0"]);
        self.ip(&["link", "set", &bridged, "up"]);
        self.ip(&["link", "set", name, "up"]);
    }

    /// Delete and recreate the node's veth pair under the same names, as a
    /// network reload does: `fn0` gets a new index, the peer side is untouched.
    fn recreate(&self) {
        let before = self.index(NODE_IF);
        self.ip(&["link", "del", NODE_IF]);
        self.veth(NODE_IF);
        assert_ne!(
            self.index(NODE_IF),
            before,
            "precondition: the recreated interface has a new index"
        );
    }

    /// Move the node's interface into the namespace `away` and back, then
    /// bring it up. The kernel unregisters it from this namespace and
    /// registers it again, but it keeps its index, so a check that compares
    /// indices sees nothing change.
    fn round_trip(&self, away: &str) {
        let before = self.index(NODE_IF);
        self.ip(&["link", "set", NODE_IF, "netns", away]);
        crate::testutil::run_ok(
            "ip",
            &["-n", away, "link", "set", NODE_IF, "netns", self.0.as_str()],
        );
        self.ip(&["link", "set", NODE_IF, "up"]);
        assert_eq!(
            self.index(NODE_IF),
            before,
            "precondition: the returned interface keeps its index"
        );
    }

    fn link(&self, name: &str) -> serde_json::Value {
        let out = std::process::Command::new("ip")
            .args(["-n", &self.0, "-j", "link", "show", name])
            .output()
            .unwrap();
        assert!(out.status.success(), "ip link show {name} failed");
        let links: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        links[0].clone()
    }

    fn index(&self, name: &str) -> u64 {
        self.link(name)["ifindex"].as_u64().unwrap()
    }

    /// The MAC address of `name`.
    fn mac(&self, name: &str) -> [u8; 6] {
        parse_mac_string(self.link(name)["address"].as_str().unwrap()).unwrap()
    }

    /// Run the async test body inside the namespace, on a current-thread
    /// runtime built there: the transports' sockets, and any socket a
    /// transport opens later, are made in the calling thread's namespace.
    fn run<F, Fut>(self, body: F)
    where
        F: FnOnce(BridgeNetns) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()>,
    {
        let name = self.0.clone();
        crate::testutil::in_netns(&name, move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("ethernet runtime");
            runtime.block_on(body(self));
        });
    }
}

impl Drop for BridgeNetns {
    fn drop(&mut self) {
        let _ = std::process::Command::new("ip")
            .args(["netns", "del", &self.0])
            .status();
    }
}

/// A transport on `interface`, not started, and its packet channel.
fn transport(id: u32, interface: &str, announce: bool) -> (EthernetTransport, PacketRx) {
    let (packet_tx, packet_rx) = packet_channel(1024);
    let mut transport = EthernetTransport::new(
        TransportId::new(id),
        None,
        EthernetConfig {
            interface: interface.to_string(),
            listen: Some(true),
            announce: Some(announce),
            beacon_interval_secs: Some(10),
            ..Default::default()
        },
        packet_tx,
    );
    if announce {
        transport.set_local_pubkey(crate::Identity::generate().pubkey());
    }
    (transport, packet_rx)
}

/// Start a transport on `interface`, returning it and its packet channel.
async fn start(id: u32, interface: &str, announce: bool) -> (EthernetTransport, PacketRx) {
    let (mut transport, packet_rx) = transport(id, interface, announce);
    transport
        .start_async()
        .await
        .expect("ethernet start (needs root in the netns)");
    (transport, packet_rx)
}

/// Whether `transport` comes to `presence` within 30 s.
async fn reaches(transport: &EthernetTransport, presence: Presence) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while transport.presence() != presence {
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    true
}

/// Whether `rx` holds a packet carrying `payload`, draining what it holds.
fn received(rx: &mut PacketRx, payload: &[u8]) -> bool {
    let mut found = false;
    while let Ok(packet) = rx.try_recv() {
        found |= packet.data == payload;
    }
    found
}

/// Send `payload` from `from` to `to` every 500 ms until `rx` receives it,
/// for at most `within`. Returns whether it arrived.
async fn delivered(
    from: &EthernetTransport,
    to: [u8; 6],
    rx: &mut PacketRx,
    payload: &[u8],
    within: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < deadline {
        let _ = from.send_async(&TransportAddr::from_mac(to), payload).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        if received(rx, payload) {
            return true;
        }
    }
    false
}

/// The issue's sequence: beacons on, the interface recreated. The node's
/// beacons resume on the new interface, and data frames sent to it are
/// received.
#[test]
#[ignore = "needs root: creates network namespaces"]
fn beacons_resume_and_frames_are_received_after_the_interface_is_recreated() {
    BridgeNetns::new().run(|ns| async move {
        let (node, mut node_rx) = start(1, NODE_IF, true).await;
        let (peer, _peer_rx) = start(2, PEER_IF, false).await;
        assert!(
            delivered(
                &peer,
                ns.mac(NODE_IF),
                &mut node_rx,
                b"before",
                Duration::from_secs(10)
            )
            .await,
            "precondition: the node receives frames before the recreate"
        );

        ns.recreate();
        let new_mac = TransportAddr::from_mac(ns.mac(NODE_IF));

        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let mut beaconed = false;
        while !beaconed && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(500)).await;
            beaconed = peer.discover().unwrap().iter().any(|d| d.addr == new_mac);
        }
        assert!(
            beaconed,
            "precondition: the node's beacons reach the peer from the new interface"
        );

        assert!(
            delivered(
                &peer,
                ns.mac(NODE_IF),
                &mut node_rx,
                b"after",
                Duration::from_secs(15)
            )
            .await,
            "the node beacons on the recreated interface but receives nothing on it"
        );
        drop(node);
    });
}

/// With beacons off nothing used to reopen at all: after the recreate the
/// node must still receive from the peer, and its own sends must succeed and
/// arrive.
#[test]
#[ignore = "needs root: creates network namespaces"]
fn a_recreated_interface_is_rebound_for_sending_and_receiving_with_announce_off() {
    BridgeNetns::new().run(|ns| async move {
        let (node, mut node_rx) = start(1, NODE_IF, false).await;
        let (peer, mut peer_rx) = start(2, PEER_IF, false).await;
        let peer_mac = ns.mac(PEER_IF);
        assert!(
            delivered(
                &peer,
                ns.mac(NODE_IF),
                &mut node_rx,
                b"before",
                Duration::from_secs(10)
            )
            .await,
            "precondition: the node receives frames before the recreate"
        );

        ns.recreate();
        let node_mac = ns.mac(NODE_IF);

        assert!(
            delivered(
                &peer,
                node_mac,
                &mut node_rx,
                b"to node",
                Duration::from_secs(20)
            )
            .await,
            "the node receives nothing on the recreated interface"
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut last = None;
        let mut arrived = false;
        while !arrived && tokio::time::Instant::now() < deadline {
            last = Some(
                node.send_async(&TransportAddr::from_mac(peer_mac), b"to peer")
                    .await,
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
            arrived = received(&mut peer_rx, b"to peer");
        }
        assert!(
            matches!(last, Some(Ok(7))),
            "the node's send of 7 bytes on the recreated interface fails: {last:?}"
        );
        assert!(arrived, "the node's frames do not reach the peer");
    });
}

/// An interface that leaves the namespace and comes back keeps its index,
/// but the kernel still unhooked the transport's socket when it left. The
/// node must rebind and go on receiving and sending.
#[test]
#[ignore = "needs root: creates network namespaces"]
fn an_interface_that_returns_with_the_same_index_is_rebound() {
    let away = BridgeNetns::bare();
    let away_name = away.0.clone();
    BridgeNetns::new().run(move |ns| async move {
        let (node, mut node_rx) = start(1, NODE_IF, false).await;
        let (peer, mut peer_rx) = start(2, PEER_IF, false).await;
        let node_mac = ns.mac(NODE_IF);
        let peer_mac = ns.mac(PEER_IF);
        assert!(
            delivered(
                &peer,
                node_mac,
                &mut node_rx,
                b"before",
                Duration::from_secs(10)
            )
            .await,
            "precondition: the node receives frames before the round trip"
        );

        ns.round_trip(&away_name);

        assert!(
            delivered(
                &peer,
                node_mac,
                &mut node_rx,
                b"to node",
                Duration::from_secs(20)
            )
            .await,
            "the node receives nothing after its interface returned with the same index"
        );
        assert!(
            delivered(
                &node,
                peer_mac,
                &mut peer_rx,
                b"to peer",
                Duration::from_secs(20)
            )
            .await,
            "the node's frames do not reach the peer after the round trip"
        );
        drop(away);
    });
}

/// The healthy path of the rebind check: a socket on a present interface
/// reports the index it was bound to, so the check leaves it alone. Once the
/// interface leaves the namespace and returns with the same index, the
/// socket reports no index, which is what makes the check rebind it.
#[test]
#[ignore = "needs root: creates network namespaces"]
fn a_socket_reports_its_bound_index_until_the_interface_is_unregistered() {
    let away = BridgeNetns::bare();
    let away_name = away.0.clone();
    BridgeNetns::new().run(move |ns| async move {
        let socket = PacketSocket::open(NODE_IF, 0x88b5).expect("open (needs root)");
        let index = io::interface_index(NODE_IF).expect("fn0 index");
        assert_eq!(i64::from(socket.bound_index()), i64::from(index));

        ns.round_trip(&away_name);

        assert_eq!(io::interface_index(NODE_IF), Some(index));
        assert_eq!(socket.bound_index(), -1);
        drop(away);
    });
}

/// An interface can go away after the socket is bound and before its MAC
/// address and MTU are read, as `br-lan` does when a network reload meets
/// the daemon's start. Either read then reports the interface absent, which
/// the binder waits out, and goes on doing so once a new interface has taken
/// the name, since the socket is not bound to that one.
#[test]
#[ignore = "needs root: creates network namespaces"]
fn a_bound_socket_whose_interface_was_deleted_or_replaced_reads_as_absent() {
    BridgeNetns::new().run(|ns| async move {
        let socket = PacketSocket::open(NODE_IF, 0x88b5).expect("open (needs root)");
        assert_eq!(socket.local_mac().unwrap(), ns.mac(NODE_IF));
        assert_eq!(socket.interface_mtu().unwrap(), 1500);

        let absent = |when: &str| {
            let mac = socket.local_mac();
            assert!(
                matches!(&mac, Err(TransportError::InterfaceUnavailable { interface })
                    if interface == NODE_IF),
                "the MAC address read of a {when} interface: {mac:?}"
            );
            let mtu = socket.interface_mtu();
            assert!(
                matches!(&mtu, Err(TransportError::InterfaceUnavailable { interface })
                    if interface == NODE_IF),
                "the MTU read of a {when} interface: {mtu:?}"
            );
        };
        ns.ip(&["link", "del", NODE_IF]);
        absent("deleted");
        ns.veth(NODE_IF);
        absent("replaced");
    });
}

/// The node is told of a binding, of its end and of the next one, once each,
/// and `show_transports` counts two binds and no failed one: an interface that
/// is down is waited for, not tried.
#[test]
#[ignore = "needs root: creates network namespaces"]
fn an_interface_taken_down_and_up_is_told_once_each_way_and_counts_as_no_failed_bind() {
    BridgeNetns::new().run(|ns| async move {
        let (mut node, _rx) = transport(1, NODE_IF, false);
        let (tx, mut edges) = tokio::sync::mpsc::channel(8);
        node.set_presence_tx(tx);
        node.start_async()
            .await
            .expect("ethernet start (needs root in the netns)");
        ns.ip(&["link", "set", NODE_IF, "down"]);
        assert!(
            reaches(&node, Presence::Absent).await,
            "precondition: the interface went down"
        );
        // Long enough for the binder to ask twice more.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            node.interface_presence().failed_attempts,
            0,
            "an interface that is down was tried"
        );
        ns.ip(&["link", "set", NODE_IF, "up"]);
        assert!(
            reaches(&node, Presence::Present).await,
            "not bound 30 s after the interface came up again"
        );
        // Past the next probe or two, which must add nothing.
        tokio::time::sleep(Duration::from_secs(2)).await;

        let handle = crate::transport::TransportHandle::Ethernet(node);
        let shown = handle.interface_presence().expect("bound to an interface");
        assert_eq!((shown.binds, shown.failed_attempts), (2, 0));
        let mut told = Vec::new();
        while let Ok(edge) = edges.try_recv() {
            told.push(edge.present);
        }
        assert_eq!(told, [true, false, true]);
    });
}

/// An interface too small to carry the least link MTU is refused at start,
/// and one that comes back too small is left unbound and retried, so raising
/// its MTU is enough to bring the transport back.
#[test]
#[ignore = "needs root: creates network namespaces"]
fn an_interface_too_small_for_a_256_byte_link_is_not_bound_until_its_mtu_is_raised() {
    BridgeNetns::new().run(|ns| async move {
        let least = (256 + HEADER_LEN).to_string();
        let (mut small, _rx) = transport(1, NODE_IF, false);
        ns.ip(&["link", "set", NODE_IF, "mtu", "200"]);
        let refused = small.start_async().await;
        assert!(
            matches!(&refused, Err(TransportError::StartFailed(why)) if why.contains(&least)),
            "a start on an interface of MTU 200: {refused:?}"
        );

        ns.ip(&["link", "set", NODE_IF, "mtu", "1500"]);
        let (node, mut rx) = start(2, NODE_IF, false).await;
        ns.ip(&["link", "set", NODE_IF, "down"]);
        assert!(
            reaches(&node, Presence::Absent).await,
            "precondition: the interface went down"
        );
        ns.ip(&["link", "set", NODE_IF, "mtu", "200"]);
        ns.ip(&["link", "set", NODE_IF, "up"]);
        // For three seconds, in which another link goes up and down all the time.
        // None of that may cut a back-off short.
        for state in ["down", "up"].into_iter().cycle().take(20) {
            ns.ip(&["link", "set", PEER_IF, state]);
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        assert_ne!(
            node.presence(),
            Presence::Present,
            "bound to an interface of MTU 200"
        );
        assert!(
            node.interface_presence().failed_attempts >= 1,
            "the binds the interface refused are not counted"
        );
        assert!(
            node.interface_presence().failed_attempts <= 3,
            "more binds than back-offs of 1 and 2 s leave room for"
        );

        ns.ip(&["link", "set", NODE_IF, "mtu", "1400"]);
        assert!(
            reaches(&node, Presence::Present).await,
            "not bound 30 s after its MTU was raised"
        );
        assert_eq!(usize::from(node.mtu()), 1400 - HEADER_LEN);
        assert_eq!(
            node.interface_presence().failed_attempts,
            0,
            "a bind that worked ends the count of those that did not"
        );

        let (peer, _peer_rx) = start(3, PEER_IF, false).await;
        let full = vec![0xa5; node.mtu().into()];
        assert!(
            delivered(
                &peer,
                ns.mac(NODE_IF),
                &mut rx,
                &full,
                Duration::from_secs(10)
            )
            .await,
            "a packet of the new MTU does not arrive whole"
        );
    });
}

/// The path machine ranks a link's paths by the medium its transport reports. A
/// veth has none that `sysfs` settles, so the test puts a directory of its own in
/// the place of the one that lists the interfaces, where only its thread and the
/// programs it runs see it.
#[test]
#[ignore = "needs root: creates network namespaces"]
fn a_bound_transport_reports_the_medium_its_interface_has() {
    BridgeNetns::new().run(|ns| async move {
        let dir = std::env::temp_dir().join(format!("{}-sysfs", ns.0));
        // What sysfs has for a network card: Ethernet frames, and hardware.
        std::fs::create_dir_all(dir.join(NODE_IF).join("device")).unwrap();
        std::fs::write(dir.join(NODE_IF).join("type"), "1\n").unwrap();
        mount_over("/sys/class/net", &dir);

        let (mut node, _rx) = start(1, NODE_IF, false).await;
        let bound = node.medium();
        node.stop_async().await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(bound, Medium::Wired);
        assert_eq!(node.medium(), Medium::Unknown, "and no more once stopped");
    });
}

/// Have `dir` appear at `target` for this thread and what it starts, and for
/// nobody else.
fn mount_over(target: &str, dir: &std::path::Path) {
    use std::ffi::CString;
    use std::ptr::null;
    let c = |path: &str| CString::new(path).unwrap();
    let (root, target, dir) = (c("/"), c(target), c(dir.to_str().unwrap()));
    let ok = |call: &str, ret: libc::c_int| {
        assert_eq!(ret, 0, "{call}: {}", std::io::Error::last_os_error());
    };
    // SAFETY: each path is a C string that outlives the calls, and the null
    // pointers stand for arguments these calls do not read.
    unsafe {
        ok("unshare", libc::unshare(libc::CLONE_NEWNS));
        let private = libc::MS_REC | libc::MS_PRIVATE;
        let none = null::<libc::c_void>();
        ok(
            "mount --make-rprivate",
            libc::mount(null(), root.as_ptr(), null(), private, none),
        );
        ok(
            "mount --bind",
            libc::mount(dir.as_ptr(), target.as_ptr(), null(), libc::MS_BIND, none),
        );
    }
}
