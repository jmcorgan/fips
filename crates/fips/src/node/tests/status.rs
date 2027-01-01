//! The IPv6 adapter's status socket, through real sockets: it sits beside
//! the control socket it is derived from, so nodes with different control
//! sockets each show their own adapter's TUN keys in the status a client
//! composes; it is bound only while the control socket is; and the MTU a
//! client shows follows the bound transports within the first tick. Also
//! what the adapter publishes when its TUN fails to open, that the
//! control socket's `published_at_ms` advances while the receive loop runs
//! and stops advancing when the loop stops, while the socket still answers,
//! and that a node's local sockets (these two and the native API's) go with
//! its receive loop, so a node started next on the same runtime binds the
//! same paths.
//!
//! Unix only: on Windows the control and status sockets are TCP ports on
//! localhost, fixed by config, and there is no native API, so the restart is
//! covered there only by the unit tests of `Listeners`
//! (`../dataplane/tests/listeners.rs`).

use super::*;
use crate::config::{TransportInstances, UdpConfig, ipv6tun_socket};
use crate::control::{compose, composes};
use serde_json::Value;
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Ask the socket at `path` for `command` as `fipsctl` does, returning the
/// reply's data, or `None` when nothing answers there or the reply is an
/// error.
async fn ask(path: &Path, command: &str) -> Option<Value> {
    let mut stream = tokio::net::UnixStream::connect(path).await.ok()?;
    let line = format!("{{\"command\":\"{command}\"}}\n");
    stream.write_all(line.as_bytes()).await.ok()?;
    stream.shutdown().await.ok()?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await.ok()?;
    let reply: Value = serde_json::from_str(reply.trim()).ok()?;
    (reply["status"] == "ok").then(|| reply["data"].clone())
}

/// `show_status` as a client given `-s control` shows it: the node's reply,
/// with the reply of the adapter beside `control` merged in when the node
/// left one of the adapter's keys out.
async fn status(control: &Path) -> Option<Value> {
    let mut data = ask(control, "show_status").await?;
    let adapter = if composes("show_status", &data) {
        ask(&ipv6tun_socket(control).unwrap(), "show_status").await
    } else {
        None
    };
    compose("show_status", &mut data, adapter.as_ref());
    Some(data)
}

/// A node configuration whose control socket is at `control`, with one UDP
/// transport of `mtu` bytes on loopback and no DNS responder.
fn config_at(control: &Path, mtu: u16) -> Config {
    let mut config = Config::new();
    config.node.control.enabled = true;
    config.node.control.socket_path = control.to_string_lossy().into_owned();
    config.transports.udp = TransportInstances::Single(UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(mtu),
        ..Default::default()
    });
    config.dns.enabled = false;
    config
}

/// Poll the status a client shows for `control` until `check` holds for it,
/// within ten seconds.
async fn until(control: &Path, check: impl Fn(&Value) -> bool) -> Value {
    let poll = async {
        loop {
            if let Some(data) = status(control).await
                && check(&data)
            {
                return data;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), poll)
        .await
        .expect("the composed status never showed what was expected")
}

/// `published_at_ms` from a `show_status` reply, if it carries one.
fn published(data: &Value) -> Option<u64> {
    data["published_at_ms"].as_u64()
}

/// Start a node whose control socket is at `control` and whose loop ticks
/// every 100 ms.
async fn ticking_node(control: &Path) -> Node {
    let mut node = make_node_with(config_at(control, 1400));
    node.runtime.seams.set_tick(Duration::from_millis(100));
    node.start().await.unwrap();
    node
}

/// Wait, through the control socket at `control`, until `published_at_ms`
/// has advanced past the first value it showed, and return the advanced
/// value. The first read goes through `until`, so it waits for the socket
/// to be bound.
async fn published_advances(control: &Path) -> u64 {
    let first = published(&until(control, |d| published(d).is_some()).await).unwrap();
    published(&until(control, |d| published(d) > Some(first)).await).unwrap()
}

#[tokio::test]
async fn published_at_ms_advances_at_the_control_socket_while_the_receive_loop_runs() {
    let dir = tempfile::tempdir().unwrap();
    let control = dir.path().join("control.sock");
    let mut node = ticking_node(&control).await;
    tokio::select! {
        result = node.run_rx_loop() => panic!("the rx loop exited: {result:?}"),
        _ = published_advances(&control) => {}
    }
    node.stop().await.unwrap();
}

#[tokio::test]
async fn published_at_ms_stops_advancing_at_the_control_socket_once_the_receive_loop_stops_running()
{
    let dir = tempfile::tempdir().unwrap();
    let control = dir.path().join("control.sock");
    let mut node = ticking_node(&control).await;
    // Run the loop until the socket is bound and a tick has published.
    let (a, b) = {
        let rx_loop = node.run_rx_loop();
        tokio::pin!(rx_loop);
        tokio::select! {
            result = &mut rx_loop => panic!("the rx loop exited: {result:?}"),
            _ = published_advances(&control) => {}
        }
        // The loop future is kept but no longer polled, as a wedged loop is
        // not. Dropping it would end the sockets, so it lives to the end of
        // this block, while the socket's own task keeps answering off-loop
        // queries.
        let a = ask(&control, "show_status").await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let b = ask(&control, "show_status").await;
        (a, b)
    };
    let a = a.expect("the control socket answers after the loop stops");
    let b = b.expect("the control socket still answers five ticks later");
    assert!(published(&a).is_some());
    assert_eq!(
        published(&a),
        published(&b),
        "nothing publishes once the loop stops, so published_at_ms holds"
    );
    node.stop().await.unwrap();
}

#[tokio::test]
async fn two_nodes_on_one_host_each_answer_for_their_own_tun_at_their_own_sockets() {
    // One directory, and control sockets that differ only in extension.
    let dir = tempfile::tempdir().unwrap();
    let control_a = dir.path().join("lab").join("node.sock");
    let control_b = dir.path().join("lab").join("node.ctl");
    // Node A's TUN is the embedder's, so its state is active; B has none.
    let mut config_a = config_at(&control_a, 1400);
    config_a.tun.enabled = true;
    let mut node_a = make_node_with(config_a);
    let mut node_b = make_node_with(config_at(&control_b, 1300));
    let (_outbound, _inbound) = node_a.enable_app_owned_tun();
    node_a.start().await.unwrap();
    node_b.start().await.unwrap();

    let clients = async {
        let a = until(&control_a, |d| d["effective_ipv6_mtu"] == 1400 - 77).await;
        let b = until(&control_b, |d| d["effective_ipv6_mtu"] == 1300 - 77).await;
        assert_eq!(a["tun_state"], "active");
        assert_eq!(a["tun_name"], "-", "an app-owned TUN has no device name");
        assert_eq!(b["tun_state"], "disabled");
        assert_eq!(b["tun_name"], "-");
        assert!(ipv6tun_socket(&control_a).unwrap().exists());
        assert!(ipv6tun_socket(&control_b).unwrap().exists());
    };
    tokio::select! {
        result = node_a.run_rx_loop() => panic!("node A's rx loop exited: {result:?}"),
        result = node_b.run_rx_loop() => panic!("node B's rx loop exited: {result:?}"),
        () = clients => {}
    }
    node_a.stop().await.unwrap();
    node_b.stop().await.unwrap();
}

/// A node stopped and another started on the same runtime, as an app that
/// embeds the node does: the first node's sockets go when its receive loop
/// returns, and the second binds the same paths and answers for itself.
#[tokio::test]
async fn a_node_started_after_another_on_one_runtime_binds_the_same_sockets() {
    let dir = tempfile::tempdir().unwrap();
    let control = dir.path().join("control.sock");
    let adapter = ipv6tun_socket(&control).unwrap();

    let mut first = make_node_with(config_at(&control, 1400));
    first.start().await.unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let serve = first.run_rx_loop_with_shutdown(async {
        let _ = shutdown_rx.await;
    });
    let client = async {
        until(&control, |d| d["effective_ipv6_mtu"] == 1400 - 77).await;
        shutdown_tx.send(()).unwrap();
    };
    let (served, ()) = tokio::join!(serve, client);
    served.unwrap();
    assert!(!control.exists(), "the control socket goes with its node");
    assert!(!adapter.exists(), "the adapter's socket goes with its node");
    first.finish_shutdown().await;

    let mut second = make_node_with(config_at(&control, 1300));
    second.start().await.unwrap();
    tokio::select! {
        result = second.run_rx_loop() => panic!("the second rx loop exited: {result:?}"),
        // The adapter's figure is the second node's, so its socket is too.
        _ = until(&control, |d| d["effective_ipv6_mtu"] == 1300 - 77) => {}
    }
    second.stop().await.unwrap();
}

/// The native API socket goes with its node as well: its file is gone once
/// the first receive loop returns, and the second node binds the same path.
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
#[tokio::test]
async fn a_node_started_after_another_on_one_runtime_binds_the_same_native_api_socket() {
    let dir = tempfile::tempdir().unwrap();
    let native = dir.path().join("native.sock");
    let config = || {
        let mut config = config_at(&dir.path().join("control.sock"), 1400);
        config.node.native_api.enabled = true;
        config.node.native_api.socket_path = native.to_string_lossy().into_owned();
        config
    };
    // Whether a listener answers at `native` yet, within ten seconds. Only a
    // listener bound to the path itself can be reached through it, so once
    // the first node's file is gone, an answer is the second node's.
    let accepts = |path: &Path| {
        let path = path.to_path_buf();
        async move {
            let poll = async {
                while tokio::net::UnixStream::connect(&path).await.is_err() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(10), poll)
                .await
                .expect("nothing answered on the native API socket");
        }
    };

    let mut first = make_node_with(config());
    first.start().await.unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let serve = first.run_rx_loop_with_shutdown(async {
        let _ = shutdown_rx.await;
    });
    let client = async {
        accepts(&native).await;
        shutdown_tx.send(()).unwrap();
    };
    let (served, ()) = tokio::join!(serve, client);
    served.unwrap();
    assert!(!native.exists(), "the native API socket goes with its node");
    first.finish_shutdown().await;

    let mut second = make_node_with(config());
    second.start().await.unwrap();
    tokio::select! {
        result = second.run_rx_loop() => panic!("the second rx loop exited: {result:?}"),
        _ = accepts(&native) => {}
    }
    second.stop().await.unwrap();
}

#[tokio::test]
async fn no_adapter_socket_is_bound_while_the_control_socket_is_off() {
    let dir = tempfile::tempdir().unwrap();
    let control = dir.path().join("control.sock");
    let mut config = config_at(&control, 1400);
    config.node.control.enabled = false;
    let mut node = make_node_with(config);
    node.start().await.unwrap();
    let _ = tokio::time::timeout(Duration::from_millis(300), node.run_rx_loop()).await;
    assert!(!control.exists(), "the control socket is off");
    assert!(
        !ipv6tun_socket(&control).unwrap().exists(),
        "the adapter's socket follows the control socket's switch"
    );
    node.stop().await.unwrap();
}

#[tokio::test]
async fn the_composed_mtu_follows_a_transport_no_site_publishes_within_the_first_tick() {
    // An app-owned TUN starts no TUN child, so nothing publishes the bound
    // transport's MTU at start and only the tick moves the adapter off the
    // IPv6 minimum it starts at. With the loop's tick set to 3600 s the
    // only tick that runs here is the one the loop's interval completes at
    // once on entering the loop, so a value that moves at all moved within
    // that tick.
    let dir = tempfile::tempdir().unwrap();
    let control = dir.path().join("control.sock");
    let mut config = config_at(&control, 1400);
    config.tun.enabled = true;
    let mut node = make_node_with(config);
    node.runtime.seams.set_tick(Duration::from_secs(3600));
    let (_outbound, _inbound) = node.enable_app_owned_tun();
    node.start().await.unwrap();
    assert_eq!(node.ipv6tun_status().effective_ipv6_mtu, 1203);
    let clients = until(&control, |d| d["effective_ipv6_mtu"] == 1400 - 77);
    tokio::select! {
        result = node.run_rx_loop() => panic!("the rx loop exited: {result:?}"),
        _ = clients => {}
    }
    node.stop().await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_tun_that_fails_to_open_is_published_as_failed() {
    // A name longer than the kernel allows makes the open fail on any host,
    // privileged or not, so the start continues without a TUN.
    let mut config = Config::new();
    config.transports.udp = TransportInstances::Single(UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    });
    config.tun.enabled = true;
    config.tun.name = Some("fips-status-failed".to_string());
    config.dns.enabled = false;
    config.node.control.enabled = false;
    let mut node = make_node_with(config);
    node.start().await.unwrap();
    let failed = crate::ipv6tun::tun::TunState::Failed;
    assert_eq!(node.ipv6tun_status().tun_state, failed);
    assert_eq!(node.ipv6tun_status().tun_state, node.tun_state());
    node.stop().await.unwrap();
}
