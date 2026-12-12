//! Setup connections are bounded in number and in how long they may sit idle.
//!
//! Each setup connection holds a daemon descriptor for as long as its client
//! keeps it open. Without a bound on how many are served at once, and with no
//! limit on how long one may wait between commands, one local client could
//! open connections until the daemon had no descriptor left for anything
//! else. These tests run the real accept loop and the real serving loop over
//! sockets, on a paused clock so the idle timeout costs no wall time.

use super::tests::{NODE, call, connect, send_line, serve_socket};
use super::unix_impl::{IDLE_TIMEOUT, MAX_CONNECTIONS, NativeApi};
use crate::config::NativeApiConfig;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::time::Duration;
use tokio::sync::mpsc;

/// A command the daemon answers on the connection alone, without the node: an
/// unknown name is refused with `EINVAL`.
const UNKNOWN: &str = r#"{"command":"teleport"}"#;

/// How long a client in these tests waits on a blocking read or write.
const DEADLINE: Duration = Duration::from_secs(5);

/// Connect a client to the socket at `path`, with [`DEADLINE`] on its reads
/// and writes.
fn client(path: &std::path::Path) -> StdUnixStream {
    let sock = StdUnixStream::connect(path).expect("the socket is listening");
    sock.set_read_timeout(Some(DEADLINE)).unwrap();
    sock.set_write_timeout(Some(DEADLINE)).unwrap();
    sock
}

/// Whether a reply is waiting to be read on `sock`, without blocking.
fn answered(sock: &StdUnixStream) -> bool {
    let mut poll = libc::pollfd {
        fd: sock.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `poll` points at one live pollfd and the call cannot block.
    let rc = unsafe { libc::poll(&mut poll, 1, 0) };
    rc > 0 && (poll.revents & libc::POLLIN) != 0
}

/// Give every task on this runtime its chance to run.
async fn settle() {
    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_setup_connection_past_the_bound_waits_until_one_closes() {
    // The bound in this test, standing in for MAX_CONNECTIONS so the test does
    // not need that many sockets. The accept loop takes its bound from the same
    // field either way.
    const SLOTS: usize = 2;
    const { assert!(SLOTS < MAX_CONNECTIONS) };

    let dir = tempfile::tempdir().unwrap();
    let config = NativeApiConfig {
        socket_path: dir.path().join("api.sock").display().to_string(),
        ..NativeApiConfig::default()
    };
    let api = NativeApi::bind(&config).unwrap().bounded(SLOTS);
    let path = api.socket_path().clone();
    let (node, _node_rx) = mpsc::channel(16);
    let (outbound, _outbound_rx) = mpsc::channel(16);
    let _server = tokio::spawn(api.accept_loop(node, outbound, NODE.to_string()));

    let mut held = Vec::new();
    for slot in 0..SLOTS {
        let sock = client(&path);
        let (reply, _) = call(&sock, UNKNOWN).await;
        assert_eq!(reply["data"]["errno"], "EINVAL", "slot {slot}: {reply}");
        held.push(sock);
    }

    let waiting = client(&path);
    send_line(&waiting, UNKNOWN.as_bytes()).await;
    settle().await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    settle().await;
    assert!(
        !answered(&waiting),
        "a connection past the bound was served while every slot was held"
    );

    drop(held.pop());
    let mut served = false;
    for _ in 0..100 {
        settle().await;
        if answered(&waiting) {
            served = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(
        served,
        "the waiting connection was not served once a slot came free"
    );
    let mut buf = [0u8; 4096];
    let len = (&waiting).read(&mut buf).unwrap();
    let reply: serde_json::Value = serde_json::from_slice(buf[..len].trim_ascii_end()).unwrap();
    assert_eq!(reply["data"]["errno"], "EINVAL", "{reply}");
}

#[tokio::test(start_paused = true)]
async fn a_setup_connection_that_sends_no_command_is_closed_after_the_idle_timeout() {
    let (probe, _outbound) = connect();
    let (sock, task) = serve_socket(&probe);

    tokio::time::sleep(IDLE_TIMEOUT - Duration::from_secs(1)).await;
    settle().await;
    assert!(
        !task.is_finished(),
        "the connection closed before its timeout"
    );

    let ended = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("an idle connection was still served past the idle timeout")
        .unwrap();
    assert_eq!(
        ended.expect_err("an idle close is reported").kind(),
        std::io::ErrorKind::TimedOut
    );
    let mut buf = [0u8; 1];
    assert_eq!(
        (&sock).read(&mut buf).unwrap(),
        0,
        "the client did not see the close"
    );
}

#[tokio::test(start_paused = true)]
async fn a_command_trickled_in_without_its_newline_is_held_to_the_idle_timeout() {
    let (probe, _outbound) = connect();
    let (sock, task) = serve_socket(&probe);

    (&sock).write_all(br#"{"command":"#).unwrap();
    let ended = tokio::time::timeout(IDLE_TIMEOUT + Duration::from_secs(1), task)
        .await
        .expect("a connection that never finished its command was served past the idle timeout")
        .unwrap();
    assert_eq!(
        ended.expect_err("an idle close is reported").kind(),
        std::io::ErrorKind::TimedOut
    );
}

#[tokio::test(start_paused = true)]
async fn a_setup_connection_that_keeps_sending_commands_stays_open_past_the_idle_timeout() {
    let (probe, _outbound) = connect();
    let (sock, task) = serve_socket(&probe);

    for round in 0..3 {
        tokio::time::sleep(IDLE_TIMEOUT - Duration::from_secs(1)).await;
        let (reply, _) = call(&sock, UNKNOWN).await;
        assert_eq!(reply["data"]["errno"], "EINVAL", "round {round}: {reply}");
    }
    assert!(
        !task.is_finished(),
        "a connection sending a command within each timeout was closed"
    );
}
