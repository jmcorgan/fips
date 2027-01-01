//! Helpers that more than one of the files beside this one uses.

use super::pool::PoolMap;
use super::*;
use crate::testutil::wait_until;
use crate::transport::stream::park_writer;
use tokio::time::timeout;

/// The pooled connection for `remote`, whatever key it sits under.
///
/// The pool is keyed by four-tuple, so a test that knows only the peer
/// address resolves the key the same way the transport does.
pub(super) fn conn_for<'a>(pool: &'a PoolMap, remote: &TransportAddr) -> Option<&'a TcpConnection> {
    let key = key_for_remote(pool, remote)?;
    pool.get(&key)
}

pub(super) fn make_config() -> TcpConfig {
    TcpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1400),
        ..Default::default()
    }
}

pub(super) fn make_outbound_config() -> TcpConfig {
    TcpConfig {
        bind_addr: None,
        mtu: Some(1400),
        ..Default::default()
    }
}

/// Bind a listener whose accepted sockets get a small receive buffer.
///
/// Setting `SO_RCVBUF` before `listen` locks the size on every accepted
/// socket, so kernel autotuning cannot grow it past what a test's fill
/// can overrun.
pub(super) fn capped_deaf_listener() -> TcpListener {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(64 * 1024).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    socket.listen(8).unwrap()
}

/// Fill `remote`'s send queue behind a peer that does not read until the
/// writer is parked in `write_all`, and return how many frames were
/// queued. The fill and the parked-writer check are `park_writer`'s.
pub(super) async fn park_tcp_writer(
    t: &TcpTransport,
    remote: &TransportAddr,
    frame: &[u8],
) -> usize {
    park_writer(
        async || match timeout(Duration::from_secs(2), t.send_async(remote, frame)).await {
            Ok(Ok(_)) => true,
            Ok(Err(_)) => false,
            Err(_) => panic!("send blocked on a peer that stopped reading"),
        },
        async || conn_for(&*t.pool.lock().await, remote).map(|c| c.send_tx.capacity()),
    )
    .await
}

/// Read `stream` to EOF within `limit`, returning the byte count, or
/// `None` if EOF did not arrive in time.
pub(super) async fn read_to_eof(stream: &mut TcpStream, limit: Duration) -> Option<usize> {
    use tokio::io::AsyncReadExt;
    let mut buf = vec![0u8; 64 * 1024];
    timeout(limit, async {
        let mut total = 0usize;
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return total,
                Ok(n) => total += n,
            }
        }
    })
    .await
    .ok()
}

/// Wait until the background connect to `remote` has finished, leaving
/// it unpromoted in the connecting map.
pub(super) async fn wait_connect_finished(t: &TcpTransport, remote: &TransportAddr) {
    let finished = wait_until(
        || {
            t.connecting
                .try_lock()
                .is_ok_and(|c| c.get(remote).is_some_and(|e| e.task.is_finished()))
        },
        Duration::from_secs(3),
    )
    .await;
    assert!(finished, "background connect to {remote} never finished");
}

/// Every captured line whose message is exactly `message`.
pub(super) fn lines_with(logs: &crate::testutil::LogCapture, message: &str) -> Vec<String> {
    let needle = format!(" message={message}");
    logs.lines()
        .into_iter()
        .filter(|line| {
            line.match_indices(&needle).any(|(at, _)| {
                let rest = &line[at + needle.len()..];
                rest.is_empty()
                    || rest
                        .strip_prefix(' ')
                        .and_then(|r| r.split(' ').next())
                        .is_some_and(|t| t.contains('='))
            })
        })
        .collect()
}

/// The value of `name` on `line`, or a panic naming the line.
pub(super) fn field(line: &str, name: &str) -> String {
    crate::testutil::log_field(line, name)
        .unwrap_or_else(|| panic!("no field {name} on {line}"))
        .to_string()
}

/// A minimal msg1-phase frame the receive loop accepts.
pub(super) fn msg1_frame() -> Vec<u8> {
    let mut frame = vec![0xAA; 114];
    frame[0] = 0x01;
    frame[1] = 0x00;
    frame[2..4].copy_from_slice(&110u16.to_le_bytes());
    frame
}

/// A minimal msg2-phase frame the receive loop accepts.
pub(super) fn msg2_frame() -> Vec<u8> {
    let mut frame = vec![0xBB; 69];
    frame[0] = 0x02;
    frame[1] = 0x00;
    frame[2..4].copy_from_slice(&65u16.to_le_bytes());
    frame
}
