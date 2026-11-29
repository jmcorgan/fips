//! The gateway control socket stops reading a request at its size cap.
//!
//! The gateway answers through `crate::control::serve`, which takes the bound
//! for every control-style socket; these tests check that the gateway's own
//! handler gets it. The handler takes a concrete `UnixStream`, so the client
//! is the other end of a socket pair, and keeps its write half open so the
//! handler never sees end of file. One test sends exactly one byte over the
//! cap: only a handler bounded at `MAX_REQUEST_SIZE + 1` bytes answers it,
//! while a looser bound waits for more and answers `read timeout`. The other
//! sends a request far over the cap and checks that the handler answers at
//! once rather than draining it.

use super::*;
use crate::control::MAX_REQUEST_SIZE;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Bytes the client tries to send: far more than the cap.
const PAYLOAD: usize = 16 * 1024 * 1024;

#[tokio::test]
async fn oversized_request_without_newline_is_refused_at_once_not_after_the_read_timeout() {
    let (client, server) = tokio::net::UnixStream::pair().unwrap();
    let (_snapshot_tx, snapshot_rx) = watch::channel(None);

    let (client_rx, mut client_tx) = client.into_split();
    let writer = tokio::spawn(async move {
        let chunk = vec![b'a'; 64 * 1024];
        let mut written = 0usize;
        while written < PAYLOAD {
            match client_tx.write(&chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => written += n,
            }
        }
        // Keep the write half open until the handler has answered, so the
        // handler sees no end of file.
        client_tx
    });

    // The handler's error type is not `Send`, so it runs on this task. The
    // client reads one reply line: once the handler closes its end with
    // request bytes still unread, a read past the reply fails with a reset.
    let mut reply = String::new();
    let mut client_rx = BufReader::new(client_rx);
    let (handled, read) = tokio::join!(
        GatewayControlSocket::handle_connection(server, snapshot_rx),
        client_rx.read_line(&mut reply)
    );
    handled.unwrap();
    read.unwrap();
    let _client_tx = writer.await.unwrap();

    let response: serde_json::Value = serde_json::from_str(reply.trim()).unwrap();
    assert_eq!(response["status"], "error", "response: {reply}");
    assert_eq!(
        response["message"], "read error: request too large",
        "response: {reply}"
    );
}

#[tokio::test]
async fn request_of_one_byte_over_the_cap_without_newline_is_refused_once_the_handler_holds_it() {
    let (client, server) = tokio::net::UnixStream::pair().unwrap();
    let (_snapshot_tx, snapshot_rx) = watch::channel(None);

    let (client_rx, mut client_tx) = client.into_split();
    // The whole request fits in the socket buffer, so it is written before
    // the handler runs; the write half stays open until the reply is read.
    client_tx
        .write_all(&vec![b'a'; MAX_REQUEST_SIZE + 1])
        .await
        .unwrap();

    // The handler's error type is not `Send`, so it runs on this task.
    let mut reply = String::new();
    let mut client_rx = BufReader::new(client_rx);
    let (handled, read) = tokio::join!(
        GatewayControlSocket::handle_connection(server, snapshot_rx),
        client_rx.read_line(&mut reply)
    );
    handled.unwrap();
    read.unwrap();
    drop(client_tx);

    let response: serde_json::Value = serde_json::from_str(reply.trim()).unwrap();
    assert_eq!(response["status"], "error", "response: {reply}");
    assert_eq!(
        response["message"], "read error: request too large",
        "response: {reply}"
    );
}
