//! Every control-style socket stops reading a request at its size cap.
//!
//! The bound is taken once, in `serve_within`. The gateway's control socket and
//! the IPv6 adapter's status socket reach it through `serve`, at 4 KB, and the
//! daemon's control socket through `handle_connection`, at a larger size. One
//! test drives `serve` itself, as the status socket does; the other drives the
//! daemon's `handle_connection`.
//! The gateway's handler takes a concrete `UnixStream` and is tested beside
//! it, in `crates/fips/src/gateway/tests/control.rs`.
//!
//! The client stream here hands out one byte per read and never sends a
//! newline or closes, so every byte the handler takes is counted, and a
//! handler that keeps reading past the cap waits for more until its read
//! timeout instead of answering.

use super::*;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A counter or buffer the client and the test both hold.
type Shared<T> = Arc<Mutex<T>>;

/// A client that sends `limit` bytes of `a`, one per read, then stalls with
/// its write half still open. It records how many bytes the handler read and
/// everything the handler wrote back.
struct DripClient {
    limit: usize,
    served: Shared<usize>,
    reply: Shared<Vec<u8>>,
}

impl DripClient {
    /// A client offering far more than `cap`, with the shared counters it
    /// reports into.
    fn oversized(cap: usize) -> (Self, Shared<usize>, Shared<Vec<u8>>) {
        let served = Arc::new(Mutex::new(0usize));
        let reply = Arc::new(Mutex::new(Vec::new()));
        let client = Self {
            limit: 16 * cap,
            served: served.clone(),
            reply: reply.clone(),
        };
        (client, served, reply)
    }
}

impl AsyncRead for DripClient {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut served = self.served.lock().unwrap();
        if *served >= self.limit {
            // The client neither sends more nor closes; only the handler's
            // own timeout or cap ends the read.
            return Poll::Pending;
        }
        buf.put_slice(b"a");
        *served += 1;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for DripClient {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.reply.lock().unwrap().extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Assert that the handler answered "request too large" after reading at
/// most one byte past `cap`.
fn assert_refused(cap: usize, served: &Mutex<usize>, reply: &Mutex<Vec<u8>>) {
    let reply = String::from_utf8(reply.lock().unwrap().clone()).unwrap();
    let response: serde_json::Value = serde_json::from_str(reply.trim()).unwrap();
    assert_eq!(response["status"], "error", "response: {reply}");
    assert_eq!(
        response["message"], "read error: request too large",
        "response: {reply}"
    );
    let read = *served.lock().unwrap();
    assert!(
        read <= cap + 1,
        "the handler read {read} bytes, more than the {cap} byte cap plus one"
    );
}

#[tokio::test(start_paused = true)]
async fn serve_refuses_an_oversized_request_without_newline_after_reading_at_most_cap_plus_one_bytes()
 {
    let (client, served, reply) = DripClient::oversized(MAX_REQUEST_SIZE);
    let dispatched = Arc::new(Mutex::new(false));
    let seen = dispatched.clone();
    let dispatch = |_request: Request| async move {
        *seen.lock().unwrap() = true;
        Response::ok(serde_json::json!({}))
    };

    assert!(serve(client, dispatch).await.unwrap());

    assert_refused(MAX_REQUEST_SIZE, &served, &reply);
    assert!(
        !*dispatched.lock().unwrap(),
        "an oversized request reached the dispatcher"
    );
}

#[tokio::test(start_paused = true)]
async fn daemon_control_socket_refuses_an_oversized_request_without_newline_after_reading_at_most_cap_plus_one_bytes()
 {
    let node = crate::node::Node::new(crate::config::Config::new()).unwrap();
    let (control_tx, _control_rx) = mpsc::channel(1);
    let (client, served, reply) = DripClient::oversized(NODE_REQUEST_SIZE);

    handle_connection(client, control_tx, node.control_read_handle())
        .await
        .unwrap();

    assert_refused(NODE_REQUEST_SIZE, &served, &reply);
}
