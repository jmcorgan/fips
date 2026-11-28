//! The daemon control socket stops reading a request at its size cap.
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

/// A client that sends `limit` bytes of `a`, one per read, then stalls with
/// its write half still open. It records how many bytes the handler read and
/// everything the handler wrote back.
struct DripClient {
    limit: usize,
    served: Arc<Mutex<usize>>,
    reply: Arc<Mutex<Vec<u8>>>,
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

#[tokio::test(start_paused = true)]
async fn oversized_request_without_newline_is_refused_after_reading_at_most_cap_plus_one_bytes() {
    let node = crate::node::Node::new(crate::config::Config::new()).unwrap();
    let (control_tx, _control_rx) = mpsc::channel(1);
    let served = Arc::new(Mutex::new(0usize));
    let reply = Arc::new(Mutex::new(Vec::new()));
    let client = DripClient {
        limit: 16 * MAX_REQUEST_SIZE,
        served: served.clone(),
        reply: reply.clone(),
    };

    handle_connection_generic(client, control_tx, node.control_read_handle())
        .await
        .unwrap();

    let reply = String::from_utf8(reply.lock().unwrap().clone()).unwrap();
    let response: serde_json::Value = serde_json::from_str(reply.trim()).unwrap();
    assert_eq!(response["status"], "error", "response: {reply}");
    assert_eq!(
        response["message"], "read error: request too large",
        "response: {reply}"
    );
    let read = *served.lock().unwrap();
    assert!(
        read <= MAX_REQUEST_SIZE + 1,
        "the handler read {read} bytes, more than the {} byte cap plus one",
        MAX_REQUEST_SIZE
    );
}
