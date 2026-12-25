//! What keeps a flow open, what ends it, and what one peer's flows may cost.
//!
//! Runs the whole request and reply path over a real registry, through the
//! inline suite's harness in `mod.rs`.

use super::link::{self, Served};
use super::tests::{
    NODE, PEER, accept, arrival_from, ask, connect, connect_watched, eventually, forgotten, limits,
    listen, open_flow, readable,
};
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::mpsc;

/// The far port `open_flow` names, so the source port of what its flow receives.
const REMOTE: u16 = 4242;

/// One peer flooding a listener leaves the node able to connect and to hear
/// from other peers.
///
/// Each arrival is accepted and its client half dropped without a write, which
/// is the case the daemon pins until the listener closes, so every flow the
/// peer is given stays counted.
#[tokio::test]
async fn one_peer_that_floods_a_listener_with_refused_flows_leaves_the_node_able_to_connect_and_to_hear_other_peers()
 {
    let (mut connection, _outbound) = connect();
    let (value, listener) = listen(&mut connection, 4242).await;
    assert_eq!(value["status"], "ok", "{value}");

    let mut announced = 0;
    for src in 5000..5000 + limits().max_flows as u16 {
        let value = ask(&mut connection, &arrival_from(PEER, src, 4242, "00")).await;
        assert_eq!(value["status"], "ok", "{value}");
        if value["data"]["outcome"] == "announced" {
            announced += 1;
            readable(&listener).await;
            let (_message, client) = accept(&listener);
            drop(client);
        }
    }

    // Not `ask`: a connect that succeeds carries a descriptor.
    let line = format!(
        r#"{{"command":"connect","params":{{"peer":"{PEER}","remote_port":4243,"local_port":6000}}}}"#
    );
    let (response, _fd) = connection.answer(line.as_bytes()).await;
    let value = serde_json::to_value(response).unwrap();
    assert_eq!(
        value["status"], "ok",
        "after one peer was given {announced} flows, a local connect was refused: {value}"
    );

    let value = ask(&mut connection, &arrival_from(NODE, 5000, 4242, "00")).await;
    assert_eq!(
        value["data"]["outcome"], "announced",
        "after one peer was given {announced} flows, another peer was not heard: {value}"
    );
    drop(listener);
}

#[tokio::test]
async fn a_datagram_too_long_for_a_flows_socket_is_dropped_and_the_next_one_is_delivered() {
    // Above the send buffer `limits().per_flow` gives a flow on every platform,
    // which the kernel refuses with `EMSGSIZE` however empty the socket is.
    const TOO_LONG: usize = 40_000;

    let (mut connection, _outbound) = connect();
    let (_flow, local, mut client) = open_flow(&mut connection).await;
    client.set_nonblocking(true).unwrap();

    for data in ["ab".repeat(TOO_LONG), "0102".to_string()] {
        let value = ask(&mut connection, &arrival_from(PEER, REMOTE, local, &data)).await;
        assert_eq!(value["data"]["outcome"], "delivered", "{value}");
    }

    let mut buf = [0u8; 64];
    let len = eventually(async || client.read(&mut buf).ok())
        .await
        .expect("nothing reached the client after the datagram that was too long");
    assert_eq!(buf[..len], [1, 2], "only the datagram that fits arrives");
}

// Linux only: the send to a client that has shut down its reading side is
// refused there with `EPIPE`, and what the other kernels answer is unmeasured.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_flow_whose_client_can_no_longer_be_written_to_is_released_on_the_next_arrival() {
    let (mut connection, _outbound) = connect();
    let (flow, local, mut client) = open_flow(&mut connection).await;
    client.shutdown(std::net::Shutdown::Read).unwrap();

    ask(&mut connection, &arrival_from(PEER, REMOTE, local, "00")).await;

    forgotten(&mut connection, flow).await;
    let (value, _listener) = listen(&mut connection, local).await;
    assert_eq!(value["status"], "ok", "the flow kept its port: {value}");
    assert_eq!(
        client.write(b"late").unwrap_err().kind(),
        std::io::ErrorKind::BrokenPipe,
        "the client is not told that its flow has ended"
    );
}

#[tokio::test]
async fn a_flow_its_client_closed_is_released_when_a_datagram_arrives_before_the_close_is_seen() {
    let (mut connection, _outbound) = connect();
    let (flow, local, client) = open_flow(&mut connection).await;

    drop(client);
    ask(&mut connection, &arrival_from(PEER, REMOTE, local, "00")).await;

    forgotten(&mut connection, flow).await;
}

#[tokio::test]
async fn what_a_client_wrote_before_closing_is_sent_even_when_a_delivery_fails_first() {
    let (mut connection, mut outbound) = connect();
    let (flow, local, mut client) = open_flow(&mut connection).await;

    // One delivery that succeeds. After it the reactor has reported the flow
    // writable, so the next one fails at once, before the reader is woken for
    // what the client wrote. Without it the reader is always first.
    ask(&mut connection, &arrival_from(PEER, REMOTE, local, "00")).await;
    readable(&client).await;
    assert_eq!(client.read(&mut [0u8; 8]).unwrap(), 1);

    for byte in 1..=3u8 {
        client.write_all(&[byte]).unwrap();
    }
    drop(client);
    ask(&mut connection, &arrival_from(PEER, REMOTE, local, "00")).await;
    forgotten(&mut connection, flow).await;

    assert_eq!(sent(&mut outbound), [[1], [2], [3]]);
}

/// The payloads the flows have sent toward their peers, in order.
fn sent(outbound: &mut mpsc::Receiver<link::Outbound>) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| outbound.try_recv().ok())
        .map(|datagram| datagram.payload)
        .collect()
}

#[tokio::test]
async fn what_a_client_wrote_before_closing_a_flow_with_a_datagram_unread_is_sent() {
    let (mut connection, mut outbound) = connect();
    let (flow, local, mut client) = open_flow(&mut connection).await;
    ask(&mut connection, &arrival_from(PEER, REMOTE, local, "00")).await;
    readable(&client).await;

    for byte in 1..=3u8 {
        client.write_all(&[byte]).unwrap();
    }
    drop(client);
    forgotten(&mut connection, flow).await;

    assert_eq!(sent(&mut outbound), [[1], [2], [3]]);
}

#[tokio::test]
async fn what_a_client_wrote_before_closing_an_accepted_flow_it_never_read_is_sent() {
    let (mut connection, mut outbound) = connect();
    let (value, listener) = listen(&mut connection, 4242).await;
    assert_eq!(value["status"], "ok", "{value}");
    ask(&mut connection, &arrival_from(PEER, 5000, 4242, "00")).await;
    readable(&listener).await;
    let (message, mut client) = accept(&listener);
    let flow = message["flow_id"].as_u64().unwrap();

    for byte in 1..=3u8 {
        client.write_all(&[byte]).unwrap();
    }
    drop(client);
    forgotten(&mut connection, flow).await;

    assert_eq!(sent(&mut outbound), [[1], [2], [3]]);
}

/// A release names a flow by its peer and ports, which are free for a newer
/// flow from then on, so a second one could take that flow. Mutation: let
/// `feed` release the flow as well as signal `failed`.
#[tokio::test]
async fn a_flow_that_ends_on_a_failed_delivery_is_released_once() {
    let releases = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&releases);
    let (mut connection, _outbound) = connect_watched(move |served| {
        if matches!(served, Served::Released(_)) {
            seen.fetch_add(1, Ordering::Relaxed);
        }
    });
    let (flow, local, client) = open_flow(&mut connection).await;

    drop(client);
    ask(&mut connection, &arrival_from(PEER, REMOTE, local, "00")).await;
    forgotten(&mut connection, flow).await;
    // The port is free, so the release was served; a second one would follow
    // from a task that has already been woken.
    let (value, _listener) = listen(&mut connection, local).await;
    assert_eq!(value["status"], "ok", "the flow kept its port: {value}");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(releases.load(Ordering::Relaxed), 1);
}
