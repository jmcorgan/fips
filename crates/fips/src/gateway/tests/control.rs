//! The gateway control socket stops reading a request at its size cap, and
//! its `show_mappings` reply names each mapping by what the gateway knows.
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
//!
//! A mesh address carries only the first 15 bytes of a node's address, so
//! the gateway, which learns a node only by its mesh address, cannot report
//! the node address itself: a mapping is named by `mesh_addr`.

use super::*;
use crate::control::MAX_REQUEST_SIZE;
use crate::gateway::pool::{MappingInfo, MappingState, PoolStatus};
use fips_core::identity::{Ipv6Address, NodeAddr};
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

/// A gateway snapshot holding one mapping, made for the node at `node` the
/// way a `.fips` answer makes it: keyed by what the mesh address yields.
fn mapped(node: &NodeAddr) -> GatewaySnapshot {
    let mesh_addr = Ipv6Address::from_node_addr(node).to_ipv6();
    let key = crate::gateway::dns::node_addr_from_mesh(mesh_addr).expect("a mesh address");
    GatewaySnapshot {
        pool: PoolStatus {
            total: 16,
            allocated: 1,
            active: 1,
            draining: 0,
            free: 15,
            evicted: 0,
            releasing: 0,
            refused: 0,
        },
        mappings: vec![MappingInfo {
            virtual_ip: "fd01::1".parse().unwrap(),
            mesh_addr,
            node_addr: key,
            dns_name: "npub1test.fips".to_string(),
            state: MappingState::Active,
            session_count: 1,
            age_secs: 10,
            last_ref_secs: 1,
            used: true,
        }],
        nat_mappings: 1,
        dns_listen: "[fd02::10]:53".to_string(),
        uptime_secs: 10,
        pool_cidr: "fd01::/112".to_string(),
        lan_interface: "br-lan".to_string(),
        dns_upstream: "127.0.0.1:5354".to_string(),
        dns_ttl: 60,
        pool_grace_period: 60,
    }
}

#[test]
fn show_mappings_carries_no_node_addr_padded_or_otherwise() {
    let mut bytes = [0u8; 16];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = 0x10 + i as u8;
    }
    let node = NodeAddr::from_bytes(bytes);
    let snapshot = mapped(&node);
    let mesh_addr = snapshot.mappings[0].mesh_addr.to_string();
    let (_tx, rx) = watch::channel(Some(snapshot));

    let reply = dispatch_command("show_mappings", &rx);
    assert_eq!(reply.status, "ok");
    let data = reply.data.expect("show_mappings data");
    let mapping = &data["mappings"][0];
    assert_eq!(
        mapping["mesh_addr"], mesh_addr,
        "the mapping is named by its mesh address: {mapping}"
    );
    if let Some(reported) = mapping.get("node_addr") {
        assert_eq!(
            reported.as_str(),
            Some(node.to_string().as_str()),
            "show_mappings reports a node_addr that is not the node's"
        );
    }
    assert!(
        mapping.get("node_addr").is_none(),
        "show_mappings carries no node_addr: {mapping}"
    );
}

/// In a process with no file descriptor left the accept loop waits between
/// attempts instead of spinning on the client it cannot take, and answers
/// again once a descriptor is free.
#[test]
fn the_accept_loop_waits_between_attempts_while_out_of_descriptors_and_then_answers() {
    use crate::testutil::shortage;
    use std::os::unix::net::UnixStream;

    const TEST: &str = "gateway::control::bound_tests::the_accept_loop_waits_between_attempts_while_out_of_descriptors_and_then_answers";
    if shortage::run_in_child(TEST) {
        return;
    }
    shortage::block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.sock");
        let socket = GatewayControlSocket {
            listener: UnixListener::bind(&path).unwrap(),
            socket_path: path.clone(),
        };
        let (_snapshot_tx, snapshot_rx) = watch::channel(None);
        let server = tokio::spawn(socket.accept_loop(snapshot_rx));

        let clients = shortage::starve(|| UnixStream::connect(&path).unwrap()).await;
        drop(clients);
        let ask = async {
            let client = tokio::net::UnixStream::connect(&path).await.unwrap();
            let mut client = BufReader::new(client);
            client
                .write_all(b"{\"command\":\"show_gateway\"}\n")
                .await
                .unwrap();
            let mut reply = String::new();
            client.read_line(&mut reply).await.unwrap();
            reply
        };
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), ask)
            .await
            .expect("the socket did not answer once a descriptor was free");
        assert!(reply.contains("gateway not yet initialized"), "{reply}");
        server.abort();
    });
}
