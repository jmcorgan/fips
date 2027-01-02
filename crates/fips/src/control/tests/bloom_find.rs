//! What `bloom_find` takes as its parameters and how much of it the node's
//! control socket takes, on a node with no peers. Its answer over real filters
//! is tested in `crates/fips/src/node/tests/bloom_find.rs`.

use super::*;
use crate::config::Config;
use crate::control::{
    ControlMessage, MAX_REQUEST_SIZE, NODE_REQUEST_SIZE, commands, handle_connection,
};
use crate::identity::Identity;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::sync::mpsc;

fn node() -> Node {
    Node::new(Config::new()).expect("default config is valid")
}

/// The error `bloom_find` answers `params` with.
fn refusal(params: Option<Value>) -> String {
    let response = bloom_find(&node(), params.as_ref());
    assert_eq!(response.status, "error", "{params:?}");
    response.message.expect("a message")
}

#[test]
fn an_address_is_read_from_an_npub_and_from_hex_in_any_case_and_gives_the_same_node() {
    let identity = Identity::generate();
    let (npub, hex) = (identity.npub(), identity.node_addr().to_string());
    for text in [&npub, &npub.to_uppercase(), &hex, &hex.to_uppercase()] {
        assert_eq!(
            parse_addr(text).as_ref(),
            Ok(identity.node_addr()),
            "{text}"
        );
    }
}

#[test]
fn a_text_that_is_no_address_is_refused_with_what_was_expected() {
    let hex = "00112233445566778899aabbccddeeff";
    let mesh = "fd00:1122:3344:5566:7788:99aa:bbcc:ddee";
    let long = format!("{hex}00");
    for text in ["", "example", &hex[..31], &hex[..30], &long, mesh, "ééééé"] {
        let e = parse_addr(text).expect_err(text);
        assert_eq!(e, "neither an npub nor a node address of 32 hex digits");
    }
    let e = parse_addr("npub1nonsense").expect_err("a bad npub");
    assert!(e.starts_with("invalid npub: "), "{e}");
}

#[test]
fn a_request_without_a_list_of_addresses_is_refused() {
    assert_eq!(refusal(None), "missing params for bloom_find");
    for params in [json!({}), json!({ "addresses": "npub1" })] {
        assert_eq!(refusal(Some(params)), "missing 'addresses' parameter");
    }
}

#[test]
fn an_address_that_does_not_parse_is_named_by_its_place_in_the_list() {
    let good = "00112233445566778899aabbccddeeff";
    let bad = json!({ "addresses": [good, good, "nobody", good] });
    assert_eq!(
        refusal(Some(bad)),
        "addresses[2]: neither an npub nor a node address of 32 hex digits"
    );
    let number = json!({ "addresses": [good, 7] });
    assert_eq!(refusal(Some(number)), "addresses[1]: not a string");
}

#[test]
fn a_list_of_4096_addresses_is_answered_and_one_more_is_refused() {
    let list = |n: usize| json!({ "addresses": vec!["00112233445566778899aabbccddeeff"; n] });
    let response = bloom_find(&node(), Some(&list(4096)));
    assert_eq!(response.status, "ok", "{:?}", response.message);
    assert_eq!(
        refusal(Some(list(4097))),
        "too many addresses: 4097, at most 4096 in one request"
    );
}

/// The reply of the node's control socket to `line`, served as the accept loop
/// does: off the main loop if it can be, else by the main loop's dispatcher.
async fn ask(line: String) -> Value {
    let mut node = node();
    let (tx, mut rx) = mpsc::channel::<ControlMessage>(1);
    let handle = node.control_read_handle();
    let (mut client, server) = duplex(1 << 20);
    client.write_all(line.as_bytes()).await.unwrap();
    client.shutdown().await.unwrap();
    let main_loop = async {
        while let Some((request, reply)) = rx.recv().await {
            let params = request.params.as_ref();
            let _ = reply.send(commands::dispatch(&mut node, &request.command, params).await);
        }
    };
    let (served, ()) = tokio::join!(handle_connection(server, tx, handle), main_loop);
    served.unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).await.unwrap();
    serde_json::from_str(&reply).expect("one JSON line")
}

/// An npub is the longest way to write an address, so this is the largest
/// request the query takes, here with a space after every comma.
#[tokio::test]
async fn the_control_socket_takes_4096_npubs_in_one_request() {
    let identity = Identity::generate();
    let npubs = vec![format!("\"{}\"", identity.npub()); MAX_ADDRS].join(", ");
    let line =
        format!("{{\"command\": \"bloom_find\", \"params\": {{\"addresses\": [{npubs}]}}}}\n");
    assert!(line.len() > 64 * MAX_REQUEST_SIZE && line.len() < NODE_REQUEST_SIZE);
    let reply = ask(line).await;
    assert_eq!(reply["status"], "ok", "{}", reply["message"]);
    let named = reply["data"]["addresses"].as_array().expect("addresses");
    assert_eq!(named.len(), MAX_ADDRS);
    assert_eq!(named[MAX_ADDRS - 1], identity.node_addr().to_string());
}
