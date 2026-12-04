//! Tests for the `subscribe` stream: its parameters, what it sends and when,
//! a client that stops reading, the end at shutdown, and the request as the
//! node's control socket serves it.
//!
//! The stream tests drive `stream` with a render function over values the
//! test sets, on a paused clock, over in-memory streams. The socket tests
//! drive the node's `handle_connection` with a default test node's read
//! handle. A change in a real node's state reaching a subscriber is tested in
//! `crates/fips/src/node/tests/control.rs`.

use super::*;
use crate::control::queries;
use std::collections::HashMap;
use std::sync::Mutex;
use tokio::io::{AsyncBufReadExt, BufReader, DuplexStream, duplex};
use tokio::sync::oneshot;

/// The values the fake render answers, per topic.
type Values = Arc<Mutex<HashMap<&'static str, Value>>>;

/// A subscription parsed from `params`, which must be valid.
fn subscription(params: Value) -> Subscription {
    Subscription::parse(Some(&params)).expect("valid subscribe params")
}

/// The error `params` is refused with.
fn refusal(params: Value) -> String {
    Subscription::parse(Some(&params)).expect_err("params should be refused")
}

/// The client's end of a stream, read line by line.
struct Client {
    lines: BufReader<DuplexStream>,
}

impl Client {
    /// The next line as JSON, or `None` if none arrives within `within` or
    /// the stream closed.
    async fn next(&mut self, within: Duration) -> Option<Value> {
        let mut line = String::new();
        match tokio::time::timeout(within, self.lines.read_line(&mut line)).await {
            Ok(Ok(0)) | Err(_) => None,
            Ok(Ok(_)) => Some(serde_json::from_str(line.trim_end()).expect("line is not JSON")),
            Ok(Err(e)) => panic!("read failed: {e}"),
        }
    }

    /// The next line, which must arrive within `within`.
    async fn expect(&mut self, within: Duration) -> Value {
        self.next(within).await.expect("no line arrived")
    }

    /// Whether the stream closes within `within` with no further line.
    async fn closes(&mut self, within: Duration) -> bool {
        let mut line = String::new();
        matches!(
            tokio::time::timeout(within, self.lines.read_line(&mut line)).await,
            Ok(Ok(0))
        )
    }
}

/// A running stream over the fake render, with the handles a test needs.
struct Running {
    client: Client,
    values: Values,
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<End>,
}

/// Start `stream` for `params` over a pipe of `capacity` bytes, rendering each
/// topic as the value set for it (initially `0`).
fn start(params: Value, capacity: usize) -> Running {
    let subscription = subscription(params);
    let values: Values = Arc::new(Mutex::new(
        subscription.topics.iter().map(|t| (*t, json!(0))).collect(),
    ));
    let (client, mut server) = duplex(capacity);
    let (shutdown, closed) = oneshot::channel::<()>();
    let rendered = values.clone();
    let task = tokio::spawn(async move {
        let render = move |topic: &'static str| rendered.lock().unwrap()[topic].clone();
        let closed = async move {
            let _ = closed.await;
        };
        stream(&mut server, &subscription, render, closed).await
    });
    Running {
        client: Client {
            lines: BufReader::new(client),
        },
        values,
        shutdown: Some(shutdown),
        task,
    }
}

impl Running {
    /// Set the value `topic` renders as.
    fn set(&self, topic: &'static str, value: Value) {
        self.values.lock().unwrap().insert(topic, value);
    }
}

const SECOND: Duration = Duration::from_secs(1);

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

#[test]
fn subscribe_params_default_to_the_tick_and_a_fifteen_second_heartbeat() {
    let parsed = subscription(json!({ "topics": ["peers", "status"] }));
    assert_eq!(parsed.topics, vec!["peers", "status"]);
    assert_eq!(parsed.interval, Duration::from_millis(DEFAULT_INTERVAL_MS));
    assert_eq!(
        parsed.heartbeat,
        Duration::from_millis(DEFAULT_HEARTBEAT_MS)
    );
    assert_eq!(DEFAULT_INTERVAL_MS, crate::node::TICK.as_millis() as u64);

    let parsed = subscription(json!({
        "topics": ["links"], "interval_ms": 250, "heartbeat_ms": 300_000, "extra": true
    }));
    assert_eq!(parsed.interval, Duration::from_millis(250));
    assert_eq!(parsed.heartbeat, Duration::from_secs(300));
}

#[test]
fn subscribe_params_are_refused_when_missing_malformed_unknown_or_out_of_bounds() {
    assert_eq!(
        Subscription::parse(None).unwrap_err(),
        "missing params for subscribe"
    );
    assert_eq!(refusal(json!({})), "missing 'topics' parameter");
    let not_names = "'topics' must be a non-empty array of topic names";
    assert_eq!(refusal(json!({ "topics": [] })), not_names);
    assert_eq!(refusal(json!({ "topics": "peers" })), not_names);
    assert_eq!(refusal(json!({ "topics": [1] })), not_names);
    assert!(
        refusal(json!({ "topics": ["peers", "nope"] }))
            .starts_with("unknown topic: nope (topics: "),
    );
    // A query that takes parameters, or that is not a read, is not a topic.
    assert!(refusal(json!({ "topics": ["stats_history"] })).starts_with("unknown topic: "));
    assert!(refusal(json!({ "topics": ["show_peers"] })).starts_with("unknown topic: "));
    assert_eq!(
        refusal(json!({ "topics": ["peers", "peers"] })),
        "topic named twice: peers"
    );
    let interval = "'interval_ms' must be an integer from 250 to 60000";
    assert_eq!(
        refusal(json!({ "topics": ["peers"], "interval_ms": 249 })),
        interval
    );
    assert_eq!(
        refusal(json!({ "topics": ["peers"], "interval_ms": 60_001 })),
        interval
    );
    assert_eq!(
        refusal(json!({ "topics": ["peers"], "interval_ms": 1.5 })),
        interval
    );
    assert_eq!(
        refusal(json!({ "topics": ["peers"], "interval_ms": "1000" })),
        interval
    );
    let heartbeat = "'heartbeat_ms' must be an integer from 1000 to 300000";
    assert_eq!(
        refusal(json!({ "topics": ["peers"], "heartbeat_ms": 999 })),
        heartbeat
    );
    assert_eq!(
        refusal(json!({ "topics": ["peers"], "heartbeat_ms": 300_001 })),
        heartbeat
    );
    assert_eq!(
        refusal(json!({ "topics": ["peers"], "interval_ms": 5000, "heartbeat_ms": 2000 })),
        "'heartbeat_ms' (2000) must not be below 'interval_ms' (5000)"
    );
}

/// Every topic is a query the read handle answers, so none falls through to
/// the rx loop or renders as `null`.
#[test]
fn every_topic_is_a_query_answered_off_the_loop() {
    let node = crate::node::Node::new(crate::config::Config::new()).unwrap();
    let handle = node.control_read_handle();
    for topic in TOPICS {
        let request = Request {
            command: format!("show_{topic}"),
            params: None,
        };
        let response = snapshot_dispatch(&request, &handle)
            .unwrap_or_else(|| panic!("show_{topic} is not answered off the loop"));
        assert_eq!(response.status, "ok", "show_{topic}");
        assert_eq!(Some(render(&handle, topic)), response.data, "{topic}");
    }
}

// ---------------------------------------------------------------------------
// The stream
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn the_first_render_sends_every_topic_in_the_order_named() {
    let mut run = start(json!({ "topics": ["links", "peers"] }), 64 * 1024);
    run.set("links", json!({ "links": [1] }));

    assert_eq!(
        run.client.expect(SECOND).await,
        json!({ "event": "update", "seq": 1, "topic": "links", "data": { "links": [1] } })
    );
    assert_eq!(
        run.client.expect(SECOND).await,
        json!({ "event": "update", "seq": 2, "topic": "peers", "data": 0 })
    );
}

#[tokio::test(start_paused = true)]
async fn an_unchanged_topic_sends_nothing_until_the_heartbeat() {
    let mut run = start(json!({ "topics": ["peers"] }), 64 * 1024);
    run.client.expect(SECOND).await;
    let sent = tokio::time::Instant::now();

    // Fourteen renders, none of them changed.
    assert_eq!(run.client.next(Duration::from_millis(14_900)).await, None);
    assert_eq!(
        run.client.expect(SECOND).await,
        json!({ "event": "heartbeat", "seq": 2 })
    );
    assert_eq!(sent.elapsed(), Duration::from_secs(15));

    // The heartbeat restarts the silence.
    assert_eq!(run.client.next(Duration::from_millis(14_900)).await, None);
    assert_eq!(
        run.client.expect(SECOND).await,
        json!({ "event": "heartbeat", "seq": 3 })
    );
}

#[tokio::test(start_paused = true)]
async fn a_change_sends_one_update_for_the_changed_topic_only() {
    let mut run = start(json!({ "topics": ["peers", "links"] }), 64 * 1024);
    run.client.expect(SECOND).await;
    run.client.expect(SECOND).await;

    run.set("links", json!({ "links": ["new"] }));
    assert_eq!(
        run.client.expect(SECOND * 2).await,
        json!({ "event": "update", "seq": 3, "topic": "links", "data": { "links": ["new"] } })
    );
    // Nothing else until the heartbeat, fifteen seconds after the update.
    assert_eq!(run.client.next(Duration::from_secs(14)).await, None);
    assert_eq!(
        run.client.expect(SECOND * 2).await,
        json!({ "event": "heartbeat", "seq": 4 })
    );
}

#[tokio::test(start_paused = true)]
async fn changes_between_two_renders_are_sent_once_as_the_latest() {
    let mut run = start(
        json!({ "topics": ["peers"], "interval_ms": 5000, "heartbeat_ms": 60_000 }),
        64 * 1024,
    );
    run.client.expect(SECOND).await;

    for n in 1..=3 {
        run.set("peers", json!(n));
        tokio::time::sleep(SECOND).await;
    }
    assert_eq!(
        run.client.expect(Duration::from_secs(5)).await,
        json!({ "event": "update", "seq": 2, "topic": "peers", "data": 3 })
    );
    assert_eq!(run.client.next(Duration::from_secs(30)).await, None);
}

#[tokio::test(start_paused = true)]
async fn the_node_shutting_down_ends_the_stream_with_an_end_event() {
    let mut run = start(json!({ "topics": ["peers"] }), 64 * 1024);
    run.client.expect(SECOND).await;

    run.shutdown.take().unwrap().send(()).unwrap();
    assert_eq!(
        run.client.expect(SECOND).await,
        json!({ "event": "end", "seq": 2, "reason": "node shutting down" })
    );
    assert!(run.client.closes(SECOND).await);
    assert_eq!(run.task.await.unwrap(), End::Shutdown);
}

/// A client that stops reading fills its pipe; its stream ends when a line
/// waits past the write timeout, holding no more than that line, while a
/// client reading beside it is served throughout.
#[tokio::test(start_paused = true)]
async fn a_stalled_client_ends_its_own_stream_and_does_not_hold_back_another() {
    let mut stalled = start(json!({ "topics": ["peers"] }), 64);
    let mut reading = start(json!({ "topics": ["peers"] }), 64 * 1024);
    let big = json!("x".repeat(1024));
    stalled.set("peers", big.clone());
    reading.set("peers", big.clone());

    assert_eq!(reading.client.expect(SECOND).await["data"], big);
    let started = tokio::time::Instant::now();
    for n in 0..4 {
        reading.set("peers", json!(n));
        assert_eq!(reading.client.expect(SECOND * 2).await["data"], json!(n));
    }

    // The stalled stream's first line never fit; it gave up on it.
    let end = tokio::time::timeout(SECOND * 10, &mut stalled.task)
        .await
        .expect("the stalled stream did not end")
        .unwrap();
    assert_eq!(end, End::Disconnected);
    assert!(started.elapsed() <= WRITE_TIMEOUT);

    // What reached the stalled client is the pipe's worth of the one line.
    let mut held = vec![0u8; 1024];
    let n = tokio::io::AsyncReadExt::read(stalled.client.lines.get_mut(), &mut held)
        .await
        .unwrap();
    assert_eq!(n, 64);

    // The other stream carries on.
    reading.set("peers", json!("after"));
    assert_eq!(reading.client.expect(SECOND * 2).await["data"], "after");
}

// ---------------------------------------------------------------------------
// The node's control socket
// ---------------------------------------------------------------------------

/// A test node's control socket connection: the client's end, and the
/// connection's task.
struct Connection {
    client: Client,
    task: tokio::task::JoinHandle<()>,
}

/// Send `request` to `handle_connection` and close the client's sending side,
/// as the protocol's clients do.
async fn connect(
    request: Value,
    handle: &ControlReadHandle,
    control_tx: &mpsc::Sender<ControlMessage>,
    subscribers: &Subscribers,
) -> Connection {
    let (mut client, server) = duplex(64 * 1024);
    let line = format!("{request}\n");
    client.write_all(line.as_bytes()).await.unwrap();
    client.shutdown().await.unwrap();
    let (handle, tx, subscribers) = (handle.clone(), control_tx.clone(), subscribers.clone());
    let task = tokio::spawn(async move {
        super::super::handle_connection(server, tx, handle, subscribers)
            .await
            .unwrap();
    });
    Connection {
        client: Client {
            lines: BufReader::new(client),
        },
        task,
    }
}

/// A default test node's read handle, kept with its node.
fn test_node() -> (crate::node::Node, ControlReadHandle) {
    let node = crate::node::Node::new(crate::config::Config::new()).unwrap();
    let handle = node.control_read_handle();
    (node, handle)
}

#[tokio::test(start_paused = true)]
async fn subscribe_opens_with_ok_then_sends_each_topic_as_its_query_answers_it() {
    let (_node, handle) = test_node();
    let (control_tx, _control_rx) = mpsc::channel(1);
    let subscribers = Subscribers::new(MAX_SUBSCRIBERS);
    let request = json!({
        "command": "subscribe",
        "params": { "topics": ["peers", "transports"], "interval_ms": 500 },
    });
    let mut conn = connect(request, &handle, &control_tx, &subscribers).await;

    assert_eq!(
        conn.client.expect(SECOND).await,
        json!({
            "status": "ok",
            "data": { "topics": ["peers", "transports"], "interval_ms": 500, "heartbeat_ms": 15000 },
        })
    );
    let peers = conn.client.expect(SECOND).await;
    assert_eq!(peers["topic"], "peers");
    assert_eq!(peers["data"], queries::show_peers_from_handle(&handle));
    let transports = conn.client.expect(SECOND).await;
    assert_eq!(transports["topic"], "transports");
    assert_eq!(
        transports["data"],
        queries::show_transports_from_handle(&handle)
    );
    // The stream stays open although the client closed its sending side.
    assert_eq!(conn.client.next(Duration::from_secs(5)).await, None);
    assert!(!conn.task.is_finished());
}

#[tokio::test(start_paused = true)]
async fn a_refused_subscribe_is_one_error_line_and_the_connection_closes() {
    let (_node, handle) = test_node();
    let (control_tx, _control_rx) = mpsc::channel(1);
    let subscribers = Subscribers::new(MAX_SUBSCRIBERS);
    let request = json!({ "command": "subscribe", "params": { "topics": ["nope"] } });
    let mut conn = connect(request, &handle, &control_tx, &subscribers).await;

    let reply = conn.client.expect(SECOND).await;
    assert_eq!(reply["status"], "error");
    assert!(
        reply["message"]
            .as_str()
            .unwrap()
            .starts_with("unknown topic: nope"),
        "reply: {reply}"
    );
    assert!(conn.client.closes(SECOND).await);
}

#[tokio::test(start_paused = true)]
async fn a_subscribe_past_the_cap_is_refused_and_one_shot_commands_are_still_answered() {
    let (_node, handle) = test_node();
    let (control_tx, _control_rx) = mpsc::channel(1);
    let subscribers = Subscribers::new(1);
    let subscribe = json!({ "command": "subscribe", "params": { "topics": ["status"] } });

    let mut first = connect(subscribe.clone(), &handle, &control_tx, &subscribers).await;
    assert_eq!(first.client.expect(SECOND).await["status"], "ok");

    let mut second = connect(subscribe.clone(), &handle, &control_tx, &subscribers).await;
    assert_eq!(
        second.client.expect(SECOND).await,
        json!({ "status": "error", "message": "too many subscribers (at most 1)" })
    );
    assert!(second.client.closes(SECOND).await);

    // A query is one response line and the connection closes, as before.
    let query = json!({ "command": "show_peers" });
    let mut third = connect(query, &handle, &control_tx, &subscribers).await;
    assert_eq!(
        third.client.expect(SECOND).await,
        json!({ "status": "ok", "data": queries::show_peers_from_handle(&handle) })
    );
    assert!(third.client.closes(SECOND).await);

    // The first stream's slot is free once it ends.
    first.task.abort();
    let _ = first.task.await;
    let mut fourth = connect(subscribe, &handle, &control_tx, &subscribers).await;
    assert_eq!(fourth.client.expect(SECOND).await["status"], "ok");
}

#[tokio::test(start_paused = true)]
async fn the_rx_loop_ending_ends_every_stream_and_refuses_new_ones() {
    let (_node, handle) = test_node();
    let (control_tx, control_rx) = mpsc::channel(1);
    let subscribers = Subscribers::new(MAX_SUBSCRIBERS);
    let subscribe = json!({ "command": "subscribe", "params": { "topics": ["peers"] } });
    let mut conn = connect(subscribe.clone(), &handle, &control_tx, &subscribers).await;
    assert_eq!(conn.client.expect(SECOND).await["status"], "ok");
    assert_eq!(conn.client.expect(SECOND).await["event"], "update");

    // The rx loop owns the receiver; it is dropped when the loop returns.
    drop(control_rx);
    assert_eq!(
        conn.client.expect(SECOND).await,
        json!({ "event": "end", "seq": 2, "reason": "node shutting down" })
    );
    assert!(conn.client.closes(SECOND).await);
    tokio::time::timeout(SECOND, conn.task)
        .await
        .expect("the connection task did not end")
        .unwrap();

    let mut late = connect(subscribe, &handle, &control_tx, &subscribers).await;
    assert_eq!(
        late.client.expect(SECOND).await,
        json!({ "status": "error", "message": "node shutting down" })
    );
    assert!(late.client.closes(SECOND).await);
}
