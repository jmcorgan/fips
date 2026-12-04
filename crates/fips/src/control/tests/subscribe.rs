//! Tests for the `subscribe` stream: its parameters and field selections,
//! what it sends and when, what counts as a change, a client that stops
//! reading, the end at shutdown, and the request as the node's control
//! socket serves it.
//!
//! The stream tests drive `stream` with a render function over values the
//! test sets and a publish signal the test sends, on a paused clock, over
//! in-memory streams. The socket tests drive the node's `handle_connection`
//! with a default test node's read handle. A change in a real node's state
//! reaching a subscriber after the node publishes it is tested in
//! `crates/fips/src/node/tests/control.rs`.

use super::*;
use crate::control::queries;
use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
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
    /// The node's side of the publish signal.
    publisher: watch::Sender<u64>,
    /// How many topics have been rendered.
    renders: Arc<AtomicUsize>,
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<End>,
}

/// Start `stream` for `params` over a pipe of `capacity` bytes, rendering each
/// topic as the value set for it (initially `0`).
fn start(params: Value, capacity: usize) -> Running {
    let subscription = subscription(params);
    let values: Values = Arc::new(Mutex::new(
        subscription
            .topics
            .iter()
            .map(|t| (t.name(), json!(0)))
            .collect(),
    ));
    let (client, mut server) = duplex(capacity);
    let (shutdown, closed) = oneshot::channel::<()>();
    let (publisher, published) = watch::channel(0u64);
    let renders = Arc::new(AtomicUsize::new(0));
    let (rendered, counted) = (values.clone(), renders.clone());
    let task = tokio::spawn(async move {
        let render = move |topic: &'static str| {
            counted.fetch_add(1, Ordering::SeqCst);
            rendered.lock().unwrap()[topic].clone()
        };
        let closed = async move {
            let _ = closed.await;
        };
        stream(&mut server, &subscription, render, vec![published], closed).await
    });
    Running {
        client: Client {
            lines: BufReader::new(client),
        },
        values,
        publisher,
        renders,
        shutdown: Some(shutdown),
        task,
    }
}

impl Running {
    /// Set the value `topic` renders as, without publishing it.
    fn set(&self, topic: &'static str, value: Value) {
        self.values.lock().unwrap().insert(topic, value);
    }

    /// Publish, as the node's tick does once it has published its snapshots.
    fn publish(&self) {
        self.publisher.send_modify(|generation| *generation += 1);
    }

    /// Set the value `topic` renders as, and publish it.
    fn change(&self, topic: &'static str, value: Value) {
        self.set(topic, value);
        self.publish();
    }

    /// How many topics have been rendered so far.
    fn renders(&self) -> usize {
        self.renders.load(Ordering::SeqCst)
    }
}

const SECOND: Duration = Duration::from_secs(1);

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

#[test]
fn subscribe_params_default_to_the_tick_and_a_fifteen_second_heartbeat() {
    let parsed = subscription(json!({ "topics": ["peers", "status"] }));
    let names: Vec<&str> = parsed.topics.iter().map(Selection::name).collect();
    assert_eq!(names, vec!["peers", "status"]);
    assert!(parsed.topics.iter().all(|t| t.fields.is_none()));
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
    assert_eq!(refusal(json!({ "topics": [] })), NOT_A_TOPIC);
    assert_eq!(refusal(json!({ "topics": "peers" })), NOT_A_TOPIC);
    assert_eq!(refusal(json!({ "topics": [1] })), NOT_A_TOPIC);
    assert_eq!(
        refusal(json!({ "topics": [{ "fields": ["state"] }] })),
        NOT_A_TOPIC
    );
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
    assert_eq!(
        refusal(json!({ "topics": ["peers", { "topic": "peers", "fields": ["peers"] }] })),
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

#[test]
fn a_field_selection_names_top_level_keys_or_keys_of_a_list_and_is_granted_as_named() {
    let parsed = subscription(json!({ "topics": [
        "links",
        { "topic": "status", "fields": ["state", "peer_count"] },
        { "topic": "peers", "fields": ["peers[].npub", "peers[].connectivity"] },
        { "topic": "tree", "fields": null },
    ] }));
    assert_eq!(
        parsed.granted()["topics"],
        json!([
            "links",
            { "topic": "status", "fields": ["state", "peer_count"] },
            { "topic": "peers", "fields": ["peers[].npub", "peers[].connectivity"] },
            "tree",
        ])
    );
}

#[test]
fn a_field_the_topic_does_not_have_is_refused_before_the_stream_starts() {
    let selecting = |topic: &str, fields: Value| {
        refusal(json!({ "topics": [{ "topic": topic, "fields": fields }] }))
    };
    let unknown = selecting("status", json!(["state", "nope"]));
    assert!(
        unknown.starts_with("unknown field for status: nope (fields: version, npub, "),
        "{unknown}"
    );
    let unknown = selecting("peers", json!(["nope[].npub"]));
    assert_eq!(
        unknown,
        "unknown field for peers: nope[].npub (fields: peers, peers[].<key>)"
    );
    // Only a list of objects takes `[]`, and only one level deep.
    assert!(selecting("status", json!(["sparklines[].x"])).starts_with("unknown field"));
    assert!(selecting("peers", json!(["peers[].mmp.srtt_ms"])).starts_with("unknown field"));
    assert!(selecting("peers", json!(["peers[]."])).starts_with("unknown field"));
    assert!(selecting("peers", json!(["peers.npub"])).starts_with("unknown field"));

    let not_fields = "'fields' of status must be a non-empty array of field names";
    assert_eq!(selecting("status", json!([])), not_fields);
    assert_eq!(selecting("status", json!("state")), not_fields);
    assert_eq!(selecting("status", json!([1])), not_fields);
    assert_eq!(
        selecting("status", json!(["state", "state"])),
        "field named twice for status: state"
    );
}

/// A stream waits on a change in the cells its topics read, and on every
/// publish once it selected a field that is, holds or lies within a volatile
/// one.
#[test]
fn a_stream_waits_on_its_topics_cells_or_on_every_publish_for_a_volatile_field() {
    use crate::control::signal::{Cell, Publisher};

    let publisher = Publisher::new();
    let published = publisher.subscribe();
    // Which of a subscription's signals see a publish that changed `cells`.
    let woken = |topics: Value, cells: &[Cell]| -> usize {
        let mut wake = subscription(json!({ "topics": topics })).wake(&published);
        for signal in &mut wake {
            signal.borrow_and_update();
        }
        publisher.publish(cells.iter().copied());
        wake.iter().filter(|s| s.has_changed().unwrap()).count()
    };

    let plain = json!(["peers", "links", "status"]);
    assert_eq!(woken(plain.clone(), &[]), 0);
    assert_eq!(woken(plain.clone(), &[Cell::Routing, Cell::Native]), 0);
    assert_eq!(woken(plain.clone(), &[Cell::Entities]), 1);
    assert_eq!(woken(plain, &[Cell::Entities, Cell::Stats]), 2);

    for steady in [
        json!([{ "topic": "status", "fields": ["state", "peer_count"] }]),
        json!([{ "topic": "peers", "fields": ["peers[].npub"] }]),
    ] {
        assert_eq!(woken(steady.clone(), &[]), 0, "{steady}");
        assert_eq!(
            woken(steady.clone(), &[Cell::Stats, Cell::Entities]),
            1,
            "{steady}"
        );
    }
    for volatile in [
        json!([{ "topic": "status", "fields": ["uptime_secs"] }]),
        json!([{ "topic": "metrics", "fields": ["forwarding"] }]),
        json!(["links", { "topic": "peers", "fields": ["peers[].stats"] }]),
        json!([{ "topic": "peers", "fields": ["peers[].mmp"] }]),
        json!([{ "topic": "peers", "fields": ["peers"] }]),
    ] {
        assert_eq!(woken(volatile.clone(), &[]), 1, "{volatile}");
    }
}

/// Every topic is a query the read handle answers, so none falls through to
/// the rx loop or renders as `null`.
#[test]
fn every_topic_is_a_query_answered_off_the_loop() {
    let node = crate::node::Node::new(crate::config::Config::new()).unwrap();
    let handle = node.control_read_handle();
    for topic in TOPICS.iter().map(|topic| topic.name) {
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

/// Each topic's keys are the top-level keys its query answers, its lists are
/// lists there, and each volatile path starts at one of its keys, so a field
/// selection is checked against what the query sends.
#[test]
fn every_topic_names_the_keys_its_query_answers() {
    let node = crate::node::Node::new(crate::config::Config::new()).unwrap();
    let handle = node.control_read_handle();
    for topic in TOPICS {
        let data = render(&handle, topic.name);
        let answered: BTreeSet<&str> = data
            .as_object()
            .unwrap_or_else(|| panic!("{} is not an object", topic.name))
            .keys()
            .map(String::as_str)
            .collect();
        let named: BTreeSet<&str> = topic.keys.iter().copied().collect();
        assert_eq!(named, answered, "{}", topic.name);
        assert_eq!(
            named.len(),
            topic.keys.len(),
            "{} names a key twice",
            topic.name
        );
        for list in topic.lists {
            assert!(
                data[*list].is_array(),
                "{}.{list} is not a list",
                topic.name
            );
        }
        for path in topic.volatile {
            let head = path.split(['.', '[']).next().unwrap();
            assert!(named.contains(head), "{}: volatile {path}", topic.name);
            if path.contains("[]") {
                assert!(
                    topic.lists.contains(&head),
                    "{}: volatile {path}",
                    topic.name
                );
            }
        }
    }
}

#[test]
fn a_volatile_path_is_removed_at_any_depth_and_a_missing_one_removes_nothing() {
    let mut data = json!({
        "uptime_secs": 1,
        "peers": [
            { "npub": "a", "stats": { "bytes": 1 }, "mmp": { "mode": "full", "srtt_ms": 3 },
              "paths": [{ "state": "live", "last_rtt_ms": 4 }] },
            { "npub": "b" },
        ],
    });
    for path in [
        "uptime_secs",
        "peers[].stats",
        "peers[].mmp.srtt_ms",
        "peers[].paths[].last_rtt_ms",
        "peers[].absent.deeper",
        "absent",
    ] {
        strip(&mut data, path);
    }
    assert_eq!(
        data,
        json!({ "peers": [
            { "npub": "a", "mmp": { "mode": "full" }, "paths": [{ "state": "live" }] },
            { "npub": "b" },
        ] })
    );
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

    // Fourteen publishes, none of them a change.
    for _ in 0..14 {
        run.publish();
        assert_eq!(run.client.next(SECOND).await, None);
    }
    assert_eq!(
        run.client.expect(SECOND * 2).await,
        json!({ "event": "heartbeat", "seq": 2 })
    );
    assert_eq!(sent.elapsed(), Duration::from_secs(15));
    // The publishes were rendered, each or with the next, and compared equal.
    assert!(run.renders() >= 14, "renders: {}", run.renders());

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

    run.change("links", json!({ "links": ["new"] }));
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
        run.change("peers", json!(n));
        tokio::time::sleep(SECOND).await;
    }
    assert_eq!(
        run.client.expect(Duration::from_secs(5)).await,
        json!({ "event": "update", "seq": 2, "topic": "peers", "data": 3 })
    );
    assert_eq!(run.client.next(Duration::from_secs(30)).await, None);
}

/// A publish after a quiet spell is rendered at once; one that follows an
/// update is held until the interval since that update has passed.
#[tokio::test(start_paused = true)]
async fn an_update_follows_a_publish_at_once_and_no_sooner_than_the_interval() {
    let mut run = start(
        json!({ "topics": ["peers"], "interval_ms": 5000, "heartbeat_ms": 60_000 }),
        64 * 1024,
    );
    run.client.expect(SECOND).await;
    tokio::time::sleep(Duration::from_secs(6)).await;

    let published = tokio::time::Instant::now();
    run.change("peers", json!(1));
    assert_eq!(
        run.client.expect(Duration::from_millis(10)).await["data"],
        1
    );
    assert_eq!(published.elapsed(), Duration::ZERO);

    run.change("peers", json!(2));
    assert_eq!(run.client.next(Duration::from_millis(4_990)).await, None);
    assert_eq!(
        run.client.expect(Duration::from_millis(20)).await["data"],
        2
    );
    assert_eq!(published.elapsed(), Duration::from_secs(5));
}

/// The stream renders once at the start and then only after a publish: no
/// timer of its own renders the topics.
#[tokio::test(start_paused = true)]
async fn with_nothing_published_the_stream_renders_nothing() {
    let mut run = start(
        json!({ "topics": ["peers", "links"], "heartbeat_ms": 300_000 }),
        64 * 1024,
    );
    run.client.expect(SECOND).await;
    run.client.expect(SECOND).await;
    assert_eq!(run.renders(), 2);

    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(run.renders(), 2);

    run.publish();
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(run.renders(), 4);
}

/// A change only in a volatile field sends nothing, and the heartbeat still
/// shows the stream alive; the next update carries the volatile field as it
/// is by then.
#[tokio::test(start_paused = true)]
async fn a_change_only_in_volatile_fields_sends_nothing_until_the_heartbeat() {
    let mut run = start(json!({ "topics": ["status"] }), 64 * 1024);
    run.set("status", json!({ "state": "running", "uptime_secs": 0 }));
    run.client.expect(SECOND).await;

    for uptime in 1..=14 {
        run.change(
            "status",
            json!({ "state": "running", "uptime_secs": uptime }),
        );
        assert_eq!(run.client.next(SECOND).await, None);
    }
    assert_eq!(run.client.expect(SECOND * 2).await["event"], "heartbeat");

    run.change("status", json!({ "state": "stopping", "uptime_secs": 15 }));
    assert_eq!(
        run.client.expect(SECOND).await,
        json!({
            "event": "update", "seq": 3, "topic": "status",
            "data": { "state": "stopping", "uptime_secs": 15 },
        })
    );
}

/// With fields selected, an update carries only them, a change elsewhere
/// sends nothing, and a change in a selected volatile field is sent.
#[tokio::test(start_paused = true)]
async fn selected_fields_are_all_an_update_carries_and_all_that_is_compared() {
    let mut run = start(
        json!({ "topics": [{ "topic": "status", "fields": ["state", "uptime_secs"] }] }),
        64 * 1024,
    );
    run.set(
        "status",
        json!({ "state": "running", "uptime_secs": 0, "peer_count": 1 }),
    );
    assert_eq!(
        run.client.expect(SECOND).await["data"],
        json!({ "state": "running", "uptime_secs": 0 })
    );

    run.change(
        "status",
        json!({ "state": "running", "uptime_secs": 0, "peer_count": 2 }),
    );
    assert_eq!(run.client.next(SECOND * 2).await, None);

    run.change(
        "status",
        json!({ "state": "running", "uptime_secs": 5, "peer_count": 2 }),
    );
    assert_eq!(
        run.client.expect(SECOND).await["data"],
        json!({ "state": "running", "uptime_secs": 5 })
    );
}

/// `list[].key` keeps only the named keys of each row, and only they are
/// compared.
#[tokio::test(start_paused = true)]
async fn list_fields_keep_only_the_named_keys_of_each_row() {
    let mut run = start(
        json!({ "topics": [{
            "topic": "peers", "fields": ["peers[].node_addr", "peers[].connectivity"],
        }] }),
        64 * 1024,
    );
    let peers = |seen: u64, second: &str| {
        json!({ "peers": [
            { "node_addr": "a", "connectivity": "connected", "last_seen_ms": seen },
            { "node_addr": "b", "connectivity": second, "stats": { "bytes": seen } },
        ] })
    };
    run.set("peers", peers(1, "connecting"));
    assert_eq!(
        run.client.expect(SECOND).await["data"],
        json!({ "peers": [
            { "node_addr": "a", "connectivity": "connected" },
            { "node_addr": "b", "connectivity": "connecting" },
        ] })
    );

    run.change("peers", peers(2, "connecting"));
    assert_eq!(run.client.next(SECOND * 2).await, None);

    run.change("peers", peers(3, "connected"));
    assert_eq!(
        run.client.expect(SECOND).await["data"]["peers"][1],
        json!({ "node_addr": "b", "connectivity": "connected" })
    );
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
        reading.change("peers", json!(n));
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
    reading.change("peers", json!("after"));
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
async fn a_selection_is_granted_as_named_and_streams_those_fields_of_the_query() {
    let (_node, handle) = test_node();
    let (control_tx, _control_rx) = mpsc::channel(1);
    let subscribers = Subscribers::new(MAX_SUBSCRIBERS);
    let topics = json!([{ "topic": "status", "fields": ["state", "peer_count"] }]);
    let request = json!({ "command": "subscribe", "params": { "topics": topics } });
    let mut conn = connect(request, &handle, &control_tx, &subscribers).await;

    assert_eq!(conn.client.expect(SECOND).await["data"]["topics"], topics);
    let status = queries::show_status_from_handle(&handle);
    assert_eq!(
        conn.client.expect(SECOND).await["data"],
        json!({ "state": status["state"], "peer_count": status["peer_count"] })
    );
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
