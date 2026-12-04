//! Tests for `fipsctl subscribe`: the request it builds and how it prints
//! the stream it reads.

use super::{print_events, subscribe_request};
use serde_json::{Value, json};

/// The `subscribe` request for `topics` and the given options, as JSON.
fn request(topics: &[&str], interval: Option<u64>, heartbeat: Option<u64>) -> Value {
    let topics: Vec<String> = topics.iter().map(|t| t.to_string()).collect();
    let line = subscribe_request(&topics, interval, heartbeat);
    assert!(line.ends_with('\n'));
    serde_json::from_str(line.trim_end()).unwrap()
}

#[test]
fn plain_topics_are_names_and_options_are_sent_only_when_given() {
    assert_eq!(
        request(&["status", "peers"], None, None),
        json!({ "command": "subscribe", "params": { "topics": ["status", "peers"] } })
    );
    assert_eq!(
        request(&["links"], Some(500), Some(30_000)),
        json!({
            "command": "subscribe",
            "params": { "topics": ["links"], "interval_ms": 500, "heartbeat_ms": 30_000 },
        })
    );
}

#[test]
fn a_topic_with_a_colon_selects_its_fields() {
    assert_eq!(
        request(
            &["status:state,peer_count", "peers:peers[].npub"],
            None,
            None
        )["params"]["topics"],
        json!([
            { "topic": "status", "fields": ["state", "peer_count"] },
            { "topic": "peers", "fields": ["peers[].npub"] },
        ])
    );
}

/// What `print_events` prints for `stream`, and what it returns.
fn printed(stream: &str, raw: bool) -> (String, Result<(), String>) {
    let mut out = Vec::new();
    let result = print_events(stream.as_bytes(), raw, &mut out);
    (String::from_utf8(out).unwrap(), result)
}

#[test]
fn events_print_one_per_line_raw_until_the_end_event() {
    let stream = concat!(
        r#"{"status":"ok","data":{"topics":["status"]}}"#,
        "\n",
        r#"{"event":"update","seq":1,"topic":"status","data":{"state":"running"}}"#,
        "\n",
        r#"{"event":"heartbeat","seq":2}"#,
        "\n",
        r#"{"event":"end","seq":3,"reason":"node shutting down"}"#,
        "\n",
        r#"{"event":"never","seq":4}"#,
        "\n",
    );
    let (out, result) = printed(stream, true);
    assert_eq!(result, Ok(()));
    let lines: Vec<Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["topic"], "status");
    assert_eq!(lines[2]["event"], "end");
}

#[test]
fn pretty_events_are_indented_json() {
    let stream = "{\"status\":\"ok\",\"data\":{}}\n{\"event\":\"end\",\"seq\":1}\n";
    let (out, result) = printed(stream, false);
    assert_eq!(result, Ok(()));
    assert_eq!(out, "{\n  \"event\": \"end\",\n  \"seq\": 1\n}\n");
}

#[test]
fn a_refusal_or_a_stream_closed_without_end_is_an_error() {
    let (out, result) = printed(
        "{\"status\":\"error\",\"message\":\"unknown topic: nope\"}\n",
        true,
    );
    assert_eq!(out, "");
    assert_eq!(result, Err("unknown topic: nope".to_string()));

    let (out, result) = printed(
        "{\"status\":\"ok\",\"data\":{}}\n{\"event\":\"heartbeat\",\"seq\":1}\n",
        true,
    );
    assert_eq!(out.lines().count(), 1);
    assert_eq!(result, Err("the daemon closed the stream".to_string()));
}
