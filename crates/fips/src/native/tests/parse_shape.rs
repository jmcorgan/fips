//! The native API's request shapes, through the line reader and [`parse`]
//! as the socket runs them: a command's `params` must be an object holding
//! only the members its command names, each once. Positional params,
//! repeated members, unknown members and a top-level array are refused
//! rather than read as the object a client might have meant.

use super::*;

/// Read `text` as a request line and parse it, as the socket does.
fn parse_line(text: &str) -> Result<Command, String> {
    let request: Request = serde_json::from_str(text).map_err(|e| e.to_string())?;
    parse(&request).map_err(|e| e.to_string())
}

/// Assert `text` is refused, and say what the refusal was.
fn assert_refused(text: &str, why: &str) {
    match parse_line(text) {
        Ok(command) => panic!("{why}: accepted as {command:?}"),
        Err(error) => eprintln!("parse-shape refused {text}: {error}"),
    }
}

#[test]
fn a_connect_sent_as_a_top_level_array_is_refused() {
    assert_refused(
        r#"["connect", {"peer": "npub1abc", "remote_port": 4242}]"#,
        "an array of a command and its params",
    );
}

#[test]
fn positional_params_are_refused() {
    assert_refused(
        r#"{"command": "connect", "params": ["npub1abc", 7000, 5000]}"#,
        "connect params as an array",
    );
    assert_refused(
        r#"{"command": "listen", "params": [5000]}"#,
        "listen params as an array",
    );
    assert_refused(
        r#"{"command": "stats", "params": [1]}"#,
        "stats params as an array",
    );
}

#[test]
fn a_repeated_params_member_is_refused() {
    assert_refused(
        r#"{"command": "connect", "params": {"peer": "npub1abc", "remote_port": 7000, "remote_port": 8000}}"#,
        "remote_port given twice",
    );
}

#[test]
fn an_unknown_params_member_is_refused_for_every_command() {
    for text in [
        r#"{"command": "connect", "params": {"peer": "npub1abc", "remote_port": 4242, "bogus": 1}}"#,
        r#"{"command": "listen", "params": {"local_port": 4242, "bogus": 1}}"#,
        r#"{"command": "stats", "params": {"flow_id": 1, "bogus": 1}}"#,
        r#"{"command": "arrive", "params": {"peer": "npub1abc", "src_port": 5000, "dst_port": 4242, "data": "00", "bogus": 1}}"#,
        r#"{"command": "inject", "params": {"flow_id": 1, "data": "00", "bogus": 1}}"#,
    ] {
        assert_refused(text, "an unknown params member");
    }
}

#[test]
fn the_documented_shapes_still_parse() {
    assert_eq!(
        parse_line(
            r#"{"command": "connect", "params": {"peer": "npub1abc", "remote_port": 4242, "local_port": 5000}}"#
        ),
        Ok(Command::Connect(Connect {
            peer: "npub1abc".to_string(),
            remote: 4242,
            local: Some(5000),
        }))
    );
    assert_eq!(
        parse_line(r#"{"command": "listen", "params": {}}"#),
        Ok(Command::Listen(Listen { local: None }))
    );
    assert_eq!(
        parse_line(r#"{"command": "stats", "params": {"flow_id": 9}}"#),
        Ok(Command::Stats(9))
    );
}
