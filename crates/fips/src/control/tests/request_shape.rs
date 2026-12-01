//! The shape a request line must have on every local socket that reads a
//! [`Request`]: one JSON object with unique keys, whose `params`, when
//! present, is a JSON object with unique keys at every depth. Anything else
//! is refused before it reaches a dispatcher, rather than read as the
//! object a client might have meant.

use super::*;

/// Read `text` as a request line, as the sockets do.
fn read(text: &str) -> Result<Request, String> {
    serde_json::from_str::<Request>(text).map_err(|e| e.to_string())
}

/// Assert `text` is refused, and say what the refusal was.
fn assert_refused(text: &str, why: &str) {
    match read(text) {
        Ok(request) => panic!(
            "{why}: accepted as command {:?} with params {:?}",
            request.command, request.params
        ),
        Err(error) => eprintln!("request-shape refused {text}: {error}"),
    }
}

#[test]
fn a_request_that_is_a_top_level_array_is_refused() {
    assert_refused(r#"["show_status"]"#, "an array naming a command");
    assert_refused(
        r#"["connect", {"npub": "npub1abc", "address": "1.2.3.4:2121"}]"#,
        "an array of a command and its params",
    );
}

#[test]
fn a_request_whose_params_repeat_a_member_is_refused() {
    assert_refused(
        r#"{"command": "disconnect", "params": {"npub": "npub1a", "npub": "npub1b"}}"#,
        "a params member given twice",
    );
}

#[test]
fn a_request_whose_params_repeat_a_member_below_the_top_of_params_is_refused() {
    assert_refused(
        r#"{"command": "path_pin", "params": {"npub": "npub1a", "pin": {"addr": "a", "addr": "b"}}}"#,
        "a member given twice inside an object in params",
    );
    assert_refused(
        r#"{"command": "path_pin", "params": {"list": [{"x": 1, "x": 2}]}}"#,
        "a member given twice inside an array in params",
    );
}

#[test]
fn a_request_whose_params_are_not_an_object_is_refused() {
    assert_refused(
        r#"{"command": "disconnect", "params": ["npub1a"]}"#,
        "params as an array",
    );
    assert_refused(
        r#"{"command": "disconnect", "params": "npub1a"}"#,
        "params as a string",
    );
    assert_refused(
        r#"{"command": "disconnect", "params": 7}"#,
        "params as a number",
    );
}

#[test]
fn a_request_that_repeats_its_command_or_params_is_refused() {
    assert_refused(
        r#"{"command": "show_status", "command": "show_peers"}"#,
        "the command given twice",
    );
    assert_refused(
        r#"{"command": "disconnect", "params": {"npub": "a"}, "params": {"npub": "b"}}"#,
        "params given twice",
    );
}

#[test]
fn a_request_with_no_command_or_a_command_that_is_not_a_string_is_refused() {
    assert_refused(r#"{"params": {}}"#, "no command");
    assert_refused(r#"{"command": 7}"#, "a numeric command");
    assert_refused(r#""show_status""#, "a bare string");
}

#[test]
fn the_documented_request_shapes_are_read_as_before() {
    let plain = read(r#"{"command": "show_status"}"#).unwrap();
    assert_eq!(plain.command, "show_status");
    assert!(plain.params.is_none());

    let null = read(r#"{"command": "show_status", "params": null}"#).unwrap();
    assert!(null.params.is_none(), "null params read as none");

    let text = r#"{"command": "connect", "params": {"npub": "npub1abc", "address": "1.2.3.4:2121", "transport": "udp", "nested": {"list": [1, -2, 3.5, true, null, "x", {"k": "v"}]}}}"#;
    let request = read(text).unwrap();
    assert_eq!(request.command, "connect");
    let want: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(request.params.as_ref(), Some(&want["params"]));

    // Members a request does not use are still ignored at the top level, as
    // the control socket always has.
    let extra = read(r#"{"command": "show_peers", "extra": [1, 1], "params": {}}"#).unwrap();
    assert_eq!(extra.command, "show_peers");
    assert_eq!(extra.params, Some(serde_json::json!({})));
}

#[test]
fn every_request_the_in_tree_clients_build_is_read_as_built() {
    // `fipsctl`, `fipstop` and the native client library all build their
    // lines as `{"command": ..., "params": ...}` from `serde_json::json!`
    // objects, or as a bare `{"command": ...}`.
    for params in [
        serde_json::json!({"npub": "npub1abc"}),
        serde_json::json!({"npub": "npub1abc", "address": "1.2.3.4:2121", "transport": "udp"}),
        serde_json::json!({"metric": "rtt", "window": "1h", "granularity": "1m", "peer": "npub1abc"}),
        serde_json::json!({"peer": "npub1abc", "remote_port": 4242, "local_port": 0}),
        serde_json::json!({"local_port": 0}),
        serde_json::json!({"probe_id": 3}),
    ] {
        let line =
            serde_json::to_string(&serde_json::json!({"command": "c", "params": params})).unwrap();
        let request = read(&line).unwrap();
        assert_eq!(request.params, Some(params));
    }
    assert!(
        read("{\"command\":\"show_status\"}")
            .unwrap()
            .params
            .is_none()
    );
}
