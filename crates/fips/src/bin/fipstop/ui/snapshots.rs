//! Render snapshots for the `ui::draw_*` functions the TUI overhaul touches.
//!
//! Each test renders a draw function into a fixed-size `TestBackend` from a
//! canned `show_*` payload (the inner `data` object the control client hands
//! `App`) and asserts on the resulting text grid plus, for colour-bearing
//! items, per-cell style. These double as regression tests; when a render
//! item lands, its snapshot asserts the new structure here.

#![cfg(test)]

use serde_json::json;

use super::testkit::{self, app_with};
use crate::app::Tab;

/// Baseline harness check: the Bloom tab renders its three pane titles and
/// the peer-filter rows from canned data.
#[test]
fn bloom_panes_render() {
    let data = json!({
        "is_leaf_only": false,
        "leaf_dependent_count": 3,
        "own_node_addr": "1b4788b7ab7a436a611fc59fb1e34c6e",
        "sequence": 42,
        "peer_filters": [
            {
                "display_name": "alice",
                "filter_sequence": 50677047u64,
                "has_filter": true,
                "fill_ratio": 0.139,
                "estimated_count": 1182.0
            },
            {
                "display_name": "bob",
                "filter_sequence": 7u64,
                "has_filter": false
            }
        ],
        "stats": {
            "received": 1, "accepted": 1, "decode_error": 0, "invalid": 0,
            "non_v1": 0, "unknown_peer": 0, "stale": 0,
            "sent": 5, "debounce_suppressed": 0, "send_failed": 0
        }
    });
    let app = app_with(Tab::Bloom, data);
    let buf = testkit::render(80, 30, |frame, area| {
        super::bloom::draw(frame, &app, area);
    });

    assert!(testkit::contains_row(&buf, "Bloom Filter State"));
    assert!(testkit::contains_row(&buf, "Bloom Announce Stats"));
    assert!(testkit::contains_row(&buf, "Peer Filters (2)"));
    assert!(testkit::contains_row(&buf, "alice"));
    assert!(testkit::contains_row(&buf, "bob"));
}

/// Peer Filters: the right-justified seq field keeps a separator before
/// `fill:` even for a long sequence, and the `fill:`/`est:` labels start at
/// the same column across rows so the numeric columns align.
#[test]
fn bloom_peer_filters_alignment() {
    let data = json!({
        "is_leaf_only": false,
        "leaf_dependent_count": 0,
        "own_node_addr": "1b4788b7ab7a436a611fc59fb1e34c6e",
        "sequence": 0,
        "peer_filters": [
            {
                "display_name": "alice",
                "filter_sequence": 50677047u64,
                "has_filter": true,
                "fill_ratio": 0.139,
                "estimated_count": 1182.0
            },
            {
                "display_name": "bob",
                "filter_sequence": 7u64,
                "has_filter": true,
                "fill_ratio": 0.5,
                "estimated_count": 12.0
            }
        ],
        "stats": {
            "received": 0, "accepted": 0, "decode_error": 0, "invalid": 0,
            "non_v1": 0, "unknown_peer": 0, "stale": 0,
            "sent": 0, "debounce_suppressed": 0, "send_failed": 0
        }
    });
    let app = app_with(Tab::Bloom, data);
    let buf = testkit::render(90, 30, |frame, area| {
        super::bloom::draw(frame, &app, area);
    });

    // Long seq never butts against the fill label.
    assert!(!testkit::contains_row(&buf, "50677047fill"));
    // The fill: label starts at the same column on both peer rows (the
    // rows are ASCII so byte offset equals cell column here).
    let alice_row = testkit::find(&buf, "alice").map(|(_, y)| y).unwrap();
    let bob_row = testkit::find(&buf, "bob").map(|(_, y)| y).unwrap();
    let cols: Vec<usize> = testkit::lines(&buf)
        .iter()
        .enumerate()
        .filter_map(|(y, r)| {
            if y as u16 == alice_row || y as u16 == bob_row {
                r.find("fill:")
            } else {
                None
            }
        })
        .collect();
    assert_eq!(cols.len(), 2, "both peer rows show a fill: label");
    assert_eq!(cols[0], cols[1], "fill: columns align across rows");
}

/// Peer Filters: filter sequences start at a random origin below 2^62, so a
/// real sequence has 18 or 19 digits. A row with such a sequence, one with
/// the `u64` maximum and one with a short sequence all put `fill:` at the
/// same column, with a separator after the longest value.
#[test]
fn bloom_peer_filters_align_with_random_origin_and_maximum_sequences() {
    let peer = |name: &str, seq: u64| {
        json!({
            "display_name": name,
            "filter_sequence": seq,
            "has_filter": true,
            "fill_ratio": 0.139,
            "estimated_count": 1182.0
        })
    };
    let data = json!({
        "is_leaf_only": false,
        "leaf_dependent_count": 0,
        "own_node_addr": "1b4788b7ab7a436a611fc59fb1e34c6e",
        "sequence": 4611686018427375559u64,
        "peer_filters": [
            peer("alice", 4611686018427375559),
            peer("bob", 50677047),
            peer("carol", u64::MAX)
        ],
        "stats": {
            "received": 0, "accepted": 0, "decode_error": 0, "invalid": 0,
            "non_v1": 0, "unknown_peer": 0, "stale": 0,
            "sent": 0, "debounce_suppressed": 0, "send_failed": 0
        }
    });
    let app = app_with(Tab::Bloom, data);
    let buf = testkit::render(100, 30, |frame, area| {
        super::bloom::draw(frame, &app, area);
    });

    assert!(!testkit::contains_row(&buf, &format!("{}fill", u64::MAX)));
    // The rows are ASCII, so a byte offset is a cell column.
    let rows = testkit::lines(&buf);
    let col = |name: &str| {
        let y = testkit::find(&buf, name).map(|(_, y)| y).unwrap() as usize;
        rows[y].find("fill:").unwrap()
    };
    let (alice, bob, carol) = (col("alice"), col("bob"), col("carol"));
    assert_eq!(alice, bob, "a random-origin sequence shifts fill:");
    assert_eq!(carol, bob, "the u64 maximum shifts fill:");
}

/// A `paths` entry as `show_peers` sends it, live and not pinned, with the
/// given transport, address, state and round trip.
fn path_entry(
    id: u64,
    name: &str,
    t_type: &str,
    addr: &str,
    state: &str,
    active: bool,
    rtt: Option<u64>,
) -> serde_json::Value {
    json!({
        "transport_id": id, "transport": name, "transport_type": t_type,
        "addr": addr, "state": state, "active": active,
        "remote_active": active, "role": "normal", "pinned": false,
        "last_rtt_ms": rtt, "min_rtt_ms": rtt,
        "rtt_samples": if rtt.is_some() { 4 } else { 0 },
        "etx": 1.0, "score": rtt.map(|ms| 1.0 + ms as f64 / 100.0),
    })
}

/// The Peers tab rendered from `data` with sorted peer `selected` selected.
fn peers_buf(data: serde_json::Value, selected: Option<usize>) -> ratatui::buffer::Buffer {
    let mut app = app_with(Tab::Peers, data);
    if let Some(i) = selected {
        app.table_states
            .entry(Tab::Peers)
            .or_default()
            .select(Some(i));
    }
    testkit::render(140, 20, |frame, area| {
        super::peers::draw(frame, &mut app, area);
    })
}

/// Peers multi-path: a peer with two paths renders each as a tree-drawn
/// child row carrying the path's own columns (the peer row's Transport,
/// SRTT and LQI go blank), the active path green and a standby dimmed; a
/// single-path peer stays one line with its transport inline. Selection
/// stays on peer rows: each peer's highlight lands on its own row, never on
/// a child row.
#[test]
fn peers_paths_render_as_child_rows() {
    let mut wifi = path_entry(2, "wifi", "udp", "10.0.1.2:2121", "live", false, Some(30));
    wifi["role"] = json!("backup");
    let data = json!({
        "peers": [
            {
                "display_name": "alice", "npub": "npub1alice",
                "is_parent": false, "is_child": false,
                "transport_type": "udp", "transport_addr": "10.0.0.2:2121",
                "mmp": { "srtt_ms": 12.0, "lqi": 1.10 },
                "paths": [
                    path_entry(1, "cable", "udp", "10.0.0.2:2121", "live", true, Some(12)),
                    wifi
                ]
            },
            {
                "display_name": "bob", "npub": "npub1bob",
                "is_parent": false, "is_child": false,
                "transport_type": "udp", "transport_addr": "10.0.2.2:2121",
                "mmp": { "srtt_ms": 7.0, "lqi": 2.07 },
                "paths": [
                    path_entry(1, "cable", "udp", "10.0.2.2:2121", "live", true, Some(7))
                ]
            }
        ]
    });
    let buf = peers_buf(data.clone(), Some(1));

    let y_alice = testkit::find(&buf, "alice").map(|(_, y)| y).unwrap();
    let (_, y_cable) = testkit::find(&buf, "├─ cable").expect("first path row");
    let (_, y_wifi) = testkit::find(&buf, "└─ wifi").expect("last path row");
    let y_bob = testkit::find(&buf, "bob").map(|(_, y)| y).unwrap();
    assert_eq!(y_cable, y_alice + 1, "active path directly under its peer");
    assert_eq!(y_wifi, y_alice + 2, "standby path after the active one");
    assert_eq!(y_bob, y_alice + 3, "next peer follows the last path row");

    let rows = testkit::lines(&buf);
    let cable_row = &rows[y_cable as usize];
    assert!(
        cable_row.contains("active") && cable_row.contains("udp/10.0.0.2:2121"),
        "active path labelled, with its transport: {cable_row}"
    );
    let wifi_row = &rows[y_wifi as usize];
    assert!(
        wifi_row.contains("live,backup") && wifi_row.contains("udp/10.0.1.2:2121"),
        "standby carries its state, role and transport: {wifi_row}"
    );
    assert_eq!(
        testkit::fg_at(&buf, "├─ cable"),
        Some(ratatui::style::Color::Green),
        "active path green"
    );
    assert_eq!(
        testkit::fg_at(&buf, "└─ wifi"),
        Some(ratatui::style::Color::DarkGray),
        "standby path dimmed"
    );

    // alice's own row carries no transport or SRTT: they moved to her paths.
    let alice_row = &rows[y_alice as usize];
    assert!(
        !alice_row.contains("udp/10.0.0.2:2121") && !alice_row.contains("12.0"),
        "multi-path peer row leaves Transport and SRTT to its child rows: {alice_row}"
    );

    // bob has one path: a single line with the transport inline, no children.
    let bob_row = &rows[y_bob as usize];
    assert!(
        bob_row.contains("udp/10.0.2.2:2121") && bob_row.contains("7.0"),
        "single-path peer keeps transport and SRTT on its own row: {bob_row}"
    );
    assert!(
        !testkit::contains_row(&buf, "└─ cable"),
        "single-path peer draws no child row"
    );

    // bob (peer index 1) selected: the highlight sits on bob's row.
    let (_, y_sel) = testkit::find(&buf, "▶ ").expect("selection marker");
    assert_eq!(y_sel, y_bob, "selection lands on bob's row");

    // alice (peer index 0) selected: on alice's row, not on a path row.
    let buf = peers_buf(data, Some(0));
    let (_, y_sel) = testkit::find(&buf, "▶ ").expect("selection marker");
    assert_eq!(y_sel, y_alice, "selection lands on alice's row");
}

/// A peer whose second path has never been acked shows it in `probing`,
/// with no round trip or score, still as a tree row and in yellow, so the
/// operator sees the transport is there and unproven.
#[test]
fn peers_probing_path_renders_unproven() {
    let data = json!({
        "peers": [
            {
                "display_name": "oldpeer", "npub": "npub1old",
                "is_parent": false, "is_child": false,
                "transport_type": "udp", "transport_addr": "10.0.0.2:2121",
                "paths": [
                    path_entry(1, "cable", "udp", "10.0.0.2:2121", "live", true, None),
                    path_entry(2, "wifi", "udp", "10.0.1.2:2121", "probing", false, None)
                ]
            }
        ]
    });
    let buf = peers_buf(data, None);

    let (_, y_wifi) = testkit::find(&buf, "└─ wifi").expect("probing path row");
    let row = &testkit::lines(&buf)[y_wifi as usize];
    assert!(row.contains("probing"), "unproven path labelled: {row}");
    assert!(
        row.contains("udp/10.0.1.2:2121"),
        "its transport shown: {row}"
    );
    assert_eq!(
        testkit::fg_at(&buf, "└─ wifi"),
        Some(ratatui::style::Color::Yellow),
        "probing path yellow"
    );
}

/// Loss is measured on the link, not per path, so a multi-path peer's row
/// keeps it in the Loss column while its per-path columns move to the
/// child rows.
#[test]
fn a_multi_path_peer_row_keeps_its_loss() {
    let data = json!({
        "peers": [
            {
                "display_name": "alice", "npub": "npub1alice",
                "is_parent": false, "is_child": false,
                "transport_type": "udp", "transport_addr": "10.0.0.2:2121",
                "mmp": { "srtt_ms": 12.0, "smoothed_loss": 0.123, "lqi": 1.10 },
                "paths": [
                    path_entry(1, "cable", "udp", "10.0.0.2:2121", "live", true, Some(12)),
                    path_entry(2, "wifi", "udp", "10.0.1.2:2121", "live", false, Some(30))
                ]
            }
        ]
    });
    let buf = peers_buf(data, None);

    let (x_loss, _) = testkit::find(&buf, "Loss").expect("Loss header");
    let (_, y_alice) = testkit::find(&buf, "alice").expect("alice's row");
    assert!(
        testkit::find(&buf, "└─ wifi").is_some(),
        "precondition: alice is drawn as a tree"
    );
    let cell: String = (x_loss..x_loss + 5)
        .filter_map(|x| buf.cell((x, y_alice)).map(|c| c.symbol().to_string()))
        .collect();
    assert_eq!(
        cell, "0.123",
        "the peer row's Loss column shows the link's loss"
    );
}

/// A row from a daemon that sends no `paths` draws as it always has, one
/// line with its transport inline, and the same row with a one-entry
/// `paths` array draws identically. Two renders of a one-peer payload.
#[test]
fn a_peer_row_with_no_paths_renders_as_one_line() {
    let bare = json!({
        "display_name": "carol", "npub": "npub1carol",
        "is_parent": false, "is_child": false, "direction": "outbound",
        "transport_type": "udp", "transport_addr": "10.0.0.2:2121",
        "mmp": { "srtt_ms": 9.0, "smoothed_loss": 0.01, "lqi": 1.20 }
    });
    let mut one = bare.clone();
    one["paths"] = json!([path_entry(
        1,
        "cable",
        "udp",
        "10.0.0.2:2121",
        "live",
        true,
        Some(9)
    )]);

    let row_of = |peer: serde_json::Value| {
        let buf = peers_buf(json!({ "peers": [peer] }), None);
        assert!(
            !testkit::contains_row(&buf, "├─ ") && !testkit::contains_row(&buf, "└─ "),
            "no child rows (the table's own border has └ and ─, but no space)"
        );
        let (_, y) = testkit::find(&buf, "carol").expect("carol's row");
        testkit::lines(&buf)[y as usize].clone()
    };
    let without = row_of(bare);
    assert!(
        without.contains("udp/10.0.0.2:2121") && without.contains("9.0"),
        "transport inline with no paths key: {without}"
    );
    let with = row_of(one);
    assert_eq!(without, with, "the two rows' text equal");
}

/// A one-path peer's Transport cell is its path's transport and address,
/// not the row's `transport_type`, which names the link's original
/// transport.
#[test]
fn a_one_path_peer_draws_its_transport_from_its_path() {
    let data = json!({
        "peers": [
            {
                "display_name": "dave", "npub": "npub1dave",
                "is_parent": false, "is_child": false,
                "transport_type": "udp", "transport_addr": "10.0.3.2:443",
                "paths": [
                    path_entry(2, "tunnel", "tcp", "10.0.3.2:443", "live", true, Some(20))
                ]
            }
        ]
    });
    let buf = peers_buf(data, None);
    let (_, y) = testkit::find(&buf, "dave").expect("dave's row");
    let row = &testkit::lines(&buf)[y as usize];
    assert!(
        row.contains("tcp/10.0.3.2:443") && !row.contains("udp/"),
        "the path's transport: {row}"
    );
}

/// Peers group-sort: the comparator orders parent before STP children
/// before other peers, regardless of LQI, while preserving within-group
/// LQI order.
#[test]
fn peers_group_sort_order() {
    // Deliberately list out-of-order: an "other" peer with the best LQI
    // first, then the parent, then a child. The group sort must reorder.
    let data = json!({
        "peers": [
            { "display_name": "zeta_other", "npub": "npub1other", "is_parent": false, "is_child": false, "mmp": { "lqi": 1.0 } },
            { "display_name": "papa_parent", "npub": "npub1parent", "is_parent": true, "is_child": false, "mmp": { "lqi": 9.0 } },
            { "display_name": "kidd_child", "npub": "npub1child", "is_parent": false, "is_child": true, "mmp": { "lqi": 5.0 } }
        ]
    });
    let mut app = app_with(Tab::Peers, data);
    let buf = testkit::render(120, 20, |frame, area| {
        super::peers::draw(frame, &mut app, area);
    });

    let y_parent = testkit::find(&buf, "papa_parent").map(|(_, y)| y).unwrap();
    let y_child = testkit::find(&buf, "kidd_child").map(|(_, y)| y).unwrap();
    let y_other = testkit::find(&buf, "zeta_other").map(|(_, y)| y).unwrap();
    assert!(y_parent < y_child, "parent renders above child");
    assert!(y_child < y_other, "child renders above other");
}

/// Peers grouped view: styled group labels precede each non-empty group, the
/// groups are ordered parent -> children -> other, and a selected peer's row
/// is highlighted (the cursor never sits on a label or blank row).
#[test]
fn peers_grouped_view_labels_and_cursor() {
    use ratatui::widgets::TableState;
    let data = json!({
        "peers": [
            { "display_name": "zeta_other", "npub": "npub1o", "is_parent": false, "is_child": false, "mmp": { "lqi": 1.0 } },
            { "display_name": "papa_parent", "npub": "npub1p", "is_parent": true, "is_child": false, "mmp": { "lqi": 9.0 } },
            { "display_name": "kidd_child", "npub": "npub1c", "is_parent": false, "is_child": true, "mmp": { "lqi": 5.0 } }
        ]
    });
    let mut app = app_with(Tab::Peers, data);
    // Select peer index 0 (papa, the parent — first in grouped order).
    let mut st = TableState::default();
    st.select(Some(0));
    app.table_states.insert(Tab::Peers, st);
    let buf = testkit::render(140, 24, |frame, area| {
        super::peers::draw(frame, &mut app, area);
    });

    // Group labels render and are ordered.
    let y_parent_lbl = testkit::find(&buf, "Parent").map(|(_, y)| y).unwrap();
    let y_children_lbl = testkit::find(&buf, "STP Children").map(|(_, y)| y).unwrap();
    let y_other_lbl = testkit::find(&buf, "Other").map(|(_, y)| y).unwrap();
    assert!(y_parent_lbl < y_children_lbl, "Parent label above Children");
    assert!(y_children_lbl < y_other_lbl, "Children label above Other");

    // The selected peer (papa) is highlighted with the cursor symbol on its
    // row, not on a label.
    let cursor_row = testkit::find(&buf, "\u{25b6}").map(|(_, y)| y);
    let papa_row = testkit::find(&buf, "papa_parent").map(|(_, y)| y);
    assert_eq!(cursor_row, papa_row, "cursor sits on the selected peer row");
}

/// Link MMP: trend arrows render inline after the value (rising srtt is a
/// red up-arrow), there is no separate trend line, and a stable metric
/// leaves a blank slot rather than a glyph.
#[test]
fn mmp_link_trend_arrows() {
    use ratatui::style::Color;
    let data = json!({
        "peers": [
            {
                "display_name": "alice",
                "link_layer": {
                    "srtt_ms": 42.0,
                    "smoothed_loss": 0.01,
                    "smoothed_etx": 1.2,
                    "lqi": 3.4,
                    "goodput_bps": 1000.0,
                    "rtt_trend": "rising",
                    "loss_trend": "stable",
                    "goodput_trend": "falling",
                    "jitter_trend": "rising"
                }
            }
        ],
        "sessions": []
    });
    let app = app_with(Tab::Mmp, data);
    let buf = testkit::render(120, 20, |frame, area| {
        super::mmp::draw(frame, &app, area);
    });

    // No separate "rtt:"/"jitter:" trend line survives.
    assert!(!testkit::contains_row(&buf, "jitter:"));
    // A rising srtt (bad) shows a red up-arrow somewhere on the row.
    assert_eq!(testkit::fg_at(&buf, "\u{2191}"), Some(Color::Red));
    // A falling goodput (bad) shows a red down-arrow.
    assert_eq!(testkit::fg_at(&buf, "\u{2193}"), Some(Color::Red));
}

/// MMP peer names: a full-length npub used as the display name (no friendly
/// name) is truncated to its fixed column with an ellipsis, so it never butts
/// against the following `srtt:` label, in both the Link and Session panes.
#[test]
fn mmp_long_peer_name_truncated() {
    let npub = "npub1sx42mj99aql52aklsg70y2jmr95u7uz2p40k769aw46ppjv302kqkhmu5r";
    let data = json!({
        "peers": [
            {
                "display_name": npub,
                "link_layer": { "srtt_ms": 42.0, "lqi": 3.4 }
            }
        ],
        "sessions": [
            {
                "display_name": npub,
                "session_layer": { "srtt_ms": 42.0, "sqi": 3.4, "path_mtu": 1280 }
            }
        ]
    });
    let app = app_with(Tab::Mmp, data);
    let buf = testkit::render(120, 24, |frame, area| {
        super::mmp::draw(frame, &app, area);
    });

    // The full npub must not appear (it is truncated with an ellipsis).
    assert!(!testkit::contains_row(&buf, npub));
    // A truncated name carries the ellipsis glyph.
    assert!(
        testkit::find(&buf, "\u{2026}").is_some(),
        "name is truncated"
    );
    // The truncated name never runs directly into the srtt label: the npub
    // prefix is not immediately followed by "srtt:".
    assert!(
        !testkit::contains_row(&buf, "\u{2026}srtt:"),
        "truncated name keeps a separator before srtt:"
    );
    // Both panes still render the srtt label for the peer.
    assert!(testkit::contains_row(&buf, "srtt:"));
}

/// Dashboard Identity panel surfaces effective persistence as
/// persistent/ephemeral.
#[test]
fn dashboard_identity_persistence() {
    let base = json!({
        "version": "v", "npub": "npub1abc", "node_addr": "00112233",
        "ipv6_addr": "fd00::1", "state": "Running", "is_leaf_only": false,
        "peer_count": 0, "session_count": 0, "link_count": 0,
        "transport_count": 0, "connection_count": 0, "tun_state": "Up",
        "tun_name": "fips0", "effective_ipv6_mtu": 1280, "control_socket": "/x",
        "pid": 1, "exe_path": "/x", "uptime_secs": 1, "estimated_mesh_size": 1,
        "forwarding": {}, "sparklines": {},
        "persistent": true
    });
    let app = app_with(Tab::Node, base);
    let buf = testkit::render(100, 40, |frame, area| {
        super::dashboard::draw(frame, &app, area);
    });
    assert!(testkit::contains_row(&buf, "identity:"));
    assert!(testkit::contains_row(&buf, "persistent"));
}

/// Build a Dashboard `show_status` payload with the given root fields.
fn dashboard_status(extra: serde_json::Value) -> serde_json::Value {
    let mut base = json!({
        "version": "v", "npub": "npub1abc", "node_addr": "00112233",
        "ipv6_addr": "fd00::1", "state": "Running", "is_leaf_only": false,
        "peer_count": 0, "session_count": 0, "link_count": 0,
        "transport_count": 0, "connection_count": 0, "tun_state": "Up",
        "tun_name": "fips0", "effective_ipv6_mtu": 1280, "control_socket": "/x",
        "pid": 1, "exe_path": "/x", "uptime_secs": 1, "estimated_mesh_size": 1,
        "forwarding": {}, "sparklines": {}, "persistent": true
    });
    let obj = base.as_object_mut().unwrap();
    for (k, v) in extra.as_object().unwrap() {
        obj.insert(k.clone(), v.clone());
    }
    base
}

/// Dashboard State panel: when this node is root, the root line shows the
/// Easter-egg marker rather than an address.
#[test]
fn dashboard_root_egg_when_root() {
    let data = dashboard_status(json!({
        "is_root": true,
        "root": "1b4788b7ab7a436a611fc59fb1e34c6e",
        "transport_peer_counts": { "udp": 5, "tcp": 2, "tor": 0 }
    }));
    let app = app_with(Tab::Node, data);
    let buf = testkit::render(100, 40, |frame, area| {
        super::dashboard::draw(frame, &app, area);
    });
    assert!(testkit::contains_row(&buf, "I am the one who roots"));
    // Transports enumerated by type with per-type peer counts, sorted.
    assert!(testkit::contains_row(&buf, "tcp (2)"));
    assert!(testkit::contains_row(&buf, "udp (5)"));
    assert!(testkit::contains_row(&buf, "tor (0)"));
}

/// Dashboard State panel: the mesh size renders under the
/// "approx. mesh estimate:" label, making clear it is a bloom-cardinality
/// estimate rather than an exact count.
#[test]
fn dashboard_mesh_estimate_label() {
    let data = dashboard_status(json!({
        "is_root": false,
        "root": "1b4788b7ab7a436a611fc59fb1e34c6e",
        "estimated_mesh_size": 17,
        "transport_peer_counts": { "udp": 1 }
    }));
    let app = app_with(Tab::Node, data);
    // Render at 80 columns to confirm the label fits on its own line.
    let buf = testkit::render(80, 40, |frame, area| {
        super::dashboard::draw(frame, &app, area);
    });
    assert!(testkit::contains_row(&buf, "approx. mesh estimate:"));
    // The estimate value renders alongside the label.
    let row = testkit::lines(&buf)
        .into_iter()
        .find(|r| r.contains("approx. mesh estimate:"))
        .unwrap();
    assert!(
        row.contains("~17"),
        "mesh estimate value on its line: {row}"
    );
}

/// Dashboard State panel: when not root, the root line shows a truncated hex
/// (16 chars + ellipsis), not the egg.
#[test]
fn dashboard_root_truncated_when_not_root() {
    let data = dashboard_status(json!({
        "is_root": false,
        "root": "1b4788b7ab7a436a611fc59fb1e34c6e",
        "transport_peer_counts": { "udp": 1 }
    }));
    let app = app_with(Tab::Node, data);
    let buf = testkit::render(100, 40, |frame, area| {
        super::dashboard::draw(frame, &app, area);
    });
    assert!(!testkit::contains_row(&buf, "I am the one who roots"));
    assert!(testkit::contains_row(&buf, "1b4788b7ab7a436a\u{2026}"));
}

/// Tree Position: full (un-truncated) root hex plus an `Npub:` line; when the
/// daemon can't resolve the root npub the slot reads `<unknown>`.
#[test]
fn tree_full_root_and_npub() {
    let data = json!({
        "root": "1b4788b7ab7a436a611fc59fb1e34c6e",
        "root_npub": "npub1sx42mj99aql52aklsg70y2jmr95u7uz2p40k769aw46ppjv302kqkhmu5r",
        "is_root": true,
        "depth": 0,
        "parent_display_name": "self",
        "declaration_sequence": 1,
        "declaration_signed": true,
        "my_coords": [],
        "peers": [],
        "stats": {}
    });
    let app = app_with(Tab::Tree, data);
    let buf = testkit::render(100, 40, |frame, area| {
        super::tree::draw(frame, &app, area);
    });
    // Full 32-char hex appears (with the self marker), not the 16-char form.
    assert!(testkit::contains_row(
        &buf,
        "1b4788b7ab7a436a611fc59fb1e34c6e (self)"
    ));
    assert!(testkit::contains_row(&buf, "npub1sx42mj99aql52"));
}

/// Tree Position: a null root_npub renders the `<unknown>` placeholder.
#[test]
fn tree_root_npub_unknown() {
    let data = json!({
        "root": "aabbccddeeff00112233445566778899",
        "root_npub": serde_json::Value::Null,
        "is_root": false,
        "depth": 2,
        "parent_display_name": "alice",
        "declaration_sequence": 7,
        "declaration_signed": true,
        "my_coords": [],
        "peers": [],
        "stats": {}
    });
    let app = app_with(Tab::Tree, data);
    let buf = testkit::render(100, 40, |frame, area| {
        super::tree::draw(frame, &app, area);
    });
    assert!(testkit::contains_row(&buf, "<unknown>"));
}

/// Tree peers line: the daemon-computed effective_depth (read back from the
/// Peers tab by node_addr) appears after `dist:`, and an unmeasured peer shows
/// an em-dash rather than a misleading number.
#[test]
fn tree_peer_effective_depth() {
    let tree = json!({
        "root": "1b4788b7ab7a436a611fc59fb1e34c6e",
        "root_npub": serde_json::Value::Null,
        "is_root": false,
        "depth": 1,
        "parent_display_name": "alice",
        "declaration_sequence": 1,
        "declaration_signed": true,
        "my_coords": [],
        "peers": [
            {
                "display_name": "alice",
                "node_addr": "aa00",
                "depth": 0,
                "distance_to_us": 1,
                "root": "1b4788b7ab7a436a611fc59fb1e34c6e"
            },
            {
                "display_name": "bob",
                "node_addr": "bb00",
                "depth": 2,
                "distance_to_us": 3,
                "root": "1b4788b7ab7a436a611fc59fb1e34c6e"
            }
        ],
        "stats": {}
    });
    let peers = json!({
        "peers": [
            { "node_addr": "aa00", "display_name": "alice", "effective_depth": 1.25 },
            { "node_addr": "bb00", "display_name": "bob", "effective_depth": serde_json::Value::Null }
        ]
    });
    let mut app = app_with(Tab::Tree, tree);
    app.data.insert(Tab::Peers, peers);
    let buf = testkit::render(120, 40, |frame, area| {
        super::tree::draw(frame, &app, area);
    });
    assert!(testkit::contains_row(&buf, "eff: 1.25"));
    // bob's effective_depth is null -> em-dash.
    let bob_row = testkit::lines(&buf)
        .into_iter()
        .find(|r| r.contains("bob"))
        .unwrap();
    assert!(
        bob_row.contains("eff: \u{2014}"),
        "bob shows eff em-dash: {bob_row}"
    );
}

/// Tree Peers list groups by tree role with the same section labels as the
/// Peers tab (parent -> STP children -> other), ordered, and omits a label for
/// an empty group (here there is no parent among the tree peers).
#[test]
fn tree_peers_grouped_by_role() {
    let tree = json!({
        "root": "1b4788b7ab7a436a611fc59fb1e34c6e",
        "root_npub": serde_json::Value::Null,
        "is_root": false,
        "depth": 1,
        "parent_display_name": "alice",
        "declaration_sequence": 1,
        "declaration_signed": true,
        "my_coords": [],
        "peers": [
            { "display_name": "other_peer", "node_addr": "cc00", "depth": 3, "distance_to_us": 4, "root": "1b4788b7ab7a436a611fc59fb1e34c6e" },
            { "display_name": "parent_peer", "node_addr": "aa00", "depth": 0, "distance_to_us": 1, "root": "1b4788b7ab7a436a611fc59fb1e34c6e" },
            { "display_name": "child_peer", "node_addr": "bb00", "depth": 2, "distance_to_us": 3, "root": "1b4788b7ab7a436a611fc59fb1e34c6e" }
        ],
        "stats": {}
    });
    // The role flags live only in the peers view; the tree tab joins them in by
    // node address.
    let peers = json!({
        "peers": [
            { "node_addr": "aa00", "is_parent": true, "is_child": false },
            { "node_addr": "bb00", "is_parent": false, "is_child": true },
            { "node_addr": "cc00", "is_parent": false, "is_child": false }
        ]
    });
    let mut app = app_with(Tab::Tree, tree);
    app.data.insert(Tab::Peers, peers);
    // Tall enough that the Tree Peers pane (below the 10+22-row Position and
    // Stats panes) has room for all three groups and their separators.
    let buf = testkit::render(120, 50, |frame, area| {
        super::tree::draw(frame, &app, area);
    });

    // Match the box-drawing group labels specifically so the Tree Position
    // pane's "Parent:" kv label is not mistaken for the group heading.
    let y_parent = testkit::find(&buf, "\u{2500}\u{2500} Parent")
        .map(|(_, y)| y)
        .unwrap();
    let y_children = testkit::find(&buf, "STP Children").map(|(_, y)| y).unwrap();
    let y_other = testkit::find(&buf, "\u{2500}\u{2500} Other")
        .map(|(_, y)| y)
        .unwrap();
    assert!(y_parent < y_children, "Parent label above Children");
    assert!(y_children < y_other, "Children label above Other");
    // The grouped order also places the peers under their headings.
    let y_parent_peer = testkit::find(&buf, "parent_peer").map(|(_, y)| y).unwrap();
    let y_child_peer = testkit::find(&buf, "child_peer").map(|(_, y)| y).unwrap();
    let y_other_peer = testkit::find(&buf, "other_peer").map(|(_, y)| y).unwrap();
    assert!(y_parent_peer < y_child_peer && y_child_peer < y_other_peer);
}

/// Tree Peers list with no parent among the peers omits the Parent label
/// entirely (empty groups render no heading).
#[test]
fn tree_peers_omit_empty_group() {
    let tree = json!({
        "root": "1b4788b7ab7a436a611fc59fb1e34c6e",
        "root_npub": serde_json::Value::Null,
        "is_root": true,
        "depth": 0,
        "parent_display_name": "self",
        "declaration_sequence": 1,
        "declaration_signed": true,
        "my_coords": [],
        "peers": [
            { "display_name": "child_peer", "node_addr": "bb00", "depth": 1, "distance_to_us": 1, "root": "1b4788b7ab7a436a611fc59fb1e34c6e" }
        ],
        "stats": {}
    });
    let peers = json!({
        "peers": [
            { "node_addr": "bb00", "is_parent": false, "is_child": true }
        ]
    });
    let mut app = app_with(Tab::Tree, tree);
    app.data.insert(Tab::Peers, peers);
    let buf = testkit::render(120, 40, |frame, area| {
        super::tree::draw(frame, &app, area);
    });
    assert!(testkit::contains_row(&buf, "STP Children"));
    assert!(
        !testkit::contains_row(&buf, "\u{2500}\u{2500} Parent"),
        "no Parent heading when no parent peer is present"
    );
}

/// Bloom Peer Filters list groups by tree role with the same labels as the
/// Peers and Tree tabs.
#[test]
fn bloom_peer_filters_grouped_by_role() {
    let data = json!({
        "is_leaf_only": false,
        "leaf_dependent_count": 0,
        "own_node_addr": "1b4788b7ab7a436a611fc59fb1e34c6e",
        "sequence": 0,
        "peer_filters": [
            { "display_name": "other_peer", "peer": "cc00", "filter_sequence": 1u64, "has_filter": true, "fill_ratio": 0.1, "estimated_count": 5.0 },
            { "display_name": "parent_peer", "peer": "aa00", "filter_sequence": 2u64, "has_filter": true, "fill_ratio": 0.2, "estimated_count": 6.0 },
            { "display_name": "child_peer", "peer": "bb00", "filter_sequence": 3u64, "has_filter": false }
        ],
        "stats": {
            "received": 0, "accepted": 0, "decode_error": 0, "invalid": 0,
            "non_v1": 0, "unknown_peer": 0, "stale": 0,
            "sent": 0, "debounce_suppressed": 0, "send_failed": 0
        }
    });
    // Role flags come from the peers view, joined by the filter's `peer` address.
    let peers = json!({
        "peers": [
            { "node_addr": "aa00", "is_parent": true, "is_child": false },
            { "node_addr": "bb00", "is_parent": false, "is_child": true },
            { "node_addr": "cc00", "is_parent": false, "is_child": false }
        ]
    });
    let mut app = app_with(Tab::Bloom, data);
    app.data.insert(Tab::Peers, peers);
    let buf = testkit::render(100, 40, |frame, area| {
        super::bloom::draw(frame, &app, area);
    });

    let y_parent = testkit::find(&buf, "Parent").map(|(_, y)| y).unwrap();
    let y_children = testkit::find(&buf, "STP Children").map(|(_, y)| y).unwrap();
    let y_other = testkit::find(&buf, "Other").map(|(_, y)| y).unwrap();
    assert!(y_parent < y_children, "Parent label above Children");
    assert!(y_children < y_other, "Children label above Other");
    let y_parent_peer = testkit::find(&buf, "parent_peer").map(|(_, y)| y).unwrap();
    let y_child_peer = testkit::find(&buf, "child_peer").map(|(_, y)| y).unwrap();
    let y_other_peer = testkit::find(&buf, "other_peer").map(|(_, y)| y).unwrap();
    assert!(y_parent_peer < y_child_peer && y_child_peer < y_other_peer);
}

/// Peers table + detail: effective_depth renders as a column (em-dash when
/// null) and as a detail kv_line.
#[test]
fn peers_effective_depth_column_and_detail() {
    let data = json!({
        "peers": [
            {
                "display_name": "alice", "npub": "npub1a", "node_addr": "aa00",
                "ipv6_addr": "fd00::a", "connectivity": "direct", "link_id": 1,
                "is_parent": false, "is_child": false,
                "has_tree_position": true, "tree_depth": 1,
                "effective_depth": 2.5,
                "mmp": { "lqi": 3.0 },
                "stats": {}
            }
        ]
    });
    let mut app = app_with(Tab::Peers, data);
    let buf = testkit::render(140, 20, |frame, area| {
        super::peers::draw(frame, &mut app, area);
    });
    assert!(testkit::contains_row(&buf, "EffD"));
    assert!(testkit::contains_row(&buf, "2.50"));
}

/// Session detail: a session the daemon reports with no `npub`, because no
/// handshake has proven its peer yet, renders a placeholder for the key and
/// the daemon's identity status, instead of failing to draw.
#[test]
fn sessions_detail_reads_npub_as_optional_and_shows_the_identity_status() {
    let data = json!({
        "sessions": [
            {
                "display_name": "aa00bb11", "remote_addr": "aa00bb11",
                "identity": "unproven", "state": "awaiting_msg3",
                "is_initiator": false, "last_activity_ms": 0, "stats": {}
            }
        ]
    });
    let mut app = app_with(Tab::Sessions, data);
    app.detail_view = Some(crate::app::DetailView { scroll: 0 });
    let buf = testkit::render(140, 30, |frame, area| {
        super::sessions::draw(frame, &mut app, area);
    });
    assert!(testkit::contains_row(&buf, "Npub: -"));
    assert!(testkit::contains_row(&buf, "Identity: unproven"));
}

/// Bloom Filter State: the uptree fill/subtree-est lines render the values for
/// a non-root node, and `n/a (root)` when this node is root.
#[test]
fn bloom_uptree_render() {
    let bloom = json!({
        "is_leaf_only": false, "leaf_dependent_count": 0,
        "own_node_addr": "1b4788b7ab7a436a611fc59fb1e34c6e", "sequence": 4,
        "peer_filters": [],
        "uptree_fill_ratio": 0.514, "uptree_estimated_count": 1182.0,
        "stats": {}
    });
    // Non-root node (State surface says is_root false).
    let mut app = app_with(Tab::Bloom, bloom);
    app.data.insert(Tab::Node, json!({ "is_root": false }));
    let buf = testkit::render(90, 30, |frame, area| {
        super::bloom::draw(frame, &app, area);
    });
    assert!(testkit::contains_row(&buf, "Fill (sent uptree)"));
    assert!(testkit::contains_row(&buf, "51.4%"));
    assert!(testkit::contains_row(&buf, "Subtree est"));
    assert!(testkit::contains_row(&buf, "1182"));

    // Root node -> n/a (root).
    let bloom_root = json!({
        "is_leaf_only": false, "leaf_dependent_count": 0,
        "own_node_addr": "1b4788b7ab7a436a611fc59fb1e34c6e", "sequence": 0,
        "peer_filters": [],
        "uptree_fill_ratio": serde_json::Value::Null,
        "uptree_estimated_count": serde_json::Value::Null,
        "stats": {}
    });
    let mut app2 = app_with(Tab::Bloom, bloom_root);
    app2.data.insert(Tab::Node, json!({ "is_root": true }));
    let buf2 = testkit::render(90, 30, |frame, area| {
        super::bloom::draw(frame, &app2, area);
    });
    assert!(testkit::contains_row(&buf2, "n/a (root)"));
}

/// Session MMP: trend arrows render inline on the session values (a rising
/// srtt is a red up-arrow), mirroring the Link MMP pane.
#[test]
fn mmp_session_trend_arrows() {
    use ratatui::style::Color;
    let data = json!({
        "peers": [],
        "sessions": [
            {
                "display_name": "alice",
                "session_layer": {
                    "srtt_ms": 42.0,
                    "smoothed_loss": 0.01,
                    "smoothed_etx": 1.2,
                    "sqi": 3.4,
                    "path_mtu": 1280,
                    "rtt_trend": "rising",
                    "loss_trend": "stable",
                    "etx_trend": "falling"
                }
            }
        ]
    });
    let app = app_with(Tab::Mmp, data);
    let buf = testkit::render(120, 20, |frame, area| {
        super::mmp::draw(frame, &app, area);
    });
    // Rising srtt (bad) -> red up-arrow; falling etx (good) -> green down-arrow.
    assert_eq!(testkit::fg_at(&buf, "\u{2191}"), Some(Color::Red));
    assert_eq!(testkit::fg_at(&buf, "\u{2193}"), Some(Color::Green));
}

/// Help registry: the contextual hint set differs per `(Tab, UiMode)`. A
/// selected Peers row surfaces disconnect/deselect; a detail-open state
/// surfaces close/scroll.
#[test]
fn footer_hints_per_mode() {
    use super::help::{UiMode, contextual_hints};

    let peers_sel = contextual_hints(Tab::Peers, UiMode::RowSelected);
    assert!(peers_sel.iter().any(|h| h.label == "disconnect"));
    assert!(peers_sel.iter().any(|h| h.label == "deselect"));

    let detail = contextual_hints(Tab::Peers, UiMode::DetailOpen);
    assert!(detail.iter().any(|h| h.label == "close"));

    let graphs = contextual_hints(Tab::Graphs, UiMode::Overview);
    assert!(graphs.iter().any(|h| h.label == "mode"));
    assert!(graphs.iter().any(|h| h.label == "expand"));

    // The Graphs by-peer detail has its own hint set: peer nav, stat switch,
    // mode cycle, and back (distinct from the generic detail scroll hints).
    let graphs_detail = contextual_hints(Tab::Graphs, UiMode::DetailOpen);
    assert!(graphs_detail.iter().any(|h| h.label == "peer"));
    assert!(graphs_detail.iter().any(|h| h.label == "stat"));
    assert!(graphs_detail.iter().any(|h| h.label == "back"));
}

/// Footer truncation: contextual hints are kept and `[?] Help` is always
/// present even when the budget is too small for the globals.
#[test]
fn footer_truncation_keeps_context_and_help() {
    use super::help::{UiMode, footer_hint_spans};

    // A wide budget shows contextual hints plus the globals.
    let wide = footer_hint_spans(Tab::Peers, UiMode::RowSelected, 120);
    let wide_text: String = wide.iter().map(|s| s.content.as_ref()).collect();
    assert!(wide_text.contains("disconnect"));
    assert!(wide_text.contains("quit"));
    assert!(wide_text.contains("[?] Help"));

    // A narrow budget drops globals but keeps `[?] Help`.
    let narrow = footer_hint_spans(Tab::Peers, UiMode::RowSelected, 14);
    let narrow_text: String = narrow.iter().map(|s| s.content.as_ref()).collect();
    assert!(narrow_text.contains("[?] Help"));
    assert!(
        !narrow_text.contains("quit"),
        "globals drop first: {narrow_text}"
    );
}

/// Del-disconnect modal: the confirmation names the peer, shows a reconnect
/// note, and offers Y/N.
#[test]
fn disconnect_modal_render() {
    let mut app = app_with(Tab::Peers, json!({ "peers": [] }));
    app.confirm_disconnect = Some(crate::app::ConfirmDisconnect {
        npub: "npub1alice".to_string(),
        display_name: "alice".to_string(),
        reconnect_note: "It stays disconnected until you manually reconnect it.".to_string(),
    });
    let buf = testkit::render(100, 30, |frame, area| {
        super::help::draw_disconnect_modal(frame, &app, area);
    });
    assert!(testkit::contains_row(&buf, "Disconnect peer?"));
    assert!(testkit::contains_row(&buf, "alice"));
    assert!(testkit::contains_row(
        &buf,
        "stays disconnected until you manually reconnect"
    ));
    assert!(testkit::contains_row(&buf, "[Y]"));
    assert!(testkit::contains_row(&buf, "[N/Esc]"));
}

/// Del-disconnect selection: request_disconnect_confirm picks the peer under
/// the cursor in the grouped display order and sets the fixed reconnect note
/// for every peer kind.
#[test]
fn disconnect_confirm_picks_selected_peer() {
    use ratatui::widgets::TableState;
    let data = json!({
        "peers": [
            { "display_name": "zeta", "npub": "npub1z", "is_parent": false, "is_child": false, "direction": "inbound", "mmp": { "lqi": 1.0 } },
            { "display_name": "papa", "npub": "npub1p", "is_parent": true, "is_child": false, "direction": "outbound", "mmp": { "lqi": 9.0 } }
        ]
    });
    let mut app = app_with(Tab::Peers, data);
    // Select row 0 in the *displayed* order — parent (papa) sorts first.
    let mut st = TableState::default();
    st.select(Some(0));
    app.table_states.insert(Tab::Peers, st);
    app.request_disconnect_confirm();
    let c = app.confirm_disconnect.as_ref().unwrap();
    assert_eq!(c.display_name, "papa");
    assert_eq!(c.npub, "npub1p");
    assert_eq!(
        c.reconnect_note,
        "It stays disconnected until you manually reconnect it."
    );
}

/// Build a Graphs by-peer (`show_stats_history_all_peers`) payload: a `peers`
/// array of `{display_name, values}`.
fn graphs_by_peer_data() -> serde_json::Value {
    json!({
        "metric": "srtt_ms",
        "peers": [
            { "display_name": "alice", "values": [10.0, 20.0, 30.0, 25.0, 40.0] },
            { "display_name": "bob", "values": [5.0, 5.0, 6.0, 7.0, 8.0] },
            { "display_name": "carol", "values": [100.0, 90.0, 80.0, 70.0, 60.0] }
        ]
    })
}

/// Graphs by-peer list: the resting MetricByPeer state renders one scrollable
/// summary line per peer (name + min/max/last/n), with a cursor marker on the
/// selected peer (never the grid that was deleted).
#[test]
fn graphs_by_peer_list_state() {
    let mut app = app_with(Tab::Graphs, graphs_by_peer_data());
    app.graphs_mode = crate::app::GraphsMode::MetricByPeer;
    app.graphs_peer_idx = 1; // select bob
    let buf = testkit::render(120, 24, |frame, area| {
        super::graphs::draw(frame, &mut app, area);
    });

    // Every peer appears as a summary line.
    assert!(testkit::contains_row(&buf, "alice"));
    assert!(testkit::contains_row(&buf, "bob"));
    assert!(testkit::contains_row(&buf, "carol"));
    // Summary scalars are present (min/max/last/n labels).
    assert!(testkit::contains_row(&buf, "min"));
    assert!(testkit::contains_row(&buf, "last"));
    // The cursor marker sits on the selected peer's row (bob).
    let cursor_row = testkit::find(&buf, "\u{25b6}").map(|(_, y)| y);
    let bob_row = testkit::find(&buf, "bob").map(|(_, y)| y);
    assert_eq!(cursor_row, bob_row, "cursor on the selected peer row");
}

/// Graphs by-peer detail: selecting a peer (detail_view open) swaps to a
/// full-pane btop plot headed by that peer's name and the metric, with summary
/// scalars; the grid is gone.
#[test]
fn graphs_by_peer_detail_state() {
    let mut app = app_with(Tab::Graphs, graphs_by_peer_data());
    app.graphs_mode = crate::app::GraphsMode::MetricByPeer;
    app.graphs_peer_idx = 2; // carol
    app.detail_view = Some(crate::app::DetailView { scroll: 0 });
    let buf = testkit::render(120, 24, |frame, area| {
        super::graphs::draw(frame, &mut app, area);
    });

    // The detail header names the selected peer and metric.
    assert!(testkit::contains_row(&buf, "carol"));
    assert!(testkit::contains_row(&buf, "srtt_ms"));
    // Summary scalars in the header.
    assert!(testkit::contains_row(&buf, "min"));
    assert!(testkit::contains_row(&buf, "samples"));
    // The other peers' summary lines are NOT shown in the full-pane detail.
    assert!(!testkit::contains_row(&buf, "alice"));
}

/// Tree peer line with a long npub-style name: the name field is truncated to
/// a fixed width with a guaranteed trailing space, so it never butts against
/// the `depth:` label.
#[test]
fn tree_long_peer_name_truncated() {
    let tree = json!({
        "root": "1b4788b7ab7a436a611fc59fb1e34c6e",
        "root_npub": serde_json::Value::Null,
        "is_root": false,
        "depth": 1,
        "parent_display_name": "alice",
        "declaration_sequence": 1,
        "declaration_signed": true,
        "my_coords": [],
        "peers": [
            {
                "display_name": "npub1verylongnamethatoverflows",
                "node_addr": "aa00",
                "depth": 0,
                "distance_to_us": 1,
                "root": "1b4788b7ab7a436a611fc59fb1e34c6e"
            }
        ],
        "stats": {}
    });
    let app = app_with(Tab::Tree, tree);
    let buf = testkit::render(120, 40, |frame, area| {
        super::tree::draw(frame, &app, area);
    });
    // The full name must not appear (it is truncated with an ellipsis), and the
    // name must never run directly into the depth label.
    assert!(!testkit::contains_row(
        &buf,
        "npub1verylongnamethatoverflows"
    ));
    assert!(
        !testkit::contains_row(&buf, "overflowsdepth:"),
        "truncated name keeps a separator before depth:"
    );
    assert!(testkit::contains_row(&buf, "depth:"));
}

/// Routing State pane: with the values rendered through the kv_lines group
/// helper, the key column is padded to a common width so all values begin at
/// the same column.
#[test]
fn routing_state_values_aligned() {
    let data = json!({
        "coord_cache_entries": 3,
        "identity_cache_entries": 5,
        "pending_lookups": [],
        "recent_requests": 7,
        "forwarding": { "warm_malformed_packets": 5, "warm_malformed_bytes": 640 },
        "discovery": {},
        "error_signals": {},
        "congestion": {}
    });
    let mut app = app_with(Tab::Routing, data);
    app.data.insert(Tab::Cache, json!({}));
    let buf = testkit::render(100, 30, |frame, area| {
        super::routing::draw(frame, &app, area);
    });

    // Locate the value column for two state keys; they must match. The keys are
    // padded to a common width, so the value's leading char shares a column.
    let lines = testkit::lines(&buf);
    let coord = lines.iter().find(|r| r.contains("Coord Cache")).unwrap();
    let ident = lines.iter().find(|r| r.contains("Identity Cache")).unwrap();
    // After the padded key the value follows ": "; both rows have the value at
    // the same column because the key field is a fixed width.
    let coord_val = coord.rfind(": ").map(|i| i + 2).unwrap();
    let ident_val = ident.rfind(": ").map(|i| i + 2).unwrap();
    assert_eq!(
        coord_val, ident_val,
        "routing state values share a column: {coord:?} vs {ident:?}"
    );

    // The forwarding helpers fall back to 0 on a missing key, so a mistyped
    // key would render "0 pkts" forever without failing anything. Assert the
    // fixture's nonzero value actually reaches the row.
    let warm = lines
        .iter()
        .find(|r| r.contains("Warm Malformed"))
        .expect("routing state shows the abandoned-warm row");
    assert!(
        warm.contains("5 pkts"),
        "warm-malformed row reads its counter keys: {warm:?}"
    );
}

/// Graphs by-peer summary list: the min/max/last numeric columns are
/// right-justified into fixed-width fields so they align across rows of
/// differing magnitude.
#[test]
fn graphs_by_peer_columns_right_justified() {
    // Peers whose values differ in width (single vs triple digit).
    let data = json!({
        "metric": "srtt_ms",
        "peers": [
            { "display_name": "alice", "values": [1.0, 2.0, 3.0] },
            { "display_name": "bob", "values": [100.0, 200.0, 300.0] }
        ]
    });
    let mut app = app_with(Tab::Graphs, data);
    app.graphs_mode = crate::app::GraphsMode::MetricByPeer;
    let buf = testkit::render(120, 24, |frame, area| {
        super::graphs::draw(frame, &mut app, area);
    });

    let lines = testkit::lines(&buf);
    let alice = lines.iter().find(|r| r.contains("alice")).unwrap();
    let bob = lines.iter().find(|r| r.contains("bob")).unwrap();
    // The selected row carries a multibyte cursor glyph that shifts byte
    // offsets, so compare the byte distance between the "min " and "max "
    // labels on each row (both labels and the field between them are ASCII).
    // Because the min value is right-justified into a fixed-width field, this
    // distance is identical regardless of the value's own width.
    let alice_span = alice.find("max ").unwrap() - alice.find("min ").unwrap();
    let bob_span = bob.find("max ").unwrap() - bob.find("min ").unwrap();
    assert_eq!(
        alice_span, bob_span,
        "min->max spacing is constant despite differing value widths: {alice:?} vs {bob:?}"
    );
}

/// Link MMP column sort: with the sort column set to srtt descending, the
/// higher-srtt peer renders above the lower-srtt peer, and the sortable-column
/// header marks srtt as active.
#[test]
fn mmp_link_sort_reorders() {
    let data = json!({
        "peers": [
            { "display_name": "low", "link_layer": { "srtt_ms": 10.0, "lqi": 1.0 } },
            { "display_name": "high", "link_layer": { "srtt_ms": 99.0, "lqi": 2.0 } }
        ],
        "sessions": []
    });
    let mut app = app_with(Tab::Mmp, data);
    // Sort by srtt (column index 1) descending.
    app.mmp_link_sort = crate::app::SortState {
        col: 1,
        descending: true,
    };
    let buf = testkit::render(120, 24, |frame, area| {
        super::mmp::draw(frame, &app, area);
    });

    let y_high = testkit::find(&buf, "high").map(|(_, y)| y).unwrap();
    let y_low = testkit::find(&buf, "low").map(|(_, y)| y).unwrap();
    assert!(
        y_high < y_low,
        "higher srtt sorts above lower under descending sort"
    );
    // The sortable-column header is present and names the columns.
    assert!(testkit::contains_row(&buf, "sort:"));
    assert!(testkit::contains_row(&buf, "srtt"));
}

/// Graphs by-peer column sort: sorting by max descending reorders the summary
/// list so the peer with the larger maximum renders first, while the cursor
/// stays on the originally selected peer.
#[test]
fn graphs_by_peer_sort_reorders() {
    let data = json!({
        "metric": "srtt_ms",
        "peers": [
            { "display_name": "small", "values": [1.0, 2.0, 3.0] },
            { "display_name": "large", "values": [50.0, 60.0, 70.0] }
        ]
    });
    let mut app = app_with(Tab::Graphs, data);
    app.graphs_mode = crate::app::GraphsMode::MetricByPeer;
    // Cursor on "small" (payload index 0).
    app.graphs_peer_idx = 0;
    // Sort by max (column index 2) descending.
    app.graphs_peer_sort = crate::app::SortState {
        col: 2,
        descending: true,
    };
    let buf = testkit::render(120, 24, |frame, area| {
        super::graphs::draw(frame, &mut app, area);
    });

    let y_large = testkit::find(&buf, "large").map(|(_, y)| y).unwrap();
    let y_small = testkit::find(&buf, "small").map(|(_, y)| y).unwrap();
    assert!(
        y_large < y_small,
        "larger max sorts above smaller under descending sort"
    );
    // The cursor stays on the originally selected peer (small), now lower.
    let cursor_row = testkit::find(&buf, "\u{25b6}").map(|(_, y)| y);
    assert_eq!(
        cursor_row,
        Some(y_small),
        "cursor follows the selected peer"
    );
    // The sort header is present.
    assert!(testkit::contains_row(&buf, "sort:"));
}

/// Sort hint registration: the MMP tab and the Graphs by-peer overview both
/// advertise the column-sort key in the contextual hint set.
#[test]
fn sort_hint_registered() {
    use super::help::{UiMode, contextual_hints};

    let mmp = contextual_hints(Tab::Mmp, UiMode::Overview);
    assert!(
        mmp.iter().any(|h| h.label == "sort" && h.key == "s/S"),
        "MMP tab advertises the sort key"
    );

    let graphs = contextual_hints(Tab::Graphs, UiMode::Overview);
    assert!(
        graphs.iter().any(|h| h.label == "sort" && h.key == "s/S"),
        "Graphs overview advertises the sort key"
    );
}

/// Build a minimal Tree payload for the focus/scroll tests.
fn tree_scroll_data() -> serde_json::Value {
    json!({
        "root": "1b4788b7ab7a436a611fc59fb1e34c6e",
        "root_npub": serde_json::Value::Null,
        "is_root": false,
        "depth": 1,
        "parent_display_name": "alice",
        "declaration_sequence": 1,
        "declaration_signed": true,
        "my_coords": [],
        "peers": [],
        "stats": {}
    })
}

/// Tree tab focus/scroll: with the Tree Announce Stats pane focused and a short
/// terminal that clips it, a late stat row ("Flap Dampened") is not visible at
/// offset 0 but is revealed after scrolling the focused pane.
#[test]
fn tree_focused_pane_scrolls() {
    // Height 16: Position pane takes 10, leaving ~6 for the clipped Stats pane.
    // The Stats pane (index 1) is focused.
    let mut app0 = app_with(Tab::Tree, tree_scroll_data());
    app0.focused_pane.insert(Tab::Tree, 1);
    let buf0 = testkit::render(100, 16, |frame, area| {
        super::tree::draw(frame, &app0, area);
    });
    assert!(
        !testkit::contains_row(&buf0, "Flap Dampened"),
        "late stat row is clipped at offset 0"
    );

    // Same layout, but the focused stats pane is scrolled down.
    let mut app1 = app_with(Tab::Tree, tree_scroll_data());
    app1.focused_pane.insert(Tab::Tree, 1);
    app1.scroll_offsets.insert((Tab::Tree, 1), 17);
    let buf1 = testkit::render(100, 16, |frame, area| {
        super::tree::draw(frame, &app1, area);
    });
    assert!(
        testkit::contains_row(&buf1, "Flap Dampened"),
        "scrolling the focused pane reveals the previously-clipped row"
    );
}

/// Routing tab focus/scroll: with the Routing Statistics pane focused and a
/// short terminal, a late stat row ("Congestion") is revealed only after
/// scrolling.
#[test]
fn routing_focused_pane_scrolls() {
    let data = json!({
        "coord_cache_entries": 0, "identity_cache_entries": 0,
        "pending_lookups": [], "recent_requests": 0,
        "forwarding": {}, "discovery": {}, "error_signals": {}, "congestion": {}
    });
    // Routing State (7) + Coord Cache (8) leave the Stats pane (index 2) short.
    let mut app0 = app_with(Tab::Routing, data.clone());
    app0.data.insert(Tab::Cache, json!({}));
    app0.focused_pane.insert(Tab::Routing, 2);
    let buf0 = testkit::render(100, 20, |frame, area| {
        super::routing::draw(frame, &app0, area);
    });
    assert!(
        !testkit::contains_row(&buf0, "Congestion"),
        "Congestion section is clipped at offset 0"
    );

    let mut app1 = app_with(Tab::Routing, data);
    app1.data.insert(Tab::Cache, json!({}));
    app1.focused_pane.insert(Tab::Routing, 2);
    // Congestion is the last section of the right ("Forwarded") column, below
    // the route-class breakdown, Dropped, and Error Signals groups. The left
    // column is the taller of the two, so scrolling fully to the bottom would
    // over-scroll the right column past Congestion; this offset lands the
    // Congestion region inside the short window instead.
    app1.scroll_offsets.insert((Tab::Routing, 2), 33);
    let buf1 = testkit::render(100, 20, |frame, area| {
        super::routing::draw(frame, &app1, area);
    });
    assert!(
        testkit::contains_row(&buf1, "Congestion"),
        "scrolling the focused Routing Statistics pane reveals the section"
    );
}

/// Focus/scroll hint registration: the Tree, Filters, and Routing tabs all
/// advertise the pane-focus key and the scroll keys in their hint set.
#[test]
fn pane_scroll_hints_registered() {
    use super::help::{UiMode, contextual_hints};
    for tab in [Tab::Tree, Tab::Bloom, Tab::Routing] {
        let hints = contextual_hints(tab, UiMode::Overview);
        assert!(
            hints
                .iter()
                .any(|h| h.label == "focus pane" && h.key == "f"),
            "{tab:?} advertises the pane-focus key"
        );
        assert!(
            hints.iter().any(|h| h.label == "scroll"),
            "{tab:?} advertises the scroll keys"
        );
    }
}

/// MMP pane focus: focusing the second pane (Session MMP) highlights its title
/// cyan, while the unfocused Link MMP title stays plain.
#[test]
fn mmp_focused_pane_indicator() {
    use ratatui::style::Color;
    let data = json!({
        "peers": [
            { "display_name": "alice", "link_layer": { "srtt_ms": 10.0, "lqi": 1.0 } }
        ],
        "sessions": [
            { "display_name": "alice", "session_layer": { "srtt_ms": 10.0, "sqi": 1.0, "path_mtu": 1280 } }
        ]
    });
    let mut app = app_with(Tab::Mmp, data);
    app.focused_pane.insert(Tab::Mmp, 1);
    let buf = testkit::render(120, 24, |frame, area| {
        super::mmp::draw(frame, &app, area);
    });
    // The focused Session MMP title is cyan; the unfocused Link MMP title is not.
    assert_eq!(testkit::fg_at(&buf, "Session MMP"), Some(Color::Cyan));
    // Presence before colour. `fg_at` is `find(..)?` mapped to the cell's fg, so
    // it returns None for a title that was never drawn, and None != Some(Cyan) --
    // meaning the assertion below passed when the Link MMP pane was missing
    // entirely. Asserting it is on screen first is what makes the next line read
    // "not highlighted" rather than "not there".
    assert!(
        testkit::find(&buf, "Link MMP").is_some(),
        "the unfocused Link MMP title should still be rendered"
    );
    assert_ne!(testkit::fg_at(&buf, "Link MMP"), Some(Color::Cyan));
}

/// MMP per-pane sort: sorting the focused Session MMP pane by srtt descending
/// reorders only that pane, leaving the unfocused Link MMP pane in its default
/// (name-ascending) order.
#[test]
fn mmp_focused_pane_sort_targets_one_pane() {
    let data = json!({
        "peers": [
            { "display_name": "aaa", "link_layer": { "srtt_ms": 10.0, "lqi": 1.0 } },
            { "display_name": "zzz", "link_layer": { "srtt_ms": 99.0, "lqi": 2.0 } }
        ],
        "sessions": [
            { "display_name": "aaa", "session_layer": { "srtt_ms": 10.0, "sqi": 1.0, "path_mtu": 1280 } },
            { "display_name": "zzz", "session_layer": { "srtt_ms": 99.0, "sqi": 2.0, "path_mtu": 1280 } }
        ]
    });
    let mut app = app_with(Tab::Mmp, data);
    // Focus the Session pane and sort it by srtt descending.
    app.focused_pane.insert(Tab::Mmp, 1);
    app.mmp_session_sort = crate::app::SortState {
        col: 1,
        descending: true,
    };
    let buf = testkit::render(120, 24, |frame, area| {
        super::mmp::draw(frame, &app, area);
    });

    // In the Session MMP pane the high-srtt peer (zzz) sorts above the low one.
    // In the Link MMP pane the default name-ascending order keeps aaa above zzz.
    // The two panes are stacked, Link on top; find the pane boundary by the
    // Session MMP title row, then compare the peer rows within each pane.
    let session_title = testkit::find(&buf, "Session MMP").map(|(_, y)| y).unwrap();
    let lines = testkit::lines(&buf);
    let row_of = |name: &str, above: bool| -> u16 {
        lines
            .iter()
            .enumerate()
            .filter_map(|(y, r)| {
                let y = y as u16;
                let in_pane = if above {
                    y < session_title
                } else {
                    y > session_title
                };
                if in_pane && r.contains(name) {
                    Some(y)
                } else {
                    None
                }
            })
            .next()
            .unwrap()
    };
    // Link pane (above the Session title): default order, aaa before zzz.
    assert!(
        row_of("aaa", true) < row_of("zzz", true),
        "Link pane keeps default name order"
    );
    // Session pane (below the Session title): srtt-descending, zzz before aaa.
    assert!(
        row_of("zzz", false) < row_of("aaa", false),
        "Session pane sorted by srtt descending"
    );
}

/// MMP focus/scroll hint registration: the Performance tab advertises the
/// pane-focus key, the scroll keys, and the sort key.
#[test]
fn mmp_focus_hints_registered() {
    use super::help::{UiMode, contextual_hints};
    let hints = contextual_hints(Tab::Mmp, UiMode::Overview);
    assert!(
        hints
            .iter()
            .any(|h| h.label == "focus pane" && h.key == "f"),
        "MMP tab advertises the pane-focus key"
    );
    assert!(
        hints.iter().any(|h| h.label == "scroll"),
        "MMP tab advertises the scroll keys"
    );
    assert!(
        hints.iter().any(|h| h.label == "sort" && h.key == "s/S"),
        "MMP tab advertises the sort key"
    );
}

/// Help overlay: the `?` modal lists the active context and global keys.
#[test]
fn help_overlay_lists_keys() {
    let mut app = app_with(Tab::Peers, json!({ "peers": [] }));
    app.show_help = true;
    let buf = testkit::render(100, 40, |frame, area| {
        super::help::draw_overlay(frame, &app, area);
    });
    assert!(testkit::contains_row(&buf, "Help"));
    assert!(testkit::contains_row(&buf, "Global"));
    assert!(testkit::contains_row(&buf, "Context"));
    assert!(testkit::contains_row(&buf, "quit"));
    assert!(testkit::contains_row(&buf, "Press ? or Esc to close"));
}

/// An interface-bound transport names its netdev in the table, so an operator
/// reading the list sees `br-lan` rather than an instance label that means
/// nothing outside the config file.
#[test]
fn transports_row_names_the_interface() {
    let data = json!({
        "transports": [{
            "transport_id": 1,
            "type": "ethernet",
            "state": "up",
            "mtu": 1497,
            "name": "lan",
            "interface": {
                "name": "br-lan",
                "presence": "present",
                "carrier": true,
                "policy": "required",
                "since_secs": 3600,
                "binds": 1,
                "failed_attempts": 0
            },
            "stats": {}
        }]
    });
    let mut app = app_with(Tab::Transports, data);
    let buf = testkit::render(80, 20, |frame, area| {
        super::transports::draw(frame, &mut app, area);
    });

    assert!(testkit::contains_row(&buf, "br-lan"));
    // A bound interface reads as the transport state; only the exceptional
    // case displaces it, or the annotation stops being read.
    assert!(testkit::contains_row(&buf, "up"));
    assert!(!testkit::contains_row(&buf, "absent"));
}

/// The narrow layout keeps the columns an operator is scanning for.
///
/// 80x24 is the OpenWrt serial console and the xterm/tmux default. The full
/// layout's fixed columns sum to 96 against ~77 usable, and ratatui resolves
/// an over-subscribed layout by shrinking *every* column — so the overflow
/// does not clip the rightmost one, it clips all of them, and
/// `mesh0 (optional)` became `mesh0 (optio`. The marker is the one thing on
/// that row worth reading.
///
/// This is the gap that let the regression through: the test asserting the
/// marker rendered at width 110, and the one rendering at 80 asserted only the
/// netdev name.
#[test]
fn the_optional_marker_survives_an_80_column_terminal() {
    let data = json!({
        "transports": [{
            "transport_id": 2,
            "type": "ethernet",
            "state": "up",
            "mtu": 1499,
            "name": "mesh0",
            "interface": {
                "name": "fips-mesh0",
                "presence": "absent",
                "carrier": false,
                "policy": "optional",
                "since_secs": 252,
                "binds": 0,
                "failed_attempts": 0
            },
            "stats": {}
        }]
    });
    let mut app = app_with(Tab::Transports, data);
    let buf = testkit::render(80, 20, |frame, area| {
        super::transports::draw(frame, &mut app, area);
    });

    assert!(
        testkit::contains_row(&buf, "mesh0 (optional)"),
        "the policy marker must not be the thing that clips at 80 columns"
    );
    assert!(testkit::contains_row(&buf, "fips-mesh0"));
    assert!(testkit::contains_row(&buf, "absent"));
}

/// An absent interface displaces the transport state in the State column, and
/// its severity follows the absence policy.
///
/// `state` reads `up` from the moment the transport starts, whether or not it
/// is bound to anything, so the row would otherwise look identical to a
/// working one — the "looks healthy, reaches nothing" failure dynamic binding
/// exists to make visible.
///
/// Optional is a warning: a dock adapter that is not plugged in, or a radio
/// this board never had, is the case `optional: true` was added to describe,
/// and the daemon stays `Full` for it. Red there would train the operator to
/// ignore red.
#[test]
fn an_absent_optional_interface_warns() {
    let data = json!({
        "transports": [{
            "transport_id": 2,
            "type": "ethernet",
            "state": "up",
            "mtu": 1499,
            "name": "mesh0",
            "interface": {
                "name": "fips-mesh0",
                "presence": "absent",
                "carrier": false,
                "policy": "optional",
                "since_secs": 252,
                "binds": 0,
                "failed_attempts": 0
            },
            "stats": {}
        }]
    });
    let mut app = app_with(Tab::Transports, data);
    let buf = testkit::render(110, 20, |frame, area| {
        super::transports::draw(frame, &mut app, area);
    });

    assert!(testkit::contains_row(&buf, "fips-mesh0"));
    // Policy rides with the instance name, and only the exception prints.
    assert!(testkit::contains_row(&buf, "mesh0 (optional)"));
    // The State column carries presence, because `up` is what it would
    // otherwise say about an interface that has never existed.
    assert!(testkit::contains_row(&buf, "absent"));
    assert_eq!(
        testkit::fg_at(&buf, "fips-mesh0"),
        Some(ratatui::style::Color::Yellow),
        "an interface whose absence is normal is a warning, not an error"
    );
}

/// A required interface being absent is an error.
///
/// Naming an interface without `optional: true` is a statement that you expect
/// it, and the daemon reports `Degraded` while it is missing. The view has to
/// agree, or the colour stops carrying the same meaning as the health state.
#[test]
fn an_absent_required_interface_errors() {
    let data = json!({
        "transports": [{
            "transport_id": 2,
            "type": "ethernet",
            "state": "up",
            "mtu": 1499,
            "name": "wan",
            "interface": {
                "name": "eth0",
                "presence": "absent",
                "carrier": false,
                "policy": "required",
                "since_secs": 30,
                "binds": 0,
                "failed_attempts": 0
            },
            "stats": {}
        }]
    });
    let mut app = app_with(Tab::Transports, data);
    let buf = testkit::render(110, 20, |frame, area| {
        super::transports::draw(frame, &mut app, area);
    });

    // `required` is the default and is spelled by omission — a column of it
    // on nearly every row would be a column of noise.
    assert!(!testkit::contains_row(&buf, "required"));
    assert!(!testkit::contains_row(&buf, "(optional)"));
    assert!(testkit::contains_row(&buf, "wan"));
    assert_eq!(
        testkit::fg_at(&buf, "eth0"),
        Some(ratatui::style::Color::Red),
        "an interface the config says to expect is an error while it is gone"
    );
}

/// The detail pane reports presence, carrier, policy and bind counts —
/// everything `state` cannot say.
#[test]
fn transport_detail_reports_interface_presence() {
    let data = json!({
        "transports": [{
            "transport_id": 3,
            "type": "ethernet",
            "state": "up",
            "mtu": 1497,
            "name": "wan",
            "interface": {
                "name": "eth0",
                "presence": "present",
                "carrier": false,
                "policy": "required",
                "since_secs": 90,
                "binds": 3,
                "failed_attempts": 2
            },
            "stats": {}
        }]
    });
    let mut app = app_with(Tab::Transports, data);
    app.detail_view = Some(crate::app::DetailView { scroll: 0 });
    let buf = testkit::render(120, 30, |frame, area| {
        super::transports::draw(frame, &mut app, area);
    });

    assert!(testkit::contains_row(&buf, "Interface"));
    assert!(testkit::contains_row(&buf, "eth0"));
    assert!(testkit::contains_row(&buf, "present"));
    // Carrier is reported rather than acted on, so "bound with no carrier" —
    // a bridge with nothing plugged into it — has to be legible as its own
    // state rather than inferred from silence.
    assert!(testkit::contains_row(&buf, "Carrier"));
    // A rebind count and a failed-bind count distinguish an interface that is
    // flapping from one that is there and refusing.
    assert!(testkit::contains_row(&buf, "rebound"));
    assert!(testkit::contains_row(&buf, "Failed binds"));
}

/// Instance names and interfaces line up down the list.
///
/// Packed into one label they did not: `ethernet dongle2 en25` over
/// `ethernet wifi en0` left the netdev names ragged, which is the column an
/// operator scans to find the interface they are looking for. Separate facts,
/// separate columns.
#[test]
fn transports_columns_align_across_mixed_types() {
    let data = json!({
        "transports": [
            {
                "transport_id": 1, "type": "udp", "state": "up", "mtu": 1472,
                "local_addr": "0.0.0.0:2121", "stats": {}
            },
            {
                "transport_id": 2, "type": "tcp", "state": "up", "mtu": 1400,
                "local_addr": "0.0.0.0:8443", "stats": {}
            },
            {
                "transport_id": 3, "type": "ethernet", "state": "up", "mtu": 1497,
                "name": "dongle2",
                "interface": {
                    "name": "en25", "presence": "absent", "carrier": false,
                    "policy": "required", "since_secs": 12, "binds": 0,
                    "failed_attempts": 0
                },
                "stats": {}
            },
            {
                "transport_id": 4, "type": "ethernet", "state": "up", "mtu": 1497,
                "name": "wifi",
                "interface": {
                    "name": "en0", "presence": "present", "carrier": true,
                    "policy": "optional", "since_secs": 900, "binds": 1,
                    "failed_attempts": 0
                },
                "stats": {}
            }
        ]
    });
    let mut app = app_with(Tab::Transports, data);
    let buf = testkit::render(100, 20, |frame, area| {
        super::transports::draw(frame, &mut app, area);
    });

    let col_of = |needle: &str| testkit::find(&buf, needle).map(|(x, _)| x);

    // The instance column starts at one x for every row that has one.
    assert_eq!(col_of("dongle2"), col_of("wifi"));
    // ... and so does the interface column, across long and short names and
    // across transports that name a netdev and ones that name a socket.
    assert_eq!(col_of("en25"), col_of("en0"));
    assert_eq!(col_of("en25"), col_of("0.0.0.0:2121"));
    assert_eq!(col_of("0.0.0.0:2121"), col_of("0.0.0.0:8443"));

    // The header sits over the column it names.
    assert_eq!(col_of("Bound to"), col_of("en25"));
    assert_eq!(col_of("Instance"), col_of("dongle2"));
}

/// A link's remote address shares the `Bound to` column with its parent's
/// interface.
///
/// Same question — what is this attached to — so the same column: a netdev for
/// the transport, a remote endpoint for the link. Keeping a full MAC out of
/// the first column is also what lets the three identifying columns sit
/// against the left edge rather than being pushed right by the widest link
/// row.
#[test]
fn a_link_puts_its_remote_address_in_the_bound_to_column() {
    let transports = json!({
        "transports": [{
            "transport_id": 3, "type": "ethernet", "state": "up", "mtu": 1497,
            "name": "wifi",
            "interface": {
                "name": "en0", "presence": "present", "carrier": true,
                "policy": "optional", "since_secs": 60, "binds": 1,
                "failed_attempts": 0
            },
            "stats": {}
        }]
    });
    let links = json!({
        "links": [{
            "link_id": 1, "transport_id": 3, "direction": "Outbound",
            "remote_addr": "aa:bb:cc:dd:ee:ff", "state": "connected"
        }]
    });

    let mut app = app_with(Tab::Transports, transports);
    app.data.insert(Tab::Links, links);
    app.expanded_transports.insert(3);

    let buf = testkit::render(110, 20, |frame, area| {
        super::transports::draw(frame, &mut app, area);
    });

    let col_of = |needle: &str| testkit::find(&buf, needle).map(|(x, _)| x);

    // A right-aligned State clips from the left on overflow, so `connected`
    // reading as `onnected` is a width bug rather than an honest truncation.
    assert!(testkit::contains_row(&buf, "connected"));

    // The MAC is not truncated and sits under the same header as the netdev.
    assert!(testkit::contains_row(&buf, "aa:bb:cc:dd:ee:ff"));
    assert_eq!(col_of("aa:bb:cc:dd:ee:ff"), col_of("en0"));
    assert_eq!(col_of("Bound to"), col_of("en0"));

    // The link keeps its direction and tree glyph in the first column, which
    // is therefore narrow enough to leave the identifying columns at the left.
    assert!(testkit::contains_row(&buf, "Out"));
    // Packed at the left rather than floating in the middle. With the first
    // column flexible, as it was, it absorbed every spare column of a wide
    // terminal and pushed these two past the halfway mark.
    assert!(col_of("Instance").unwrap() <= 20);
    assert!(
        col_of("Bound to").unwrap() < 45,
        "the identifying columns must stay against the left edge"
    );
}

/// `State` is right-aligned, so the values share a right edge and the column
/// reads as a status strip rather than as ragged text.
#[test]
fn the_state_column_is_right_aligned() {
    let data = json!({
        "transports": [
            {
                "transport_id": 1, "type": "udp", "state": "up", "mtu": 1472,
                "local_addr": "0.0.0.0:2121", "stats": {}
            },
            {
                "transport_id": 2, "type": "ethernet", "state": "up", "mtu": 1499,
                "name": "mesh0",
                "interface": {
                    "name": "fips-mesh0", "presence": "absent", "carrier": false,
                    "policy": "optional", "since_secs": 10, "binds": 0,
                    "failed_attempts": 0
                },
                "stats": {}
            }
        ]
    });
    let mut app = app_with(Tab::Transports, data);
    let buf = testkit::render(110, 20, |frame, area| {
        super::transports::draw(frame, &mut app, area);
    });

    let end_of = |needle: &str| testkit::find(&buf, needle).map(|(x, _)| x + needle.len() as u16);

    // Same right edge for a two-character value and a six-character one, and
    // the header shares it.
    assert_eq!(end_of("up"), end_of("absent"));
    assert_eq!(end_of("up"), end_of("State"));
}

/// The Transports table's Tx and Rx columns show a packet count past seven
/// digits as a whole value.
///
/// The columns are seven cells wide, and a table cell clips what does not
/// fit, so a busy transport's ten-millionth packet used to read as its first
/// seven digits: 123456789 showed as `1234567`, a number a hundred times too
/// small. Counts that large are routine for a node that has been up a day.
#[test]
fn transports_tx_and_rx_show_a_large_packet_count_whole() {
    let data = json!({
        "transports": [{
            "transport_id": 1, "type": "udp", "state": "up", "mtu": 1472,
            "local_addr": "0.0.0.0:2121",
            "stats": { "packets_sent": 123456789u64, "packets_recv": 4294967296u64 }
        }]
    });
    let mut app = app_with(Tab::Transports, data);
    let buf = testkit::render(120, 20, |frame, area| {
        super::transports::draw(frame, &mut app, area);
    });

    let rows = testkit::lines(&buf);
    let row = rows.iter().find(|r| r.contains("0.0.0.0:2121")).unwrap();
    assert!(
        !row.contains("1234567"),
        "Tx clipped to its first digits: {row:?}"
    );
    assert!(
        !row.contains("4294967"),
        "Rx clipped to its first digits: {row:?}"
    );
    assert!(row.contains("123M"), "Tx: {row:?}");
    assert!(row.contains("4.29G"), "Rx: {row:?}");
    // Each value still sits under its header.
    let col_of = |needle: &str| testkit::find(&buf, needle).map(|(x, _)| x);
    assert_eq!(col_of("Tx"), col_of("123M"));
    assert_eq!(col_of("Rx"), col_of("4.29G"));
}

/// The Peers table's packet columns show a count past nine digits as a whole
/// value, rather than clipping it to its first nine digits.
#[test]
fn peers_packet_columns_show_a_large_count_whole() {
    let data = json!({
        "peers": [{
            "display_name": "alice", "npub": "npub1alice",
            "is_parent": false, "is_child": false,
            "transport_type": "udp", "transport_addr": "10.0.0.2:2121",
            "mmp": { "srtt_ms": 12.0, "lqi": 1.10 },
            "stats": { "packets_sent": 1234567890u64, "packets_recv": u64::MAX }
        }]
    });
    let buf = peers_buf(data, None);

    let rows = testkit::lines(&buf);
    let row = rows.iter().find(|r| r.contains("alice")).unwrap();
    assert!(!row.contains("123456789"), "Pkts Tx clipped: {row:?}");
    assert!(!row.contains("184467440"), "Pkts Rx clipped: {row:?}");
    assert!(row.contains("1.23G"), "Pkts Tx: {row:?}");
    assert!(row.contains("18.4E"), "Pkts Rx: {row:?}");
    let col_of = |needle: &str| testkit::find(&buf, needle).map(|(x, _)| x);
    assert_eq!(col_of("Pkts Tx"), col_of("1.23G"));
    assert_eq!(col_of("Pkts Rx"), col_of("18.4E"));
}

/// The Graphs by-peer list keeps its columns when a peer's name is longer
/// than the name field.
///
/// A host-map hostname or a configured alias can run past the 18-column
/// name field; padded with a bare `{:<18}` it pushed that row's unit, min,
/// max, last and n columns right of everyone else's.
#[test]
fn graphs_by_peer_columns_stay_aligned_with_a_long_peer_name() {
    let data = json!({
        "metric": "srtt_ms",
        "peers": [
            { "display_name": "gateway-west-lab-01.home", "values": [1.0, 2.0, 3.0] },
            { "display_name": "bob", "values": [1.0, 2.0, 3.0] }
        ]
    });
    let mut app = app_with(Tab::Graphs, data);
    app.graphs_mode = crate::app::GraphsMode::MetricByPeer;
    let buf = testkit::render(120, 24, |frame, area| {
        super::graphs::draw(frame, &mut app, area);
    });

    // The selected row carries a one-cell multibyte cursor glyph, so count
    // characters, not bytes, to get a cell column.
    let rows = testkit::lines(&buf);
    let col = |name: &str, label: &str| {
        let row = rows.iter().find(|r| r.contains(name)).unwrap();
        let byte = row.find(label).unwrap();
        row[..byte].chars().count()
    };
    assert_eq!(col("gateway-west", "min "), col("bob", "min "));
    assert_eq!(col("gateway-west", "n="), col("bob", "n="));
}

/// What is left of `row` once every whole `tokens` entry is taken out,
/// along with spaces, borders, the scrollbar and the selection glyph. Empty
/// when the row shows nothing but whole headers or whole values: a header or
/// value a column cut short is not among `tokens` and is left behind.
fn residue(row: &str, tokens: &[&str]) -> String {
    let mut tokens = tokens.to_vec();
    tokens.sort_by_key(|t| std::cmp::Reverse(t.chars().count()));
    let mut rest = row.to_string();
    for token in tokens {
        rest = rest.replace(token, " ");
    }
    rest.chars()
        .filter(|c| !c.is_whitespace() && !"│█║▶▸┌┐└┘─".contains(*c))
        .collect()
}

/// The first rendered row containing `needle`.
fn row_with(buf: &ratatui::buffer::Buffer, needle: &str) -> String {
    testkit::lines(buf)
        .into_iter()
        .find(|r| r.contains(needle))
        .unwrap_or_else(|| panic!("no row contains {needle:?}:\n{}", testkit::grid(buf)))
}

/// Every `labels` entry in `row` follows a space, so a value that fills its
/// padded field cannot run into the next label.
fn assert_labels_separated(row: &str, labels: &[&str]) {
    for label in labels {
        let at = row
            .find(label)
            .unwrap_or_else(|| panic!("{label:?} missing: {row:?}"));
        assert!(
            row[..at].ends_with(' '),
            "{label:?} runs into the value before it: {row:?}"
        );
    }
}

/// An MMP layer at the extremes the fields are sized for: ETX at its cap of
/// 100 and a round trip of `srtt` milliseconds, so the quality index is
/// `100 + srtt`.
fn extreme_layer(srtt: f64, quality_key: &str) -> serde_json::Value {
    json!({
        "srtt_ms": srtt, "smoothed_loss": 0.5, "smoothed_etx": 100.0,
        quality_key: 100.0 + srtt, "goodput_bps": 1.23e9, "path_mtu": 1280,
        "rtt_trend": "rising", "loss_trend": "stable", "etx_trend": "falling",
        "goodput_trend": "falling"
    })
}

/// The Performance tab's data with alice at a 900 ms round trip and bob at
/// ten seconds, in both panes.
fn extreme_mmp() -> serde_json::Value {
    json!({
        "peers": [
            { "display_name": "alice", "link_layer": extreme_layer(900.0, "lqi") },
            { "display_name": "bob", "link_layer": extreme_layer(10_000.0, "lqi") }
        ],
        "sessions": [
            { "display_name": "alice", "session_layer": extreme_layer(900.0, "sqi") },
            { "display_name": "bob", "session_layer": extreme_layer(10_000.0, "sqi") }
        ]
    })
}

/// Every label on a Performance-tab line follows a space, at the widest
/// values the fields hold: ETX 100 filled its six cells and ran into `lqi:`
/// (`etx: 100.00lqi:`), and a ten-second round trip fills the quality
/// field's eight cells and ran into `gp:` and `mtu:`.
#[test]
fn mmp_labels_keep_a_separator_when_a_value_fills_its_field() {
    let app = app_with(Tab::Mmp, extreme_mmp());
    let buf = testkit::render(120, 24, |frame, area| {
        super::mmp::draw(frame, &app, area);
    });
    let rows = testkit::lines(&buf);
    let link: Vec<&String> = rows.iter().filter(|r| r.contains("gp:")).collect();
    let session: Vec<&String> = rows.iter().filter(|r| r.contains("mtu:")).collect();
    assert_eq!(link.len(), 2, "{}", testkit::grid(&buf));
    assert_eq!(session.len(), 2, "{}", testkit::grid(&buf));
    for row in link {
        assert_labels_separated(row, &["srtt:", "loss:", "etx:", "lqi:", "gp:"]);
    }
    for row in session {
        assert_labels_separated(row, &["srtt:", "loss:", "etx:", "sqi:", "mtu:"]);
    }
    assert!(testkit::contains_row(&buf, "etx: 100.00 lqi: 10100.00 gp:"));
    assert!(testkit::contains_row(&buf, "sqi: 10100.00 mtu: 1280"));
}

/// At 80 columns the Performance tab's lines drop ETX, which the quality
/// index beside it already weighs in, and keep every other field whole
/// (`gp:` and the MTU were cut off the end). At 120 columns ETX stays.
#[test]
fn mmp_lines_fit_an_80_column_terminal_whole() {
    let app = app_with(Tab::Mmp, extreme_mmp());
    let narrow = testkit::render(80, 24, |frame, area| {
        super::mmp::draw(frame, &app, area);
    });
    let link = row_with(&narrow, "bob ");
    assert!(link.contains("srtt: 10000.0ms"), "{link:?}");
    assert!(link.contains("loss: 0.5000"), "{link:?}");
    assert!(link.contains("lqi: 10100.00"), "{link:?}");
    assert!(link.contains("gp: 1.23 GB/s"), "{link:?}");
    assert!(!link.contains("etx:"), "{link:?}");
    assert_labels_separated(&link, &["srtt:", "loss:", "lqi:", "gp:"]);
    let rows = testkit::lines(&narrow);
    let session = rows
        .iter()
        .filter(|r| r.contains("bob "))
        .nth(1)
        .unwrap_or_else(|| panic!("{}", testkit::grid(&narrow)));
    assert!(session.contains("sqi: 10100.00"), "{session:?}");
    assert!(session.contains("mtu: 1280"), "{session:?}");
    assert_labels_separated(session, &["srtt:", "loss:", "sqi:", "mtu:"]);

    let wide = testkit::render(120, 24, |frame, area| {
        super::mmp::draw(frame, &app, area);
    });
    assert!(row_with(&wide, "bob ").contains("etx: 100.00"));
}

/// Peers at the extremes: ETX 100, a round trip past 900 ms, a goodput in
/// GB/s and counts past a billion. alice's LQI is 2100.75.
fn extreme_peers() -> serde_json::Value {
    let peer = |name: &str, npub: &str, srtt: f64| {
        json!({
            "display_name": name, "npub": npub, "node_addr": format!("{name}00"),
            "is_parent": false, "is_child": false, "direction": "outbound",
            "transport_type": "udp", "transport_addr": "203.0.113.200:2121",
            "effective_depth": 3.25,
            "mmp": {
                "srtt_ms": srtt, "smoothed_loss": 0.5, "smoothed_etx": 100.0,
                "lqi": 100.0 + srtt, "goodput_bps": 1.23e9
            },
            "stats": { "packets_sent": 3456789012u64, "packets_recv": 3456789012u64 }
        })
    };
    json!({ "peers": [
        peer("alice", "npub1alicexxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 2000.75),
        peer("bob", "npub1bobxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 900.0),
    ]})
}

/// The Peers tab at `width` columns with the first peer selected.
fn peers_at(width: u16, data: serde_json::Value) -> ratatui::buffer::Buffer {
    let mut app = app_with(Tab::Peers, data);
    app.table_states
        .entry(Tab::Peers)
        .or_default()
        .select(Some(0));
    testkit::render(width, 12, |frame, area| {
        super::peers::draw(frame, &mut app, area);
    })
}

const PEERS_HEADERS: [&str; 11] = [
    "Name",
    "Npub",
    "Transport",
    "Dir",
    "SRTT",
    "Loss",
    "LQI",
    "EffD",
    "Goodput",
    "Pkts Tx",
    "Pkts Rx",
];

/// At 80 columns the Peers table shows no header or value cut short: it
/// keeps the name and the link metrics and drops the npub, the packet
/// counts and the transport, which the detail pane shows whole. At 140 it
/// keeps every column, as before.
#[test]
fn peers_table_cuts_no_header_or_value_at_80_columns() {
    let values = [
        "alice",
        "npub1alicexxxxx...",
        "udp/203.0.113.200:2121",
        "out",
        "2000.8",
        "0.500",
        "2101",
        "3.25",
        "1.23 GB/s",
        "3.46G",
    ];
    for width in [80, 140] {
        let buf = peers_at(width, extreme_peers());
        let header = row_with(&buf, "Name");
        assert_eq!(residue(&header, &PEERS_HEADERS), "", "{width}: {header:?}");
        let row = row_with(&buf, "alice");
        assert_eq!(residue(&row, &values), "", "{width}: {row:?}");
        for kept in ["Name", "SRTT", "Loss", "LQI", "Goodput"] {
            assert!(header.contains(kept), "{width}: {kept} dropped: {header:?}");
        }
    }
    let wide = row_with(&peers_at(140, extreme_peers()), "Name");
    for header in PEERS_HEADERS {
        assert!(wide.contains(header), "140: {header} dropped: {wide:?}");
    }
}

/// The Peers table beside its detail pane keeps whole columns too, rather
/// than shrinking every column to a sliver.
#[test]
fn peers_table_beside_its_detail_cuts_no_header_or_value() {
    for width in [80, 140] {
        let mut app = app_with(Tab::Peers, extreme_peers());
        app.table_states
            .entry(Tab::Peers)
            .or_default()
            .select(Some(0));
        app.detail_view = Some(crate::app::DetailView { scroll: 0 });
        let buf = testkit::render(width, 12, |frame, area| {
            super::peers::draw(frame, &mut app, area);
        });
        // The table is the left 40% of the screen.
        let table_cells = usize::from(width) * 40 / 100;
        let header: String = row_with(&buf, "Name").chars().take(table_cells).collect();
        assert_eq!(residue(&header, &PEERS_HEADERS), "", "{width}: {header:?}");
        assert!(header.contains("LQI"), "{width}: {header:?}");
    }
}

/// The Sessions table at `width` columns, the first session selected.
fn sessions_at(width: u16) -> ratatui::buffer::Buffer {
    let session = |name: &str, srtt: f64| {
        json!({
            "display_name": name, "remote_addr": format!("aaaa0000{name}"),
            "state": "established", "is_initiator": true,
            "mmp": {
                "srtt_ms": srtt, "smoothed_loss": 0.5, "smoothed_etx": 100.0,
                "sqi": 100.0 + srtt, "path_mtu": 1280
            }
        })
    };
    let data = json!({ "sessions": [session("alice", 2000.75), session("bob", 900.0)] });
    let mut app = app_with(Tab::Sessions, data);
    app.table_states
        .entry(Tab::Sessions)
        .or_default()
        .select(Some(0));
    testkit::render(width, 10, |frame, area| {
        super::sessions::draw(frame, &mut app, area);
    })
}

/// At 80 columns the Sessions table shows no header or value cut short
/// (`establishe`, `Path M`, `Last A` were): it drops the remote address,
/// which the name already identifies, and the role. At 140 it keeps every
/// column.
#[test]
fn sessions_table_cuts_no_header_or_value_at_80_columns() {
    let headers = [
        "Name",
        "Remote Addr",
        "State",
        "Role",
        "SRTT",
        "Loss",
        "SQI",
        "Path MTU",
        "Last Activity",
    ];
    let values = [
        "alice",
        "aaaa000...",
        "established",
        "init",
        "2000.8",
        "0.500",
        "2101",
        "1280",
        "-",
    ];
    for width in [80, 140] {
        let buf = sessions_at(width);
        let header = row_with(&buf, "Name");
        assert_eq!(residue(&header, &headers), "", "{width}: {header:?}");
        let row = row_with(&buf, "alice");
        assert_eq!(residue(&row, &values), "", "{width}: {row:?}");
        for kept in [
            "Name",
            "State",
            "SRTT",
            "Loss",
            "SQI",
            "Path MTU",
            "Last Activity",
        ] {
            assert!(header.contains(kept), "{width}: {kept} dropped: {header:?}");
        }
    }
    let wide = row_with(&sessions_at(140), "Name");
    for header in headers {
        assert!(wide.contains(header), "140: {header} dropped: {wide:?}");
    }
}

/// At 80 columns the Transports table's first column holds its header and
/// a tor transport's label whole (`Transport /` and `tor(socks` were cut).
#[test]
fn transports_table_cuts_no_header_or_value_at_80_columns() {
    let data = json!({
        "transports": [
            {
                "transport_id": 1, "type": "udp", "state": "up", "mtu": 1472,
                "local_addr": "0.0.0.0:2121",
                "stats": { "packets_sent": 3456789012u64, "packets_recv": 3456789012u64 }
            },
            {
                "transport_id": 2, "type": "tor", "tor_mode": "socks5", "state": "up",
                "mtu": 1400, "stats": {}
            },
            {
                "transport_id": 3, "type": "ethernet", "state": "up", "mtu": 1497,
                "name": "lan",
                "interface": {
                    "name": "br-lan", "presence": "present", "carrier": true,
                    "policy": "required", "since_secs": 60, "binds": 1,
                    "failed_attempts": 0
                },
                "stats": {}
            }
        ]
    });
    let headers = [
        "Transport / Link",
        "Instance",
        "Bound to",
        "State",
        "Peer",
        "Tx",
        "Rx",
    ];
    for width in [80, 140] {
        let mut app = app_with(Tab::Transports, data.clone());
        app.table_states
            .entry(Tab::Transports)
            .or_default()
            .select(Some(0));
        let buf = testkit::render(width, 10, |frame, area| {
            super::transports::draw(frame, &mut app, area);
        });
        let header = row_with(&buf, "Instance");
        assert_eq!(residue(&header, &headers), "", "{width}: {header:?}");
        for (needle, values) in [
            ("udp", &["udp", "0.0.0.0:2121", "up", "3.46G"][..]),
            ("tor(", &["tor(socks5)", "up", "-"][..]),
            ("ethernet", &["ethernet", "lan", "br-lan", "up", "-"][..]),
        ] {
            let row = row_with(&buf, needle);
            assert_eq!(residue(&row, values), "", "{width}: {row:?}");
        }
    }
}

/// Peers' LQI and Sessions' SQI columns are six cells, so two decimals at
/// 1000 or more lost the last digit without showing it (2100.75 read as
/// `2100.7`). A value that large is shown rounded to a whole number.
#[test]
fn lqi_and_sqi_columns_show_a_value_past_1000_rounded_rather_than_cut() {
    let peers = peers_at(140, extreme_peers());
    let row = row_with(&peers, "alice");
    assert!(!row.contains("2100.7"), "LQI cut: {row:?}");
    let col_of =
        |buf: &ratatui::buffer::Buffer, needle: &str| testkit::find(buf, needle).map(|(x, _)| x);
    assert_eq!(col_of(&peers, "LQI"), col_of(&peers, "2101"));
    // bob's LQI is exactly 1000: past the threshold, so whole.
    assert!(row_with(&peers, "bob").contains(" 1000 "));

    let sessions = sessions_at(140);
    let row = row_with(&sessions, "alice");
    assert!(!row.contains("2100.7"), "SQI cut: {row:?}");
    assert_eq!(col_of(&sessions, "SQI"), col_of(&sessions, "2101"));
}

/// The NAT mapping a gateway detail test selects: a full npub DNS name, a
/// full mesh address, a year-old mapping last referenced a year ago.
fn long_mapping() -> serde_json::Value {
    json!({
        "virtual_ip": "100.64.255.254",
        "dns_name": "npub1sx42mj99aql52aklsg70y2jmr95u7uz2p40k769aw46ppjv302kqkhmu5r.fips",
        "mesh_addr": "fd12:3456:789a:bcde:f012:3456:789a:bcde",
        "node_addr": "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
        "state": "Active", "sessions": 123456, "age_secs": 31_536_000,
        "last_ref_secs": 31_536_000, "used": true
    })
}

/// An app on the Gateway tab with two mappings, its first selected and its
/// detail open.
fn gateway_detail_app() -> crate::app::App {
    let mut app = app_with(
        Tab::Gateway,
        json!({ "pool_total": 65534, "pool_allocated": 2, "nat_mappings": 2 }),
    );
    app.gateway_running = true;
    let mut other = long_mapping();
    other["virtual_ip"] = json!("100.64.0.1");
    app.gateway_mappings = Some(json!({ "mappings": [long_mapping(), other] }));
    app.table_states
        .entry(Tab::Gateway)
        .or_default()
        .select(Some(0));
    app.detail_view = Some(crate::app::DetailView { scroll: 0 });
    app
}

/// The Gateway tab at `width` columns with its first mapping selected and
/// its detail open.
fn gateway_detail_at(width: u16) -> ratatui::buffer::Buffer {
    let mut app = gateway_detail_app();
    testkit::render(width, 50, |frame, area| {
        super::gateway::draw(frame, &mut app, area);
    })
}

/// The lines of the mapping detail for `long_mapping`, each of which must
/// show whole.
fn gateway_detail_lines() -> Vec<String> {
    let m = long_mapping();
    vec![
        "Virtual IP: 100.64.255.254".to_string(),
        m["dns_name"].as_str().unwrap().to_string(),
        format!("Mesh Addr: {}", m["mesh_addr"].as_str().unwrap()),
        format!("Node Addr: {}", m["node_addr"].as_str().unwrap()),
        "State: Active".to_string(),
        "Used: yes".to_string(),
        "Sessions: 123456".to_string(),
        "Age: 365d 0h 0m 0s".to_string(),
        "Last Ref: 365d 0h 0m 0s ago".to_string(),
    ]
}

/// Enter on a NAT mapping opens a detail pane showing every field of the
/// mapping whole, beside the table on a wide terminal and under it on an
/// 80-column one. It drew nothing before.
#[test]
fn gateway_detail_shows_every_field_of_the_mapping_whole() {
    for width in [80, 140] {
        let buf = gateway_detail_at(width);
        assert!(testkit::contains_row(&buf, "Mapping Detail"), "{width}");
        for line in gateway_detail_lines() {
            assert!(
                testkit::contains_row(&buf, &line),
                "{width}: {line:?} missing:\n{}",
                testkit::grid(&buf)
            );
        }
    }
}

/// The mapping table keeps whole values: `Last Ref` read `31536000s ag`.
#[test]
fn gateway_last_ref_column_is_not_cut() {
    let mut app = app_with(Tab::Gateway, json!({ "pool_total": 10 }));
    app.gateway_running = true;
    app.gateway_mappings = Some(json!({ "mappings": [long_mapping()] }));
    let buf = testkit::render(140, 30, |frame, area| {
        super::gateway::draw(frame, &mut app, area);
    });
    let row = row_with(&buf, "100.64.255.254");
    assert!(row.contains("365d 0h ago"), "{row:?}");
}

/// On a short terminal the whole screen still shows every field of the
/// selected mapping without scrolling: the summary gives up its rows to the
/// detail. At 80x24 the detail stacked under the table showed only the
/// virtual IP before.
#[test]
fn gateway_detail_shows_every_field_unscrolled_on_a_short_terminal() {
    for (width, height) in [(80, 24), (100, 30), (120, 24)] {
        let mut app = gateway_detail_app();
        let buf = testkit::render(width, height, |frame, _| super::draw(frame, &mut app));
        for line in gateway_detail_lines() {
            assert!(
                testkit::contains_row(&buf, &line),
                "{width}x{height}: {line:?} missing:\n{}",
                testkit::grid(&buf)
            );
        }
        assert!(
            testkit::contains_row(&buf, "\u{25b6} 100.64.255.254"),
            "{width}x{height}: the selected mapping's table row:\n{}",
            testkit::grid(&buf)
        );
    }
}

/// A tall terminal keeps the summary above the table and the detail.
#[test]
fn gateway_detail_keeps_the_summary_on_a_tall_terminal() {
    for width in [80, 140] {
        let mut app = gateway_detail_app();
        let buf = testkit::render(width, 50, |frame, _| super::draw(frame, &mut app));
        assert!(
            testkit::contains_row(&buf, "Pool Utilization"),
            "{width}:\n{}",
            testkit::grid(&buf)
        );
        assert!(testkit::contains_row(&buf, "Mapping Detail"), "{width}");
    }
}

/// The Sessions column goes through `format_count`, as the README asks of a
/// counter in a table column: the u64 maximum read `1844674407` before.
#[test]
fn gateway_sessions_column_holds_any_count() {
    let mut app = app_with(Tab::Gateway, json!({ "pool_total": 10 }));
    app.gateway_running = true;
    let mut m = long_mapping();
    m["sessions"] = json!(u64::MAX);
    app.gateway_mappings = Some(json!({ "mappings": [m] }));
    let buf = testkit::render(140, 30, |frame, area| {
        super::gateway::draw(frame, &mut app, area);
    });
    let row = row_with(&buf, "100.64.255.254");
    assert!(!row.contains("1844674407"), "{row:?}");
    assert!(
        row.contains(&format!(" {} ", super::helpers::format_count(u64::MAX))),
        "{row:?}"
    );
}

/// A path's state in the Npub column is cut with an ellipsis like the
/// label and address beside it: `probing,remote,backup` read
/// `probing,remote,backu` at 140 and 200 columns.
#[test]
fn peers_path_state_in_the_npub_column_is_cut_with_an_ellipsis() {
    let mut backup = path_entry(2, "wifi", "udp", "10.0.1.2:2121", "probing", false, None);
    backup["remote_active"] = json!(true);
    backup["role"] = json!("backup");
    let data = json!({
        "peers": [{
            "display_name": "alice", "npub": "npub1alice",
            "is_parent": false, "is_child": false,
            "transport_type": "udp", "transport_addr": "10.0.0.2:2121",
            "paths": [
                path_entry(1, "cable", "udp", "10.0.0.2:2121", "live", true, Some(12)),
                backup
            ]
        }]
    });
    for width in [140, 200] {
        let buf = peers_at(width, data.clone());
        let row = row_with(&buf, "\u{2514}\u{2500} wifi");
        let at = row.find("probing").expect("state shown");
        let cell = row[at..].split(' ').next().unwrap();
        assert!(
            cell == "probing,remote,backup" || cell.ends_with('\u{2026}'),
            "{width}: state cut mid-word: {row:?}"
        );
    }
}
