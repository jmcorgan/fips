use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{
    Block, Borders, Cell, Paragraph, Row, Scrollbar, ScrollbarOrientation, ScrollbarState, Table,
    TableState,
};

use crate::app::{App, Tab};

use super::helpers;

pub fn draw(frame: &mut Frame, app: &mut App, area: Rect) {
    let peers = sorted(app);
    let row_count = peers.len();

    if app.detail_view.is_some() {
        // Split: left 40% table, right 60% detail
        let chunks = Layout::horizontal([Constraint::Percentage(40), Constraint::Percentage(60)])
            .split(area);

        draw_table(frame, app, chunks[0], &peers, row_count);
        draw_detail(frame, app, chunks[1], &peers);
    } else {
        draw_table(frame, app, area, &peers, row_count);
    }
}

/// The stable key of each peer row, in display order: its npub, or its node
/// address when the row has no npub.
pub(super) fn row_keys(app: &App) -> Vec<String> {
    sorted(app)
        .iter()
        .map(|p| helpers::entry_key(p, &["npub", "node_addr"]))
        .collect()
}

/// Get peers grouped by role (parent -> STP children -> other), and within
/// each group sorted by LQI ascending (best first). Peers without LQI sort
/// last within their group. This is the displayed order the Peers
/// selection indexes, which the disconnect confirmation also reads.
pub(crate) fn sorted(app: &App) -> Vec<serde_json::Value> {
    let mut peers = app
        .data
        .get(&Tab::Peers)
        .and_then(|v| v.get("peers"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    peers.sort_by(|a, b| {
        // Primary key: role group. Secondary key: LQI ascending.
        helpers::group_rank(a)
            .cmp(&helpers::group_rank(b))
            .then_with(|| {
                let lqi_a = a
                    .get("mmp")
                    .and_then(|m| m.get("lqi"))
                    .and_then(|v| v.as_f64());
                let lqi_b = b
                    .get("mmp")
                    .and_then(|m| m.get("lqi"))
                    .and_then(|v| v.as_f64());
                match (lqi_a, lqi_b) {
                    (Some(a), Some(b)) => a.partial_cmp(&b).unwrap_or(std::cmp::Ordering::Equal),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                }
            })
    });

    peers
}

/// The table's columns, in order.
const HEADERS: [&str; 11] = [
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

const WIDTHS: [Constraint; 11] = [
    Constraint::Min(20),    // Name (wide enough for the group labels)
    Constraint::Length(20), // Npub (truncated; full form in the detail view)
    Constraint::Min(20),    // Transport
    Constraint::Length(4),  // Dir
    Constraint::Length(8),  // SRTT
    Constraint::Length(7),  // Loss
    Constraint::Length(6),  // LQI: at most six cells (`format_quality`)
    Constraint::Length(6),  // EffD
    Constraint::Length(10), // Goodput
    Constraint::Length(9),  // Pkts Tx: at most six cells (`format_count`)
    Constraint::Length(9),  // Pkts Rx
];

/// The order columns are kept in when the table is narrower than all of
/// them (`helpers::fit_columns`), lowest first. The name identifies the
/// peer. LQI is the order the table is sorted in and sums up the link,
/// then come the metrics it is made of and goodput. Direction and
/// effective depth are short. The transport's address rarely fits a narrow
/// column, and the packet counts and the npub repeat what the detail pane
/// shows whole, the npub naming the same peer the name does.
const RANKS: [u8; 11] = [0, 10, 7, 5, 2, 3, 1, 6, 4, 8, 9];

/// Index of the Npub column in `HEADERS`.
const NPUB: usize = 1;

fn draw_table(
    frame: &mut Frame,
    app: &mut App,
    area: Rect,
    peers: &[serde_json::Value],
    row_count: usize,
) {
    let kept = helpers::fit_columns(
        &WIDTHS,
        &RANKS,
        area.width.saturating_sub(helpers::TABLE_CHROME),
    );
    let widths = helpers::pick(WIDTHS.to_vec(), &kept);
    // A name or transport longer than its column is cut with an ellipsis,
    // rather than clipped without a sign. The selection column is counted
    // only when a row is selected, as the table counts it.
    let peer_sel = app.table_states.get(&Tab::Peers).and_then(|s| s.selected());
    let chrome = if peer_sel.is_some() { 4 } else { 2 };
    let cells = helpers::column_widths(&widths, area.width.saturating_sub(chrome));
    let cell_width = |col: usize| kept.iter().position(|&k| k == col).map_or(0, |i| cells[i]);
    let (name_width, transport_width) = (cell_width(0), cell_width(2));
    let path_widths = (name_width, cell_width(NPUB), transport_width);
    let show_npub = kept.contains(&NPUB);

    let header = Row::new(helpers::pick(HEADERS.map(Cell::from).to_vec(), &kept)).style(
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    );

    // Build the grouped display: a styled label row before each non-empty
    // group, the group's peer rows, and a blank separator before the next
    // group. A peer with more than one path is drawn as a tree: one child
    // row per path carries the path's own Transport, SRTT and LQI, and the
    // peer row keeps the link-level columns (Dir, Loss, EffD, Goodput and the
    // packet counts). A peer with one path, or a row from a daemon that sends
    // no `paths`, stays one line. `peer_display_idx[p]` is the display-row
    // index of sorted peer `p`, so the stored peer-index selection (used by
    // detail + navigation) can be translated to the display row to highlight,
    // and the cursor only ever lands on peer rows.
    let mut rows: Vec<Row> = Vec::new();
    let mut peer_display_idx: Vec<usize> = Vec::with_capacity(peers.len());
    let mut last_group: Option<u8> = None;
    let group_label_style = Style::default()
        .fg(Color::Yellow)
        .add_modifier(Modifier::BOLD);
    for peer in peers.iter() {
        let g = helpers::group_rank(peer);
        if last_group != Some(g) {
            if last_group.is_some() {
                rows.push(Row::new(vec![Cell::from("")]));
            }
            rows.push(Row::new(vec![Cell::from(helpers::group_label(g))]).style(group_label_style));
            last_group = Some(g);
        }

        let name = helpers::str_field(peer, "display_name");
        let npub = helpers::str_field(peer, "npub");
        let is_parent = peer
            .get("is_parent")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let is_child = peer
            .get("is_child")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        // Transport: "type/addr" (e.g., "udp/1.2.3.4:2121"). A one-path
        // peer's comes from its path, since the row's own `transport_type`
        // names the link's original transport, which after a switch may not
        // be the one the address beside it is on.
        let paths = peer_paths(peer);
        let multi = paths.len() > 1;
        let transport = match paths.as_slice() {
            [one] => type_addr(one, "transport_type", "addr"),
            _ => type_addr(peer, "transport_type", "transport_addr"),
        };

        let dir = peer
            .get("direction")
            .and_then(|v| v.as_str())
            .map(|d| match d {
                "inbound" => "in",
                "outbound" => "out",
                other => other,
            })
            .unwrap_or("-");
        let srtt = helpers::nested_f64(peer, "mmp", "srtt_ms", 1);
        let loss = helpers::nested_f64_prefer(peer, "mmp", "smoothed_loss", "loss_rate", 3);
        let lqi = helpers::nested_quality(peer, "mmp", "lqi");
        let eff_depth = helpers::opt_f64_field(peer, "effective_depth", 2);
        let goodput = helpers::nested_throughput(peer, "mmp", "goodput_bps");
        let pkts_tx = nested_count(peer, "packets_sent");
        let pkts_rx = nested_count(peer, "packets_recv");

        // Tree role colorization
        let row_style = if is_parent {
            Style::default().fg(Color::Magenta)
        } else if is_child {
            Style::default().fg(Color::Cyan)
        } else {
            Style::default()
        };

        // With more than one path, the per-path columns move to the child
        // rows; Loss is the link's and stays.
        let (transport, srtt, lqi) = if multi {
            (String::new(), String::new(), String::new())
        } else {
            (transport, srtt, lqi)
        };

        peer_display_idx.push(rows.len());
        rows.push(
            Row::new(helpers::pick(
                vec![
                    Cell::from(helpers::ellipsize(name, name_width)),
                    Cell::from(helpers::truncate_hex(npub, 18)),
                    Cell::from(helpers::ellipsize(&transport, transport_width)),
                    Cell::from(dir.to_string()),
                    Cell::from(srtt),
                    Cell::from(loss),
                    Cell::from(lqi),
                    Cell::from(eff_depth),
                    Cell::from(goodput),
                    Cell::from(pkts_tx),
                    Cell::from(pkts_rx),
                ],
                &kept,
            ))
            .style(row_style),
        );

        // One child row per path, tree-drawn under the peer:
        //   peer
        //    ├─ cable   active   udp/10.0.0.2:2121
        //    └─ wifi    live     udp/10.0.1.2:2121
        if multi {
            for (i, path) in paths.iter().enumerate() {
                let branch = if i + 1 == paths.len() {
                    "└─"
                } else {
                    "├─"
                };
                rows.push(path_row(path, branch, &kept, show_npub, path_widths));
            }
        }
    }

    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" Peers ({}) ", row_count)),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

    // The stored selection is the *peer* index (used by detail + navigation);
    // translate it to the display row so the highlight lands on the peer's row
    // and the cursor never sits on a label or blank separator.
    let mut display_state = TableState::default();
    if let Some(p) = peer_sel
        && let Some(&disp) = peer_display_idx.get(p)
    {
        display_state.select(Some(disp));
    }
    frame.render_stateful_widget(table, area, &mut display_state);

    // Scrollbar tracks the peer position within the peer count.
    if row_count > 0 {
        let selected = peer_sel.unwrap_or(0);
        let mut scrollbar_state = ScrollbarState::new(row_count).position(selected);
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None),
            area,
            &mut scrollbar_state,
        );
    }
}

/// A `stats` counter of a peer row, compacted to fit its column, or `-`.
fn nested_count(peer: &serde_json::Value, key: &str) -> String {
    peer.get("stats")
        .and_then(|s| s.get(key))
        .and_then(|v| v.as_u64())
        .map(helpers::format_count)
        .unwrap_or_else(|| "-".into())
}

/// `type/addr` from the two keys of `value`, either alone when the other is
/// missing, and `-` when both are.
fn type_addr(value: &serde_json::Value, type_key: &str, addr_key: &str) -> String {
    let t_type = value.get(type_key).and_then(|v| v.as_str()).unwrap_or("");
    let t_addr = value.get(addr_key).and_then(|v| v.as_str()).unwrap_or("");
    if t_type.is_empty() && t_addr.is_empty() {
        "-".to_string()
    } else if t_type.is_empty() {
        t_addr.to_string()
    } else if t_addr.is_empty() {
        t_type.to_string()
    } else {
        format!("{t_type}/{t_addr}")
    }
}

/// The `paths` array of a `show_peers` row, one entry per path the link
/// holds. Empty for a row from a daemon that does not send it.
fn peer_paths(peer: &serde_json::Value) -> Vec<serde_json::Value> {
    peer.get("paths")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
}

/// The transport a path runs over: its configured instance name, else its
/// type, else `#<id>` when the transport is gone.
fn path_label(path: &serde_json::Value) -> String {
    let name = path.get("transport").and_then(|v| v.as_str());
    let t_type = path.get("transport_type").and_then(|v| v.as_str());
    match (name, t_type) {
        (Some(n), _) if !n.is_empty() => n.to_string(),
        (_, Some(t)) if !t.is_empty() => t.to_string(),
        _ => format!("#{}", helpers::u64_field(path, "transport_id")),
    }
}

/// A path's state as shown: `active` for the path this node sends on, else
/// its state, then `,pinned` when the operator's pin names it, `,remote`
/// when the peer said it sends on it, and `,backup` for a backup transport.
fn state_label(path: &serde_json::Value) -> String {
    let flag = |key: &str| path.get(key).and_then(|v| v.as_bool()).unwrap_or(false);
    let active = flag("active");
    let mut label = if active {
        "active".to_string()
    } else {
        helpers::str_field(path, "state").to_string()
    };
    if flag("pinned") {
        label.push_str(",pinned");
    }
    if flag("remote_active") && !active {
        label.push_str(",remote");
    }
    if path.get("role").and_then(|v| v.as_str()) == Some("backup") {
        label.push_str(",backup");
    }
    label
}

/// A path's child row under its peer, cut to the `kept` columns. The path's
/// own round trip and score fill the SRTT and LQI columns; the link-level
/// columns stay blank here, since the peer row above carries them. The
/// path's state sits in the Npub column, or after its label in the name
/// column when the Npub column is dropped. The label, the state and the
/// address are cut with an ellipsis to the column widths given. The active
/// path is green, a live standby dim, an unproven (probing) one yellow and a
/// failing one red.
fn path_row(
    path: &serde_json::Value,
    branch: &str,
    kept: &[usize],
    show_npub: bool,
    (name_width, npub_width, transport_width): (usize, usize, usize),
) -> Row<'static> {
    let active = path
        .get("active")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let state = helpers::str_field(path, "state");
    let style = if active {
        Style::default().fg(Color::Green)
    } else if state == "probing" {
        Style::default().fg(Color::Yellow)
    } else if state == "suspect" || state == "dead" {
        Style::default().fg(Color::Red)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let rtt = path
        .get("last_rtt_ms")
        .and_then(|v| v.as_u64())
        .map(|ms| ms.to_string())
        .unwrap_or_else(|| "-".to_string());
    let label = if show_npub {
        format!(" {branch} {}", path_label(path))
    } else {
        format!(" {branch} {} {}", path_label(path), state_label(path))
    };
    let score = path
        .get("score")
        .and_then(|v| v.as_f64())
        .map(helpers::format_quality)
        .unwrap_or_else(|| "\u{2014}".into());
    let cells = vec![
        Cell::from(helpers::ellipsize(&label, name_width)),
        Cell::from(helpers::ellipsize(&state_label(path), npub_width)),
        Cell::from(helpers::ellipsize(
            &type_addr(path, "transport_type", "addr"),
            transport_width,
        )),
        Cell::from(""),
        Cell::from(rtt),
        Cell::from(""),
        Cell::from(score),
        Cell::from(""),
        Cell::from(""),
        Cell::from(""),
        Cell::from(""),
    ];
    Row::new(helpers::pick(cells, kept)).style(style)
}

fn draw_detail(frame: &mut Frame, app: &App, area: Rect, peers: &[serde_json::Value]) {
    let state = app.table_states.get(&Tab::Peers);
    let selected = state.and_then(|s| s.selected()).unwrap_or(0);

    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Peer Detail ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let Some(peer) = peers.get(selected) else {
        let msg = Paragraph::new("  No peer selected").style(Style::default().fg(Color::DarkGray));
        frame.render_widget(msg, inner);
        return;
    };

    let has_tree = peer
        .get("has_tree_position")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let has_bloom = peer
        .get("has_bloom_filter")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_parent = peer
        .get("is_parent")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_child = peer
        .get("is_child")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let tree_role = if is_parent {
        "parent"
    } else if is_child {
        "child"
    } else {
        "peer"
    };

    let mut lines: Vec<Line> = vec![
        // Identity
        helpers::section_header("Identity"),
        helpers::kv_line("Name", helpers::str_field(peer, "display_name")),
        helpers::kv_line("Node Addr", helpers::str_field(peer, "node_addr")),
        helpers::kv_line("Npub", helpers::str_field(peer, "npub")),
        helpers::kv_line("IPv6 Addr", helpers::str_field(peer, "ipv6_addr")),
        helpers::kv_line("Tree Role", tree_role),
        Line::from(""),
        // Connection
        helpers::section_header("Connection"),
        helpers::kv_line("Connectivity", helpers::str_field(peer, "connectivity")),
        helpers::kv_line("Link ID", &helpers::u64_field(peer, "link_id")),
        helpers::kv_line(
            "Direction",
            peer.get("direction")
                .and_then(|v| v.as_str())
                .unwrap_or("-"),
        ),
    ];
    if let Some(addr) = peer.get("transport_addr").and_then(|v| v.as_str()) {
        lines.push(helpers::kv_line("Transport Addr", addr));
    }
    if let Some(t_type) = peer.get("transport_type").and_then(|v| v.as_str()) {
        lines.push(helpers::kv_line("Transport Type", t_type));
    }
    // Link details (cross-referenced)
    let link_id = peer.get("link_id").and_then(|v| v.as_u64());
    let link = lookup_link(app, link_id);
    if let Some(ref link) = link {
        lines.push(helpers::kv_line(
            "Link State",
            helpers::str_field(link, "state"),
        ));
    }
    lines.extend([
        helpers::kv_line(
            "Authenticated",
            &helpers::format_elapsed_ms(
                peer.get("authenticated_at_ms")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
            ),
        ),
        helpers::kv_line(
            "Last Seen",
            &helpers::format_elapsed_ms(
                peer.get("last_seen_ms")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
            ),
        ),
        Line::from(""),
    ]);

    // Transport info (cross-referenced from link -> transport)
    if let Some(transport) = link.as_ref().and_then(|l| lookup_transport(app, l)) {
        lines.push(helpers::section_header("Transport"));
        lines.push(helpers::kv_line(
            "Type",
            helpers::str_field(&transport, "type"),
        ));
        if let Some(name) = transport.get("name").and_then(|v| v.as_str()) {
            lines.push(helpers::kv_line("Name", name));
        }
        lines.push(helpers::kv_line(
            "MTU",
            &helpers::u64_field(&transport, "mtu"),
        ));
        if let Some(addr) = transport.get("local_addr").and_then(|v| v.as_str()) {
            lines.push(helpers::kv_line("Local Addr", addr));
        }
        lines.push(helpers::kv_line(
            "State",
            helpers::str_field(&transport, "state"),
        ));
        lines.push(Line::from(""));
    }

    // Every path the link holds, in the path set's order.
    let paths = peer_paths(peer);
    if !paths.is_empty() {
        lines.push(helpers::section_header("Paths"));
        for path in &paths {
            lines.push(helpers::kv_line(
                &path_label(path),
                &format!(
                    "{}  {}",
                    type_addr(path, "transport_type", "addr"),
                    state_label(path)
                ),
            ));
            let rtt = |key: &str| {
                path.get(key)
                    .and_then(|v| v.as_u64())
                    .map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| "-".to_string())
            };
            lines.push(Line::from(format!(
                "      rtt {} min {} n={}  etx {}  score {}",
                rtt("last_rtt_ms"),
                rtt("min_rtt_ms"),
                helpers::u64_field(path, "rtt_samples"),
                helpers::opt_f64_field(path, "etx", 2),
                helpers::opt_f64_field(path, "score", 2),
            )));
        }
        lines.push(Line::from(""));
    }

    lines.extend([
        // Tree & Bloom
        helpers::section_header("Tree / Bloom"),
        helpers::kv_line("Tree Position", if has_tree { "yes" } else { "no" }),
    ]);
    if let Some(depth) = peer.get("tree_depth").and_then(|v| v.as_u64()) {
        lines.push(helpers::kv_line("Tree Depth", &depth.to_string()));
    }
    lines.push(helpers::kv_line(
        "Effective Depth",
        &helpers::opt_f64_field(peer, "effective_depth", 2),
    ));
    lines.extend([
        helpers::kv_line("Bloom Filter", if has_bloom { "yes" } else { "no" }),
        helpers::kv_line("Filter Seq", &helpers::u64_field(peer, "filter_sequence")),
        Line::from(""),
        // Stats
        helpers::section_header("Link Stats"),
        helpers::kv_line(
            "Pkts Sent",
            &helpers::nested_u64(peer, "stats", "packets_sent"),
        ),
        helpers::kv_line(
            "Pkts Recv",
            &helpers::nested_u64(peer, "stats", "packets_recv"),
        ),
        helpers::kv_line(
            "Bytes Sent",
            &helpers::format_bytes(
                peer.get("stats")
                    .and_then(|s| s.get("bytes_sent"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
            ),
        ),
        helpers::kv_line(
            "Bytes Recv",
            &helpers::format_bytes(
                peer.get("stats")
                    .and_then(|s| s.get("bytes_recv"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
            ),
        ),
        Line::from(""),
    ]);

    // MMP (if present)
    if peer.get("mmp").is_some() {
        lines.push(helpers::section_header("MMP Metrics"));
        lines.push(helpers::kv_line(
            "Mode",
            &helpers::nested_str(peer, "mmp", "mode"),
        ));
        lines.push(helpers::kv_line(
            "SRTT",
            &format!("{}ms", helpers::nested_f64(peer, "mmp", "srtt_ms", 1)),
        ));
        lines.push(helpers::kv_line(
            "Loss Rate",
            &helpers::nested_f64_prefer(peer, "mmp", "smoothed_loss", "loss_rate", 4),
        ));
        lines.push(helpers::kv_line(
            "ETX",
            &helpers::nested_f64_prefer(peer, "mmp", "smoothed_etx", "etx", 2),
        ));
        lines.push(helpers::kv_line(
            "LQI",
            &helpers::nested_f64(peer, "mmp", "lqi", 2),
        ));
        lines.push(helpers::kv_line(
            "Goodput",
            &helpers::nested_throughput(peer, "mmp", "goodput_bps"),
        ));
        lines.push(helpers::kv_line(
            "Delivery Fwd",
            &helpers::nested_f64(peer, "mmp", "delivery_ratio_forward", 3),
        ));
        lines.push(helpers::kv_line(
            "Delivery Rev",
            &helpers::nested_f64(peer, "mmp", "delivery_ratio_reverse", 3),
        ));
    }

    let detail_scroll = app.detail_view.as_ref().map(|d| d.scroll).unwrap_or(0);
    let paragraph = Paragraph::new(lines).scroll((detail_scroll, 0));
    frame.render_widget(paragraph, inner);
}

/// Look up the link for a peer by link_id.
fn lookup_link(app: &App, link_id: Option<u64>) -> Option<serde_json::Value> {
    let link_id = link_id?;
    let links = app.data.get(&Tab::Links)?;
    links
        .get("links")?
        .as_array()?
        .iter()
        .find(|l| l.get("link_id").and_then(|v| v.as_u64()) == Some(link_id))
        .cloned()
}

/// Look up transport info by chaining: link -> transport_id -> transport.
fn lookup_transport(app: &App, link: &serde_json::Value) -> Option<serde_json::Value> {
    let transport_id = link.get("transport_id").and_then(|v| v.as_u64())?;
    let transports = app.data.get(&Tab::Transports)?;
    transports
        .get("transports")?
        .as_array()?
        .iter()
        .find(|t| t.get("transport_id").and_then(|v| v.as_u64()) == Some(transport_id))
        .cloned()
}
