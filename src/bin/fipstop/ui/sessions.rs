use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Paragraph, Row, Scrollbar, ScrollbarOrientation, ScrollbarState, Table,
};

use crate::app::{App, Tab};

use super::helpers;

pub fn draw(frame: &mut Frame, app: &mut App, area: Rect) {
    let sessions = get_sessions(app);
    let row_count = sessions.len();

    if app.detail_view.is_some() {
        let chunks = Layout::horizontal([Constraint::Percentage(40), Constraint::Percentage(60)])
            .split(area);

        draw_table(frame, app, chunks[0], &sessions, row_count);
        draw_detail(frame, app, chunks[1], &sessions);
    } else {
        draw_table(frame, app, area, &sessions, row_count);
    }
}

/// The stable key of each session row, in display order: its remote
/// address.
pub(super) fn row_keys(app: &App) -> Vec<String> {
    get_sessions(app)
        .iter()
        .map(|s| helpers::entry_key(s, &["remote_addr"]))
        .collect()
}

fn get_sessions(app: &App) -> Vec<serde_json::Value> {
    app.data
        .get(&Tab::Sessions)
        .and_then(|v| v.get("sessions"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
}

/// The table's columns, in order.
const HEADERS: [&str; 9] = [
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

const WIDTHS: [Constraint; 9] = [
    Constraint::Min(12),    // Name
    Constraint::Length(13), // Remote Addr (truncated; full form in the detail view)
    Constraint::Length(13), // State: `awaiting_msg3`
    Constraint::Length(6),  // Role
    Constraint::Length(8),  // SRTT
    Constraint::Length(7),  // Loss
    Constraint::Length(6),  // SQI: at most six cells (`format_quality`)
    Constraint::Length(9),  // Path MTU
    Constraint::Length(14), // Last Activity
];

/// The order columns are kept in when the table is narrower than all of
/// them (`helpers::fit_columns`), lowest first. The name and the state
/// identify the session and are always kept. SQI sums up the session, then
/// come the metrics it is made of, how long the session has been idle and
/// its path MTU, which the Performance tab also shows. The role, and the
/// remote address, which names the same node the name does, are dropped
/// first; the detail pane shows both.
const RANKS: [u8; 9] = [0, 7, 0, 6, 2, 3, 1, 5, 4];

fn draw_table(
    frame: &mut Frame,
    app: &mut App,
    area: Rect,
    sessions: &[serde_json::Value],
    row_count: usize,
) {
    let kept = helpers::fit_columns(
        &WIDTHS,
        &RANKS,
        area.width.saturating_sub(helpers::TABLE_CHROME),
    );
    let widths = helpers::pick(WIDTHS.to_vec(), &kept);
    // A name longer than its column is cut with an ellipsis, rather than
    // clipped without a sign. The selection column is counted only when a
    // row is selected, as the table counts it.
    let selected = app
        .table_states
        .get(&Tab::Sessions)
        .and_then(|s| s.selected());
    let chrome = if selected.is_some() { 4 } else { 2 };
    let name_width = helpers::column_widths(&widths, area.width.saturating_sub(chrome))[0];

    let header = Row::new(helpers::pick(HEADERS.map(Cell::from).to_vec(), &kept)).style(
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = sessions
        .iter()
        .map(|session| {
            let name = helpers::str_field(session, "display_name");
            let addr = helpers::truncate_hex(helpers::str_field(session, "remote_addr"), 10);
            let state = helpers::str_field(session, "state");
            let role = session
                .get("is_initiator")
                .and_then(|v| v.as_bool())
                .map(|b| if b { "init" } else { "resp" })
                .unwrap_or("-");
            let srtt = helpers::nested_f64(session, "mmp", "srtt_ms", 1);
            let loss = helpers::nested_f64_prefer(session, "mmp", "smoothed_loss", "loss_rate", 3);
            let sqi = helpers::nested_quality(session, "mmp", "sqi");
            let path_mtu = helpers::nested_u64(session, "mmp", "path_mtu");
            let activity = helpers::format_elapsed_ms(
                session
                    .get("last_activity_ms")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
            );

            Row::new(helpers::pick(
                vec![
                    Cell::from(helpers::ellipsize(name, name_width)),
                    Cell::from(addr),
                    Cell::from(state_styled(state)),
                    Cell::from(role.to_string()),
                    Cell::from(srtt),
                    Cell::from(loss),
                    Cell::from(sqi),
                    Cell::from(path_mtu),
                    Cell::from(activity),
                ],
                &kept,
            ))
        })
        .collect();

    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" Sessions ({}) ", row_count)),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

    let state = app.table_states.entry(Tab::Sessions).or_default();
    frame.render_stateful_widget(table, area, state);

    if row_count > 0 {
        let selected = state.selected().unwrap_or(0);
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

fn draw_detail(frame: &mut Frame, app: &App, area: Rect, sessions: &[serde_json::Value]) {
    let state = app.table_states.get(&Tab::Sessions);
    let selected = state.and_then(|s| s.selected()).unwrap_or(0);

    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Session Detail ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let Some(session) = sessions.get(selected) else {
        let msg =
            Paragraph::new("  No session selected").style(Style::default().fg(Color::DarkGray));
        frame.render_widget(msg, inner);
        return;
    };

    let role = session
        .get("is_initiator")
        .and_then(|v| v.as_bool())
        .map(|b| if b { "Initiator" } else { "Responder" })
        .unwrap_or("-");

    let mut lines: Vec<Line> = vec![
        helpers::section_header("Identity"),
        helpers::kv_line("Name", helpers::str_field(session, "display_name")),
        // A daemon omits `npub` until a handshake proves the peer's key;
        // `identity` says which, and an older daemon sends neither.
        helpers::kv_line("Npub", helpers::str_field(session, "npub")),
        helpers::kv_line("Identity", helpers::str_field(session, "identity")),
        helpers::kv_line("Remote Addr", helpers::str_field(session, "remote_addr")),
        Line::from(""),
        helpers::section_header("Session"),
        helpers::kv_line("State", helpers::str_field(session, "state")),
        helpers::kv_line("Role", role),
        helpers::kv_line(
            "Last Activity",
            &helpers::format_elapsed_ms(
                session
                    .get("last_activity_ms")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
            ),
        ),
        Line::from(""),
    ];

    // Traffic stats
    lines.push(helpers::section_header("Traffic"));
    lines.push(helpers::kv_line(
        "Pkts Sent",
        &helpers::nested_u64(session, "stats", "packets_sent"),
    ));
    lines.push(helpers::kv_line(
        "Pkts Recv",
        &helpers::nested_u64(session, "stats", "packets_recv"),
    ));
    lines.push(helpers::kv_line(
        "Bytes Sent",
        &helpers::format_bytes(
            session
                .get("stats")
                .and_then(|s| s.get("bytes_sent"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
        ),
    ));
    lines.push(helpers::kv_line(
        "Bytes Recv",
        &helpers::format_bytes(
            session
                .get("stats")
                .and_then(|s| s.get("bytes_recv"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
        ),
    ));
    lines.push(Line::from(""));

    if session.get("mmp").is_some() {
        lines.push(helpers::section_header("MMP Metrics"));
        lines.push(helpers::kv_line(
            "Mode",
            &helpers::nested_str(session, "mmp", "mode"),
        ));
        lines.push(helpers::kv_line(
            "SRTT",
            &format!("{}ms", helpers::nested_f64(session, "mmp", "srtt_ms", 1)),
        ));
        lines.push(helpers::kv_line(
            "Loss Rate",
            &helpers::nested_f64_prefer(session, "mmp", "smoothed_loss", "loss_rate", 4),
        ));
        lines.push(helpers::kv_line(
            "ETX",
            &helpers::nested_f64_prefer(session, "mmp", "smoothed_etx", "etx", 2),
        ));
        lines.push(helpers::kv_line(
            "SQI",
            &helpers::nested_f64(session, "mmp", "sqi", 2),
        ));
        lines.push(helpers::kv_line(
            "Goodput",
            &helpers::nested_throughput(session, "mmp", "goodput_bps"),
        ));
        lines.push(helpers::kv_line(
            "Delivery Fwd",
            &helpers::nested_f64(session, "mmp", "delivery_ratio_forward", 3),
        ));
        lines.push(helpers::kv_line(
            "Delivery Rev",
            &helpers::nested_f64(session, "mmp", "delivery_ratio_reverse", 3),
        ));
        lines.push(helpers::kv_line(
            "Path MTU",
            &helpers::nested_u64(session, "mmp", "path_mtu"),
        ));
    }

    let detail_scroll = app.detail_view.as_ref().map(|d| d.scroll).unwrap_or(0);
    let paragraph = Paragraph::new(lines).scroll((detail_scroll, 0));
    frame.render_widget(paragraph, inner);
}

fn state_styled(state: &str) -> Span<'static> {
    let color = match state {
        "established" => Color::Green,
        "initiating" | "awaiting_msg3" => Color::Yellow,
        _ => Color::Red,
    };
    Span::styled(state.to_string(), Style::default().fg(color))
}
