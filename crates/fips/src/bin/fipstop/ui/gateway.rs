use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Gauge, Paragraph, Row, Scrollbar, ScrollbarOrientation, ScrollbarState,
    Table, Wrap,
};

use crate::app::{App, Tab};

use super::helpers;

pub fn draw(frame: &mut Frame, app: &mut App, area: Rect) {
    if !app.gateway_running {
        let msg = Paragraph::new("  Gateway not running")
            .style(Style::default().fg(Color::DarkGray))
            .block(Block::default().borders(Borders::ALL).title(" Gateway "));
        frame.render_widget(msg, area);
        return;
    }

    let Some(lines) = app.detail_view.is_some().then(|| detail_lines(app)) else {
        let chunks = summary_split(area);
        draw_summary(frame, app, chunks[0]);
        draw_mappings(frame, app, chunks[1]);
        return;
    };

    // Beside the table where both fit, as on the Transports tab, and
    // under it on a narrower terminal, where a 60% pane would wrap the
    // mesh address and the DNS name.
    let stacked = area.width < SIDE_BY_SIDE_MIN_WIDTH;
    let pane_width = if stacked {
        area.width
    } else {
        side_split(area)[1].width
    };
    let pane_rows = wrapped_rows(&lines, pane_width.saturating_sub(2)) + 2;
    let body_rows = if stacked {
        pane_rows + TABLE_MIN_ROWS
    } else {
        pane_rows
    };
    // The summary gives up its rows when the detail would not fit under
    // it, so every field of the mapping shows without scrolling on a short
    // terminal too.
    let body = if area.height >= SUMMARY_ROWS + body_rows {
        let chunks = summary_split(area);
        draw_summary(frame, app, chunks[0]);
        chunks[1]
    } else {
        area
    };
    let split = if stacked {
        Layout::vertical([
            Constraint::Min(TABLE_MIN_ROWS),
            Constraint::Length(pane_rows),
        ])
        .split(body)
    } else {
        side_split(body)
    };
    draw_mappings(frame, app, split[0]);
    let scroll = app.detail_view.as_ref().map_or(0, |d| d.scroll);
    draw_detail(frame, scroll, lines, split[1]);
}

/// Below this width the mapping detail stacks under the table instead of
/// beside it.
const SIDE_BY_SIDE_MIN_WIDTH: u16 = 110;

/// The rows the summary and the pool gauge take above the table.
const SUMMARY_ROWS: u16 = 12;

/// The fewest rows the table keeps above a stacked detail: its border, its
/// header and the selected mapping.
const TABLE_MIN_ROWS: u16 = 4;

/// `area` cut into the summary and the table under it.
fn summary_split(area: Rect) -> std::rc::Rc<[Rect]> {
    Layout::vertical([Constraint::Length(SUMMARY_ROWS), Constraint::Min(1)]).split(area)
}

/// `area` cut into the table and the detail beside it.
fn side_split(area: Rect) -> std::rc::Rc<[Rect]> {
    Layout::horizontal([Constraint::Percentage(40), Constraint::Percentage(60)]).split(area)
}

/// The rows `lines` take wrapped at `width` cells. A line breaks at the
/// last space that fits, so a line with a value wider than the space after
/// its label takes one row for the label and the value's rows after it.
fn wrapped_rows(lines: &[Line], width: u16) -> u16 {
    let width = usize::from(width.max(1));
    let rows: usize = lines
        .iter()
        .map(|line| {
            let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
            let text = text.trim_end();
            match text.rfind(' ') {
                _ if text.chars().count() <= width => 1,
                Some(at) => {
                    let value = text[at + 1..].chars().count();
                    1 + value.div_ceil(width)
                }
                None => text.chars().count().div_ceil(width),
            }
        })
        .sum();
    u16::try_from(rows).unwrap_or(u16::MAX)
}

fn draw_summary(frame: &mut Frame, app: &App, area: Rect) {
    let data = match app.data.get(&Tab::Gateway) {
        Some(d) => d,
        None => {
            let msg =
                Paragraph::new("  Waiting for data...").style(Style::default().fg(Color::DarkGray));
            frame.render_widget(msg, area);
            return;
        }
    };

    let chunks = Layout::vertical([
        Constraint::Length(7), // pool + config + info
        Constraint::Length(3), // gauge
        Constraint::Min(0),
    ])
    .split(area);

    // Pool and info section
    let block = Block::default().borders(Borders::ALL).title(" Gateway ");
    let inner = block.inner(chunks[0]);
    frame.render_widget(block, chunks[0]);

    let total = data.get("pool_total").and_then(|v| v.as_u64()).unwrap_or(0);
    let allocated = data
        .get("pool_allocated")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let active = data
        .get("pool_active")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let draining = data
        .get("pool_draining")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let free = data.get("pool_free").and_then(|v| v.as_u64()).unwrap_or(0);
    let nat = data
        .get("nat_mappings")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let dns = helpers::str_field(data, "dns_listen");
    let uptime_secs = data
        .get("uptime_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let pool_cidr = helpers::str_field(data, "pool_cidr");
    let lan_iface = helpers::str_field(data, "lan_interface");
    let dns_upstream = helpers::str_field(data, "dns_upstream");
    let dns_ttl = data.get("dns_ttl").and_then(|v| v.as_u64()).unwrap_or(0);
    let grace = data
        .get("pool_grace_period")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    let label = Style::default().fg(Color::DarkGray);
    let count = Style::default()
        .fg(Color::Cyan)
        .add_modifier(Modifier::BOLD);
    let val = Style::default().fg(Color::White);

    let lines = vec![
        Line::from(vec![
            Span::styled(" pool: ", label),
            Span::styled(pool_cidr.to_string(), val),
            Span::styled("  iface: ", label),
            Span::styled(lan_iface.to_string(), val),
            Span::styled("  dns: ", label),
            Span::styled(format!("{dns} → {dns_upstream}"), val),
            Span::styled("  ttl: ", label),
            Span::styled(format!("{dns_ttl}s"), val),
            Span::styled("  grace: ", label),
            Span::styled(format!("{grace}s"), val),
        ]),
        Line::from(vec![
            Span::styled(" total: ", label),
            Span::styled(total.to_string(), count),
            Span::styled("  allocated: ", label),
            Span::styled(allocated.to_string(), count),
            Span::styled("  active: ", label),
            Span::styled(active.to_string(), count),
            Span::styled("  draining: ", label),
            Span::styled(draining.to_string(), count),
            Span::styled("  free: ", label),
            Span::styled(free.to_string(), count),
        ]),
        Line::from(vec![
            Span::styled(" NAT mappings: ", label),
            Span::styled(nat.to_string(), count),
            Span::styled("  uptime: ", label),
            Span::raw(format_uptime(uptime_secs)),
        ]),
    ];
    frame.render_widget(Paragraph::new(lines), inner);

    // Pool utilization gauge
    let ratio = if total > 0 {
        allocated as f64 / total as f64
    } else {
        0.0
    };
    let pct = (ratio * 100.0).min(100.0);
    let gauge_label = format!("{allocated}/{total} allocated ({pct:.1}%)");
    let gauge_color = if pct > 90.0 {
        Color::Red
    } else if pct > 70.0 {
        Color::Yellow
    } else {
        Color::Green
    };
    let gauge = Gauge::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Pool Utilization "),
        )
        .gauge_style(Style::default().fg(gauge_color))
        .ratio(ratio.min(1.0))
        .label(gauge_label);
    frame.render_widget(gauge, chunks[1]);
}

/// The gateway's mappings, in the order the table shows them.
fn get_mappings(app: &App) -> Vec<serde_json::Value> {
    app.gateway_mappings
        .as_ref()
        .and_then(|v| v.get("mappings"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
}

/// The stable key of each mapping row, in display order: its virtual IP and
/// the node it maps to, since a released virtual IP can be handed to another
/// node.
pub(super) fn row_keys(app: &App) -> Vec<String> {
    get_mappings(app)
        .iter()
        .map(|m| {
            format!(
                "{} {}",
                helpers::str_field(m, "virtual_ip"),
                helpers::str_field(m, "node_addr")
            )
        })
        .collect()
}

/// The mapping table's columns, in order.
const HEADERS: [&str; 7] = [
    "Virtual IP",
    "DNS Name",
    "Mesh Addr",
    "State",
    "Sessions",
    "Age",
    "Last Ref",
];

const WIDTHS: [Constraint; 7] = [
    Constraint::Min(18),    // Virtual IP
    Constraint::Min(30),    // DNS Name
    Constraint::Min(26),    // Mesh Addr
    Constraint::Length(10), // State
    Constraint::Length(10), // Sessions
    Constraint::Length(10), // Age
    Constraint::Length(12), // Last Ref: `365d 23h ago`
];

/// The order columns are kept in when the table is narrower than all of
/// them (`helpers::fit_columns`), lowest first: the virtual IP and the
/// state are always kept, then the DNS name, which names the node, and the
/// mesh address, then the counters. The detail pane shows every field.
const RANKS: [u8; 7] = [0, 1, 2, 0, 3, 5, 4];

fn draw_mappings(frame: &mut Frame, app: &mut App, area: Rect) {
    let mappings = get_mappings(app);

    let row_count = mappings.len();

    let kept = helpers::fit_columns(
        &WIDTHS,
        &RANKS,
        area.width.saturating_sub(helpers::TABLE_CHROME),
    );
    let widths = helpers::pick(WIDTHS.to_vec(), &kept);
    // A DNS name longer than its column, such as an npub name, is cut with
    // an ellipsis rather than clipped without a sign. The selection column
    // is counted only when a row is selected, as the table counts it.
    let selected = app
        .table_states
        .get(&Tab::Gateway)
        .and_then(|s| s.selected());
    let chrome = if selected.is_some() { 4 } else { 2 };
    let cells = helpers::column_widths(&widths, area.width.saturating_sub(chrome));
    let dns_width = kept.iter().position(|&k| k == 1).map_or(0, |i| cells[i]);

    let header = Row::new(helpers::pick(HEADERS.map(Cell::from).to_vec(), &kept)).style(
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = mappings
        .iter()
        .map(|m| {
            let vip = helpers::str_field(m, "virtual_ip");
            let dns_name = helpers::str_field(m, "dns_name");
            let mesh = helpers::truncate_hex(helpers::str_field(m, "mesh_addr"), 24);
            let state = helpers::str_field(m, "state");
            let sessions = m
                .get("sessions")
                .and_then(|v| v.as_u64())
                .map_or_else(|| "-".into(), helpers::format_count);
            let age = m
                .get("age_secs")
                .and_then(|v| v.as_u64())
                .map(format_duration_secs)
                .unwrap_or_else(|| "-".into());
            let last_ref = m
                .get("last_ref_secs")
                .and_then(|v| v.as_u64())
                .map(|s| format!("{} ago", format_duration_secs(s)))
                .unwrap_or_else(|| "-".into());

            Row::new(helpers::pick(
                vec![
                    Cell::from(vip.to_string()),
                    Cell::from(helpers::ellipsize(dns_name, dns_width)),
                    Cell::from(mesh),
                    Cell::from(state.to_string()),
                    Cell::from(sessions),
                    Cell::from(age),
                    Cell::from(last_ref),
                ],
                &kept,
            ))
            .style(state_style(state))
        })
        .collect();

    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" NAT Mappings ({row_count}) ")),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

    let state = app.table_states.entry(Tab::Gateway).or_default();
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

/// The row colour of a mapping in `state`.
fn state_style(state: &str) -> Style {
    match state {
        "Active" => Style::default().fg(Color::Green),
        "Draining" => Style::default().fg(Color::Yellow),
        _ => Style::default(),
    }
}

/// The selected mapping's detail lines: every field `show_mappings` sends
/// for it, whole, or a note when no mapping is selected.
fn detail_lines(app: &App) -> Vec<Line<'static>> {
    let mappings = get_mappings(app);
    let selected = app
        .table_states
        .get(&Tab::Gateway)
        .and_then(|s| s.selected())
        .unwrap_or(0);

    let Some(m) = mappings.get(selected) else {
        return vec![Line::styled(
            "  No mapping selected",
            Style::default().fg(Color::DarkGray),
        )];
    };

    let secs = |key: &str| m.get(key).and_then(|v| v.as_u64());
    vec![
        helpers::section_header("Mapping"),
        helpers::kv_line("Virtual IP", helpers::str_field(m, "virtual_ip")),
        helpers::kv_line("DNS Name", helpers::str_field(m, "dns_name")),
        helpers::kv_line("Mesh Addr", helpers::str_field(m, "mesh_addr")),
        helpers::kv_line("Node Addr", helpers::str_field(m, "node_addr")),
        Line::from(vec![
            Span::styled("    State: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                helpers::str_field(m, "state").to_string(),
                state_style(helpers::str_field(m, "state")),
            ),
        ]),
        helpers::kv_line("Used", helpers::bool_field(m, "used")),
        Line::from(""),
        helpers::section_header("Activity"),
        helpers::kv_line("Sessions", &helpers::u64_field(m, "sessions")),
        helpers::kv_line(
            "Age",
            &secs("age_secs").map_or_else(|| "-".into(), format_uptime),
        ),
        helpers::kv_line(
            "Last Ref",
            &secs("last_ref_secs")
                .map_or_else(|| "-".into(), |s| format!("{} ago", format_uptime(s))),
        ),
    ]
}

/// The mapping detail pane, showing `lines`. A value wider than the pane
/// wraps rather than being cut. The pane scrolls only when the terminal is
/// too short for every line even with the summary given up.
fn draw_detail(frame: &mut Frame, scroll: u16, lines: Vec<Line<'static>>, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Mapping Detail ");
    let paragraph = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0));
    frame.render_widget(paragraph, area);
}

/// Format seconds as compact duration (e.g., "3d 2h", "15m 4s").
fn format_uptime(secs: u64) -> String {
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    let s = secs % 60;

    if days > 0 {
        format!("{days}d {hours}h {mins}m {s}s")
    } else if hours > 0 {
        format!("{hours}h {mins}m {s}s")
    } else if mins > 0 {
        format!("{mins}m {s}s")
    } else {
        format!("{s}s")
    }
}

/// Format seconds as compact duration for table cells.
fn format_duration_secs(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else if secs < 86400 {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d {}h", secs / 86400, (secs % 86400) / 3600)
    }
}
