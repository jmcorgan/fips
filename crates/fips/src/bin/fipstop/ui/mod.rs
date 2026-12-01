mod bloom;
mod dashboard;
mod gateway;
mod graphs;
pub(crate) mod help;
mod helpers;
pub(crate) mod listening;
mod mmp;
mod peers;
mod routing;
mod sessions;
#[cfg(test)]
mod snapshots;
#[cfg(test)]
mod testkit;
mod transports;
mod tree;

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::app::{App, ConnectionState, Tab};

pub(crate) use helpers::entry_key;
pub(crate) use peers::sorted as sorted_peers;

/// The stable key of each selectable row of `tab`, in the order its table
/// shows them, so that a selection's row index maps to the same key: an npub
/// on Peers, the remote address on Sessions, the transport or link id on
/// Transports, and the virtual IP with its node on Gateway. Empty for a tab
/// without a selectable table.
pub(crate) fn row_keys(app: &App, tab: Tab) -> Vec<String> {
    match tab {
        Tab::Peers => peers::row_keys(app),
        Tab::Sessions => sessions::row_keys(app),
        Tab::Transports => transports::row_keys(app),
        Tab::Gateway => gateway::row_keys(app),
        _ => Vec::new(),
    }
}

/// The row key of the transport the Transports tab's `link <id>` row key
/// sits under, or `None` when `key` names no listed link.
pub(crate) fn link_parent(app: &App, key: &str) -> Option<String> {
    transports::parent_key(app, key)
}

pub fn draw(frame: &mut Frame, app: &mut App) {
    let chunks = Layout::vertical([
        Constraint::Length(3), // tab bar
        Constraint::Min(1),    // content
        Constraint::Length(1), // status bar
    ])
    .split(frame.area());

    draw_tab_bar(frame, app, chunks[0]);
    draw_content(frame, app, chunks[1]);
    draw_status_bar(frame, app, chunks[2]);

    // The `?` help overlay draws over everything when toggled on.
    if app.show_help {
        help::draw_overlay(frame, app, chunks[1]);
    }
    // The Del-disconnect confirmation modal draws over the content.
    if app.confirm_disconnect.is_some() {
        help::draw_disconnect_modal(frame, app, chunks[1]);
    }
}

fn draw_tab_bar(frame: &mut Frame, app: &App, area: Rect) {
    let title = format!(" fipstop {} ", fips::version::short_version());
    let block = Block::default().borders(Borders::ALL).title(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let highlight = Style::default()
        .fg(Color::Yellow)
        .add_modifier(Modifier::BOLD);
    let normal = Style::default().fg(Color::White);
    let divider = Style::default().fg(Color::DarkGray);
    let group_sep = Style::default().fg(Color::DarkGray);

    let mut spans: Vec<Span> = Vec::new();
    for (i, tab) in Tab::ALL.iter().enumerate() {
        if i > 0 {
            if tab.group() != Tab::ALL[i - 1].group() {
                spans.push(Span::styled(" \u{2502} ", group_sep));
            } else {
                spans.push(Span::styled(" | ", divider));
            }
        }
        let style = if *tab == app.active_tab {
            highlight
        } else {
            normal
        };
        spans.push(Span::styled(tab.label(), style));
    }

    let line = Line::from(spans);
    frame.render_widget(Paragraph::new(line), inner);
}

fn draw_content(frame: &mut Frame, app: &mut App, area: Rect) {
    match app.active_tab {
        Tab::Node => dashboard::draw(frame, app, area),
        Tab::Peers => peers::draw(frame, app, area),
        Tab::Sessions => sessions::draw(frame, app, area),
        Tab::Transports => transports::draw(frame, app, area),
        Tab::Tree => tree::draw(frame, app, area),
        Tab::Bloom => bloom::draw(frame, app, area),
        Tab::Mmp => mmp::draw(frame, app, area),
        Tab::Cache => {} // data stored for Routing tab cross-reference
        Tab::Routing => routing::draw(frame, app, area),
        Tab::Links => {} // not a navigable tab; data stored for cross-references
        Tab::Gateway => gateway::draw(frame, app, area),
        Tab::Graphs => graphs::draw(frame, app, area),
    }
}

fn draw_status_bar(frame: &mut Frame, app: &App, area: Rect) {
    let conn = match &app.connection_state {
        ConnectionState::Connected => {
            Span::styled(" Connected ", Style::default().fg(Color::Green))
        }
        ConnectionState::Disconnected(msg) => Span::styled(
            format!(" Disconnected: {} ", msg),
            Style::default().fg(Color::Red),
        ),
    };

    let elapsed = app.last_fetch.elapsed();
    let timing = Span::raw(format!(
        "| Refresh: {}s | Updated: {:.1}s ago ",
        app.refresh_interval.as_secs(),
        elapsed.as_secs_f64()
    ));

    // Context-aware hints fill the remaining width after the connection and
    // timing spans, sourced from the shared keybinding registry so they can't
    // drift from the `?` overlay.
    let fixed_w = conn.width() + timing.width();
    let budget = (area.width as usize).saturating_sub(fixed_w);
    let mode = help::UiMode::of(app);
    let hint_spans = help::footer_hint_spans(app.active_tab, mode, budget);

    let mut spans = vec![conn, timing];
    spans.extend(hint_spans);
    let line = Line::from(spans);
    let bar = Paragraph::new(line);
    frame.render_widget(bar, area);
}
