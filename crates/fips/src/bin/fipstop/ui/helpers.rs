use ratatui::layout::{Constraint, Flex, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders};
use serde_json::Value;

/// A bordered pane block with a title that highlights its border (cyan, bold
/// title) when `focused`, so the multi-pane focus model has a clear visual
/// indicator of which pane the scroll keys act on.
pub fn pane_block(title: &str, focused: bool) -> Block<'static> {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(title.to_string());
    if focused {
        block
            .border_style(Style::default().fg(Color::Cyan))
            .title_style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )
    } else {
        block
    }
}

/// Clamp a desired scroll offset to a pane's content so an over-scroll (e.g.
/// from End, which passes `u16::MAX`) rests at the last full screen rather than
/// scrolling past the content. `content_rows` is the total rendered line count
/// and `visible_rows` the pane's inner height.
pub fn clamp_scroll(offset: u16, content_rows: usize, visible_rows: usize) -> u16 {
    let max = content_rows.saturating_sub(visible_rows) as u16;
    offset.min(max)
}

/// Extract a string field from JSON, returning "-" if missing.
pub fn str_field<'a>(data: &'a Value, key: &str) -> &'a str {
    data.get(key).and_then(|v| v.as_str()).unwrap_or("-")
}

/// Extract a u64 field from JSON, returning "-" if missing.
pub fn u64_field(data: &Value, key: &str) -> String {
    data.get(key)
        .and_then(|v| v.as_u64())
        .map(|n| n.to_string())
        .unwrap_or_else(|| "-".into())
}

/// Truncate a hex string to the given length, adding "..." if truncated.
/// Counts and cuts by `char`, as `truncate_name` does, so a non-ASCII
/// character at the cut is kept whole rather than split.
pub fn truncate_hex(s: &str, max_len: usize) -> String {
    if s.chars().count() <= max_len {
        s.to_string()
    } else {
        let head: String = s.chars().take(max_len.saturating_sub(3)).collect();
        format!("{head}...")
    }
}

/// Truncate a display name to a fixed visible width, appending an ellipsis when
/// it overflows, then pad to exactly `width` columns. Unlike a bare `{:<width}`
/// format this guarantees the field never exceeds `width`, so a long npub-style
/// name can't push past its column and butt against the next label. Counts and
/// pads by `char`, which is correct for the ASCII/BMP names the daemon emits.
pub fn truncate_name(s: &str, width: usize) -> String {
    format!("{:<width$}", ellipsize(s, width))
}

/// `s` cut to at most `width` characters, its last kept character replaced
/// by an ellipsis when it was cut, and not padded. For a table cell, which
/// would otherwise clip a long value without showing that it did.
pub fn ellipsize(s: &str, width: usize) -> String {
    if s.chars().count() <= width {
        s.to_string()
    } else if width <= 1 {
        "\u{2026}".chars().take(width).collect()
    } else {
        let head: String = s.chars().take(width - 1).collect();
        format!("{head}\u{2026}")
    }
}

/// The cells a bordered table loses to its frame: a border on each side and
/// the two-cell `▶ ` selection column. The selection column is counted
/// whether or not a row is selected, so the columns `fit_columns` keeps do not
/// change when the user selects a row.
pub const TABLE_CHROME: u16 = 4;

/// The indices, in order, of the columns of a table that fit in `width`
/// cells. Columns are taken in `ranks` order, lowest rank first, and each is
/// kept if its minimum width and a one-cell gap still fit; a column of rank 0
/// is always kept. When every column fits, every column is kept, so a wide
/// terminal shows the full table, and a narrow one keeps the columns that
/// matter most whole rather than letting the layout shrink and clip all of
/// them.
pub fn fit_columns(widths: &[Constraint], ranks: &[u8], width: u16) -> Vec<usize> {
    let min = |c: &Constraint| match *c {
        Constraint::Length(n) | Constraint::Min(n) => n,
        _ => 0,
    };
    let mut order: Vec<usize> = (0..widths.len()).collect();
    order.sort_by_key(|&i| ranks[i]);
    let mut kept: Vec<usize> = Vec::new();
    let mut used: u16 = 0;
    for i in order {
        let gap = u16::from(!kept.is_empty());
        let need = used.saturating_add(gap).saturating_add(min(&widths[i]));
        if ranks[i] == 0 || need <= width {
            kept.push(i);
            used = need;
        }
    }
    kept.sort_unstable();
    kept
}

/// The items of `items` at the indices in `kept`, in order: a row's cells,
/// or a table's widths, cut to the columns `fit_columns` kept.
pub fn pick<T>(items: Vec<T>, kept: &[usize]) -> Vec<T> {
    items
        .into_iter()
        .enumerate()
        .filter(|(i, _)| kept.contains(i))
        .map(|(_, item)| item)
        .collect()
}

/// The width each column of a table gets in `width` cells, laid out as
/// `ratatui`'s `Table` lays them out (start-aligned, one-cell gaps), so a
/// cell's value can be cut to its column with an ellipsis rather than
/// clipped.
pub fn column_widths(widths: &[Constraint], width: u16) -> Vec<usize> {
    Layout::horizontal(widths.to_vec())
        .flex(Flex::Start)
        .spacing(1)
        .split(Rect::new(0, 0, width, 1))
        .iter()
        .map(|r| usize::from(r.width))
        .collect()
}

/// A quality index (LQI or SQI) for a six-cell table column: two decimals
/// below 1000, then the value rounded to a whole number, with an SI suffix
/// from a million (`format_count`). A cell clips what does not fit, so two
/// decimals at 1000 or more lost the last digit without showing it.
pub fn format_quality(v: f64) -> String {
    if v < 999.995 {
        format!("{v:.2}")
    } else {
        format_count(v.round() as u64)
    }
}

/// Format a count to fit six cells: the plain number below a million, else
/// three significant digits with an SI suffix (`12.3M`, `4.29G`, `18.4E` for
/// `u64::MAX`). For a table column, where a cell clips what does not fit and a
/// long count would read as its first few digits; a detail view shows the
/// whole number.
pub fn format_count(n: u64) -> String {
    if n < 1_000_000 {
        return n.to_string();
    }
    const UNITS: [&str; 5] = ["M", "G", "T", "P", "E"];
    let mut scaled = n as f64 / 1_000_000.0;
    let mut unit = 0;
    // A value that rounds to 1000 at no decimals moves to the next unit, so
    // the number before the suffix never takes four digits.
    while scaled >= 999.5 && unit + 1 < UNITS.len() {
        scaled /= 1000.0;
        unit += 1;
    }
    let decimals = if scaled >= 99.95 {
        0
    } else if scaled >= 9.995 {
        1
    } else {
        2
    };
    format!("{scaled:.decimals$}{}", UNITS[unit])
}

/// Format bytes-per-second with engineering units (B/s, KB/s, MB/s, GB/s) and 3 significant digits.
pub fn format_throughput(bytes_per_sec: f64) -> String {
    if bytes_per_sec < 0.0 {
        return "0 B/s".into();
    }
    let (scaled, unit) = if bytes_per_sec < 1_000.0 {
        (bytes_per_sec, "B/s")
    } else if bytes_per_sec < 1_000_000.0 {
        (bytes_per_sec / 1_000.0, "KB/s")
    } else if bytes_per_sec < 1_000_000_000.0 {
        (bytes_per_sec / 1_000_000.0, "MB/s")
    } else {
        (bytes_per_sec / 1_000_000_000.0, "GB/s")
    };
    let decimals = if scaled >= 100.0 {
        0
    } else if scaled >= 10.0 {
        1
    } else {
        2
    };
    format!("{:.prec$} {unit}", scaled, prec = decimals)
}

/// Extract a nested f64 field and format as engineering-unit throughput.
pub fn nested_throughput(data: &Value, outer: &str, inner: &str) -> String {
    data.get(outer)
        .and_then(|o| o.get(inner))
        .and_then(|v| v.as_f64())
        .map(format_throughput)
        .unwrap_or_else(|| "-".into())
}

/// Format a byte count as human-readable (B, KB, MB, GB).
pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1}KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1}MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2}GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

/// Format millisecond timestamp as relative duration from now (e.g., "3.2s ago").
pub fn format_elapsed_ms(ms: u64) -> String {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    if ms == 0 || ms > now_ms {
        return "-".into();
    }
    let elapsed = now_ms - ms;
    if elapsed < 1000 {
        format!("{elapsed}ms")
    } else if elapsed < 60_000 {
        format!("{:.1}s", elapsed as f64 / 1000.0)
    } else if elapsed < 3_600_000 {
        format!("{:.1}m", elapsed as f64 / 60_000.0)
    } else {
        format!("{:.1}h", elapsed as f64 / 3_600_000.0)
    }
}

/// Get a nested string field.
pub fn nested_str(data: &Value, outer: &str, inner: &str) -> String {
    data.get(outer)
        .and_then(|o| o.get(inner))
        .and_then(|v| v.as_str())
        .unwrap_or("-")
        .to_string()
}

/// Get a nested field value (e.g., "stats.packets_sent").
pub fn nested_u64(data: &Value, outer: &str, inner: &str) -> String {
    data.get(outer)
        .and_then(|o| o.get(inner))
        .and_then(|v| v.as_u64())
        .map(|n| n.to_string())
        .unwrap_or_else(|| "-".into())
}

/// Get a nested f64 field formatted to given decimal places.
pub fn nested_f64(data: &Value, outer: &str, inner: &str, decimals: usize) -> String {
    data.get(outer)
        .and_then(|o| o.get(inner))
        .and_then(|v| v.as_f64())
        .map(|n| format!("{:.prec$}", n, prec = decimals))
        .unwrap_or_else(|| "-".into())
}

/// Get a nested quality index (LQI or SQI) formatted for a table column by
/// `format_quality`, or `-` when absent.
pub fn nested_quality(data: &Value, outer: &str, inner: &str) -> String {
    data.get(outer)
        .and_then(|o| o.get(inner))
        .and_then(|v| v.as_f64())
        .map(format_quality)
        .unwrap_or_else(|| "-".into())
}

/// Get a nested f64 field, preferring `preferred` key with fallback to `fallback` key.
pub fn nested_f64_prefer(
    data: &Value,
    outer: &str,
    preferred: &str,
    fallback: &str,
    decimals: usize,
) -> String {
    data.get(outer)
        .and_then(|o| o.get(preferred).or_else(|| o.get(fallback)))
        .and_then(|v| v.as_f64())
        .map(|n| format!("{:.prec$}", n, prec = decimals))
        .unwrap_or_else(|| "-".into())
}

/// Format an optional numeric field as a fixed-precision number, or an em-dash
/// placeholder when the value is JSON `null` or the key is absent. Used for
/// daemon-emitted `Option<f64>` fields (e.g. `effective_depth`) so an
/// unmeasured value renders distinctly from a real zero.
pub fn opt_f64_field(data: &Value, key: &str, decimals: usize) -> String {
    match data.get(key).and_then(|v| v.as_f64()) {
        Some(n) => format!("{:.prec$}", n, prec = decimals),
        None => "\u{2014}".into(),
    }
}

/// Extract a bool field from JSON, returning "yes"/"no" or "-" if missing.
pub fn bool_field(data: &Value, key: &str) -> &'static str {
    data.get(key)
        .and_then(|v| v.as_bool())
        .map(|b| if b { "yes" } else { "no" })
        .unwrap_or("-")
}

/// Format a duration in milliseconds as compact string (e.g., "42ms", "3.2s", "5.0m").
pub fn format_duration_ms(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else if ms < 3_600_000 {
        format!("{:.1}m", ms as f64 / 60_000.0)
    } else {
        format!("{:.1}h", ms as f64 / 3_600_000.0)
    }
}

/// Section header line for detail views.
pub fn section_header(title: &str) -> Line<'static> {
    Line::from(Span::styled(
        format!("  {title}"),
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    ))
}

/// Key-value line for detail views.
pub fn kv_line(key: &str, value: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("    {key}: "), Style::default().fg(Color::DarkGray)),
        Span::raw(value.to_string()),
    ])
}

/// Render a group of key-value pairs with the keys padded to a common
/// width so the values share a single left edge. Alignment is computed
/// once over the whole group rather than padded per call site, keeping
/// the convention (one aligned value column per stack) in one place.
pub fn kv_lines(pairs: &[(&str, String)]) -> Vec<Line<'static>> {
    let key_width = pairs.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    pairs
        .iter()
        .map(|(key, value)| {
            Line::from(vec![
                Span::styled(
                    format!("    {key:<key_width$}: "),
                    Style::default().fg(Color::DarkGray),
                ),
                Span::raw(value.clone()),
            ])
        })
        .collect()
}

/// Build a node-address -> (is_parent, is_child) map from the peers view's
/// `peers` array. Only the peers view carries the tree-role flags, so the Tree
/// and Bloom surfaces join their own peer lists against this map by node address
/// to recover each peer's role. A missing or malformed payload yields an empty
/// map (every peer then falls back to the Other group).
pub fn peer_role_map(
    peers_data: Option<&Value>,
) -> std::collections::HashMap<String, (bool, bool)> {
    let mut map = std::collections::HashMap::new();
    if let Some(arr) = peers_data
        .and_then(|d| d.get("peers"))
        .and_then(|v| v.as_array())
    {
        for p in arr {
            if let Some(addr) = p.get("node_addr").and_then(|v| v.as_str()) {
                let is_parent = p
                    .get("is_parent")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let is_child = p.get("is_child").and_then(|v| v.as_bool()).unwrap_or(false);
                map.insert(addr.to_string(), (is_parent, is_child));
            }
        }
    }
    map
}

/// Enrich a tree/bloom peer Value with `is_parent`/`is_child` looked up in the
/// peers role map by `addr_key` (the peer's node-address field, which differs
/// per surface: `node_addr` on Tree, `peer` on Bloom). A peer not found in the
/// map is left without role flags, so `group_rank` places it under Other.
pub fn enrich_role(
    mut peer: Value,
    role_map: &std::collections::HashMap<String, (bool, bool)>,
    addr_key: &str,
) -> Value {
    let addr = peer
        .get(addr_key)
        .and_then(|v| v.as_str())
        .map(String::from);
    if let Some(addr) = addr
        && let Some(&(is_parent, is_child)) = role_map.get(&addr)
        && let Some(obj) = peer.as_object_mut()
    {
        obj.insert("is_parent".into(), Value::Bool(is_parent));
        obj.insert("is_child".into(), Value::Bool(is_child));
    }
    peer
}

/// The first of `fields` that `entry` carries as a non-empty string, as a
/// stable key for the entry; empty when it carries none of them.
pub fn entry_key(entry: &Value, fields: &[&str]) -> String {
    fields
        .iter()
        .filter_map(|f| entry.get(*f).and_then(|v| v.as_str()))
        .find(|v| !v.is_empty())
        .unwrap_or("")
        .to_string()
}

/// Tree-role group rank for a peer JSON object: parent first (0), then STP
/// children (1), then everything else (2). A node with no parent simply has
/// an empty group 0; a leaf with no children an empty group 1. Shared by the
/// Peers, Tree, and Bloom surfaces so they group peers identically.
pub fn group_rank(peer: &Value) -> u8 {
    let is_parent = peer
        .get("is_parent")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_child = peer
        .get("is_child")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if is_parent {
        0
    } else if is_child {
        1
    } else {
        2
    }
}

/// The section label for a tree-role group rank, matching the Peers tab's
/// box-drawing labels so all three surfaces read consistently.
pub fn group_label(rank: u8) -> &'static str {
    match rank {
        0 => "\u{2500}\u{2500} Parent \u{2500}\u{2500}",
        1 => "\u{2500}\u{2500} STP Children \u{2500}\u{2500}",
        _ => "\u{2500}\u{2500} Other \u{2500}\u{2500}",
    }
}

/// Stable-sort `peers` in place by tree-role group rank, preserving the input
/// order within each group. Callers that want a finer secondary key (e.g. LQI)
/// should sort by that key first, then call this for the group partition, or
/// supply their own comparator keyed off `group_rank`.
pub fn sort_by_group(peers: &mut [Value]) {
    peers.sort_by_key(group_rank);
}

/// Render a group of peers as `Paragraph` lines: a styled section label before
/// each non-empty group (in parent -> children -> other order), a blank
/// separator between groups, and each peer rendered by `render_peer`. Empty
/// groups are omitted (no label). `peers` is expected to already be grouped by
/// `group_rank` (callers sort first). This is the Paragraph-of-Lines analogue
/// of the Peers tab's grouped table, shared by the Tree and Bloom peer lists.
pub fn grouped_peer_lines<F>(peers: &[Value], render_peer: F) -> Vec<Line<'static>>
where
    F: Fn(&Value) -> Line<'static>,
{
    let label_style = Style::default()
        .fg(Color::Yellow)
        .add_modifier(Modifier::BOLD);
    let mut lines: Vec<Line<'static>> = Vec::new();
    let mut last_group: Option<u8> = None;
    for peer in peers {
        let g = group_rank(peer);
        if last_group != Some(g) {
            if last_group.is_some() {
                lines.push(Line::from(""));
            }
            lines.push(Line::from(Span::styled(
                format!("  {}", group_label(g)),
                label_style,
            )));
            last_group = Some(g);
        }
        lines.push(render_peer(peer));
    }
    lines
}

/// Render a sequence of values as Unicode block characters.
///
/// Returns an empty string for empty input. Constant series render as a
/// mid-level row. Used inline beside metric values in the dashboard and
/// as the per-column renderer for the Graphs tab.
pub fn sparkline(values: &[f64]) -> String {
    const BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if values.is_empty() {
        return String::new();
    }
    let (min, max) = values
        .iter()
        .fold((f64::INFINITY, f64::NEG_INFINITY), |(lo, hi), &v| {
            (lo.min(v), hi.max(v))
        });
    let range = max - min;
    values
        .iter()
        .map(|&v| {
            if !range.is_finite() || range <= 0.0 {
                BLOCKS[3]
            } else {
                let norm = ((v - min) / range).clamp(0.0, 1.0);
                let idx = (norm * (BLOCKS.len() as f64 - 1.0)).round() as usize;
                BLOCKS[idx.min(BLOCKS.len() - 1)]
            }
        })
        .collect()
}

/// Extract a `Vec<f64>` from a nested JSON array (e.g., `sparklines.mesh_size`).
pub fn nested_f64_array(data: &Value, outer: &str, inner: &str) -> Vec<f64> {
    data.get(outer)
        .and_then(|o| o.get(inner))
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_f64()).collect())
        .unwrap_or_default()
}

#[cfg(test)]
#[path = "tests/helpers.rs"]
mod tests;
