# src/bin/fipstop/ui

The drawing code of `fipstop`: one module per tab, the shared rendering
helpers, the keybinding registry, and the render snapshot tests. Every
function here reads the JSON replies stored on `App` (`../app.rs`) and
draws them into a `ratatui` frame. Nothing here talks to a socket; the
only `App` state a draw changes is what layout decides, such as clamped
scroll offsets, table selection and the Transports tab's row count.
`../main.rs` calls `ui::draw` once per loop.

## Files

- `mod.rs`: `draw`, which lays out the tab bar, the active tab's content
  and the status bar, and draws the `?` help overlay and the disconnect
  confirmation over them; and `draw_content`, the dispatch from `Tab` to
  each tab's `draw`. `Tab::Links` and `Tab::Cache` draw nothing: their
  replies feed other tabs' detail views. `row_keys` gives the stable key
  of each selectable row of a table tab, in the order its table shows
  them (each tab module builds its own from the same order its `draw`
  uses), `sorted_peers` is the Peers tab's displayed order, and
  `link_parent` names the transport a link row sits under; `App`
  reads them to keep a selection on its entry.
- Tab modules, each with a public `draw`:
  - `dashboard.rs`: the Node tab (runtime, identity, state and node
    statistics from `show_status`).
  - `listening.rs`: the Node tab's "Listening on fips0" panel, from
    `show_listening_sockets`.
  - `peers.rs`: the Peers tab, a table grouped by role (parent, tree
    children, other) with a detail pane. Its `sorted` is the one place
    that order is decided.
  - `transports.rs`: the Transports tab, transports with their links
    nested under them, and transport and link detail views. Its column
    set narrows below a width threshold rather than letting the layout
    shrink every column.
  - `sessions.rs`: the Sessions tab, table and detail.
  - `tree.rs`: the Tree tab, the node's position, tree statistics and
    peers, in three panes.
  - `bloom.rs`: the Filters tab (`show_bloom`), filter state, statistics
    and per-peer filters, in three panes.
  - `mmp.rs`: the Performance tab (`show_mmp`), link and session metrics
    in two panes.
  - `routing.rs`: the Routing tab, routing state, statistics and the
    coordinate cache (from `show_cache`), in three panes.
  - `graphs.rs`: the Graphs tab, history metrics as stacked braille
    mini-plots (two samples per cell, a 25-entry lookup table, a
    row-keyed green to red gradient), by metric or by peer.
  - `gateway.rs`: the Gateway tab, the gateway summary and its mapping
    table, from the gateway's socket.
- `help.rs`: the keybinding registry, one static table keyed by tab and
  `UiMode`, from which both the status bar's context hints and the `?`
  overlay are rendered, and the disconnect confirmation modal.
- `helpers.rs`: shared pieces: the pane block with its focus style,
  scroll clamping, JSON field readers that render a missing field as
  `-`, `entry_key` (a row's stable key from the first identifying field
  it carries), the byte, throughput, elapsed-time and hex formatters, and
  `format_count`, which fits any count into six cells for a table column.
- `testkit.rs` (tests only): renders a draw function into an in-memory
  `TestBackend` of a fixed size from canned JSON, and exposes the result
  as a text grid with per-cell style lookups.
- `snapshots.rs` (tests only): the render snapshot tests. Each renders a
  draw function from a canned `show_*` payload and asserts on the text
  grid and, where colour carries meaning, on cell styles. The expected
  output is written in the tests themselves; there are no fixture files.

- `tests/`: unit tests kept outside their source file, each a child
  module of the file it tests: `tests/helpers.rs` tests `truncate_hex`.
  Its README names each file.

`graphs.rs` and `help.rs` also carry inline `mod tests` blocks: the
resampling and braille table tests, and `registry_keys_exist_in_dispatch`.

## Rules for this level

- **The help registry is the one source of key hints.** The footer and
  the overlay both render from it, and `registry_keys_exist_in_dispatch`
  checks every key it names against a copy of the key set `../main.rs`
  dispatches. A new binding is added to the dispatch, the registry and
  that copy together.
- **One order per table.** A tab's `row_keys` and its `draw` build their
  rows from the same function, so a row index means the same entry to
  both.
- **Tolerate a missing field.** Read reply fields through the
  `helpers.rs` readers, which render an absent field as `-`: an older or
  newer daemon may send a different set of keys.
- **Fit an 80-column terminal.** An over-subscribed `ratatui` layout
  shrinks every column and clips them all, so the Transports table drops
  its byte counters below a width threshold and its detail view stacks
  under the table on narrow screens. A new wide table needs the same
  care.
- **Size a fixed field for the largest realistic value.** A table cell
  clips what does not fit, so a long count reads as its first few digits;
  a counter in a table column goes through `format_count`. A padded field
  in a line of spans (`{:>N}`, or a name through `truncate_name`) must hold
  the value it will really carry, such as a Bloom filter sequence, which
  starts at a random origin below 2^62.
- A change to a tab's layout updates or adds its test in `snapshots.rs`.
