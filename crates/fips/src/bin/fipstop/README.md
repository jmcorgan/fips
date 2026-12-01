# crates/fips/src/bin/fipstop

`fipstop`, the terminal monitor for a running daemon, built on `ratatui`.
It is a directory binary: `main.rs` is the `[[bin]]` target in
`Cargo.toml`, and the other files are its modules. It links the `fips`
library only for the config path helpers (`default_control_path`,
`default_gateway_path`, `ipv6tun_client`), the control socket's
`compose`, the socket peer check and the version string; everything it
shows comes from the control sockets of the daemon, its IPv6 adapter
and the gateway.

## Data flow

Each refresh (every 2 seconds by default, `-r`) `fetch_data` in `main.rs`
asks the control socket for `show_status`, which feeds the status bar,
and for the active tab's command (`Tab::command` in `app.rs`), plus the
cross-reference queries some detail views and groupings need
(`show_links`, `show_transports`, `show_peers`, `show_cache`). The
Graphs tab fetches its series with `show_stats_all_history` and
`show_stats_history_all_peers`, and its peer list with `show_stats_peers`
on every refresh. The Gateway tab asks the gateway's own
control socket (`--gateway-socket`) for `show_gateway` and
`show_mappings`. The IPv6 adapter's status socket beside the control
socket is asked for the TUN keys of `show_status` when the node's reply
leaves them out, and for `show_listening_sockets` on the Node tab, which
falls back to the node's control socket when the adapter does not answer;
when the adapter cannot be reached it is skipped for the next 10 fetches.

Replies are stored as JSON on `App` and drawn by `ui::draw`. After each
refresh, `App::follow_selection` moves the active tab's selection back onto
the entry it was on, by the stable key `ui::row_keys` gives each row, and
closes the detail when that entry is gone. Key events come from an input
thread (`event.rs`); the one command `fipstop` sends that changes the
daemon is `disconnect`, behind a confirmation modal.

## Files

- `main.rs`: the command line (`-s` control socket, `--gateway-socket`,
  `-r` refresh), the main loop and key dispatch, `fetch_data`, the
  adapter skip logic, and terminal setup and restore (including a panic
  hook that restores the terminal).
- `app.rs`: `App`, the whole UI state: the active `Tab`, stored replies,
  selection, sort, scroll and pane focus, detail views, the disconnect
  confirmation and the Graphs tab's mode and selection. A selection is kept
  as a row index for drawing, plus the selected entry's stable key
  (`selected_keys`, `graph_key`), from which the index is re-derived
  after each refresh and each change of the Transports tab's expanded
  rows. Collapsing every transport (`c`) moves a link selection to its
  transport. The Graphs by-peer views key a peer on its node address, not
  its npub, because the daemon reports a disconnected peer's node address
  in place of its npub. The peer view has no detail to close, so when its
  peer leaves the stats history it shows the peer now at that position.
  `Tab` maps each tab to its label, its group, its control command and the
  reply key holding its rows. `Links` and `Cache` are `Tab` variants that
  are not in `Tab::ALL`: their data is fetched for cross-references only.
- `client.rs`: `ControlClient`, one request and one reply line per
  connection to a control-style socket (a Unix socket, or a TCP port on
  Windows). It checks who serves the socket before sending anything
  (`fips::utils::sockpeer`); `probe` reports an unreachable socket as
  `None` rather than an error.
- `event.rs`: `EventHandler`, the input thread that turns terminal events
  and the refresh tick into `Event`s. Its poll is bounded so `stop` can
  join it at quit before the terminal is restored.
- `tests.rs`: tests of how `fetch_data` composes the IPv6 adapter's
  answers, and of each tab's selection and detail following its entry
  across refreshes, against fake Unix sockets in a temporary directory
  (Unix only).
- `ui/`: the drawing code, one file per tab plus shared helpers and the
  render snapshot tests; its README describes it.

## Rules for this level

- **The daemon's replies are the only data source.** A view that needs a
  value the daemon does not send needs a control socket change first
  (`../../control/`), with its schema fixture.
- **Check the server before sending.** Every connection goes through
  `ControlClient`, which refuses a socket served by an account other than
  root, the user's own or `fips`.
- **Restore the terminal on every exit.** Stop the input thread before
  leaving raw mode, or stray input bytes echo onto the restored screen.
- **A selection follows its entry, not its row.** A refresh can reorder,
  insert or remove rows, so anything that acts on the selected entry (the
  detail pane, the disconnect confirmation) reads it through the key
  `ui::row_keys` gives it. A new selectable table adds its key there.
- **Fetch failures are not fatal.** A failed `show_status` marks the
  connection disconnected in the status bar, and a failed panel or
  cross-reference query leaves that panel empty or ungrouped; the loop
  keeps running.
- New tests go in `tests.rs` or `ui/snapshots.rs`; `ui/help.rs` and
  `ui/graphs.rs` still carry older inline `mod tests` blocks.
