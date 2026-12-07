# crates/fips/src/control/snapshots

Golden JSON fixtures for the control socket's reply schema, plus one
request fixture. They catch accidental schema drift (a renamed, retyped
or dropped field) in the replies `fipsctl`, `fipstop` and scripts parse.

## How the reply fixtures are made and checked

The snapshot tests in the inline `tests` module of `../queries.rs` build
a node with a fixed identity seed (`[0xAB; 32]`), the default
configuration and no peers, links, sessions, transports or cache
entries, with its peer ACL pointed away from the host's real files. Each
test renders one handler's reply in the `{"status": "ok", "data": ...}`
envelope a client receives, replaces the value of every key in
`VOLATILE_KEYS` (version, pid, paths, and every wall-clock field) with
`"<redacted>"`, sorts object keys, pretty-prints it, and compares it with
`<name>.json` here, ignoring CRLF line endings and whitespace at the end
of the file. Trailing spaces on a line inside it still count.

Empty state is enough because every top-level key still appears; the
shape of rows inside the empty arrays is covered elsewhere.

A missing fixture is written from the current output and the test
passes; the next run enforces it. To accept an intentional schema change,
delete the affected `.json` files, re-run the tests, and review the diff
before committing it.

## Files

- `show_*.json` named for a command: the reply to that command from the
  empty test node (`show_status`, `show_acl`, `show_peers`, `show_links`,
  `show_tree`, `show_sessions`, `show_bloom`, `show_mmp`, `show_cache`,
  `show_connections`, `show_transports`, `show_routing`,
  `show_identity_cache`, `show_native_flows`, `show_stats_list`,
  `show_stats_history`, `show_stats_all_history`, `show_stats_peers`,
  `show_stats_history_all_peers`).
- `show_transports_with_interface.json`: `show_transports` with one
  Ethernet transport on an interface no host has, the only fixture with a
  populated row; it pins the `interface` block. Its test runs on Linux
  and macOS only.
- `show_status_composed.json` and `show_status_fallback.json`: written by
  `../tests/queries.rs`. The first is the node's `show_status` with the
  IPv6 adapter's keys merged in, a byte copy of the node's fixture from
  before the adapter answered those keys, plus `published_at_ms`; the
  second is the reply with no adapter, whose keys show the fallback
  values.
- `probe_report.json`: the JSON shape of a probe report, built by hand
  from a terminal outcome in `probe_report_json_shape` in
  `../queries.rs`. It pins field names, nesting and the flattened stage
  status of `../probe.rs`.
- `fipsctl_path_requests.json`: not a reply fixture, and no test writes
  it. It lists the requests `fipsctl path pin`, `path show` and
  `path unpin` send, each with its command line, using `<npub>` and
  `<addr>` placeholders. It is read by `include_str!` from
  `../../bin/tests/fipsctl_path.rs`, which checks the client builds these
  requests, and from `../../node/tests/path_control.rs`, which sends them
  through the control protocol to a node, so the client and the daemon
  are tested against one source.

## Rules for this level

- **A fixture diff is a schema change.** Regenerate a fixture only when
  the change is intended, and review the diff: it is what an operator's
  script will see.
- **Fixtures are found by name.** Each test opens `<name>.json` for the
  name it passes; nothing lists this directory, so a file no test names
  is dead and is not flagged.
- **Fixtures carry no host state.** A value that depends on time, the
  process or the filesystem goes in `VOLATILE_KEYS` rather than into a
  fixture.
- Edit `fipsctl_path_requests.json` by hand, and change both of its
  readers with it; `fipsctl_path.rs` asserts it holds exactly three
  cases.
