# Config unit tests

Unit tests for the files in `src/config/`. Each file here is a test module of
a source file one level up, declared from that file with
`#[cfg(test)] #[path = "tests/<file>.rs"]`, so it is a child module of its
source file and can reach that file's private items.

- `floors.rs`: tests for `Config::apply_floors` (`src/config/floors.rs`). A
  bloom update debounce below 500 ms runs at 500, and a bloom acceptance cap
  outside `[0.20, 1.0)` (below 0.20, 1.0 or more, or NaN) runs at 0.20, each
  with one warning naming the key, the configured value and the value used.
  An MMP one-way delay window (`node.mmp.owd_window_size`,
  `node.session_mmp.owd_window_size`) below 2 runs at 2 and one above 4096
  runs at 4096, with the same warning. A debounce of 500 ms or more, a cap in
  `[0.20, 1.0)` and a window from 2 to 4096 are left alone with no warning.
  An empty lookup retry ladder (`node.lookup.attempt_timeouts_secs`) runs as
  the default ladder, and a ladder over 255 entries runs its first 255, each
  with one warning; the default ladder and a 255-entry ladder are left alone.
  A second `apply_floors` call changes nothing and warns nothing.
- `lookup_ladder.rs`: tests for the lookup retry ladder against the transit
  forward limit, declared from `node.rs` as `mod lookup_ladder`. With the
  default ladder and forward interval, a transit that forwarded one attempt
  forwards the next however late the originator's tick falls, and with up to
  999 ms of difference in the two attempts' path delays; a rung equal to the
  interval is suppressed with 200 ms of difference. The default keeps four
  attempts and a 15 s budget. `LookupConfig::warn_rungs` warns once, naming
  the key and the interval, when a rung before the last is not longer than
  `forward_min_interval_secs`, and stays quiet for the default, a short last
  rung and a single rung; `Node::new` gives that warning.
- `native_flows.rs`: tests for the native API flow ceiling in
  `Config::validate`, declared from `mod.rs` as `mod native_flows`. A
  `node.native_api.max_flows` of 0 is refused at load, naming the key, and 1,
  the smallest working ceiling, is accepted.
- `tor_auth.rs`: tests for `Config::validate_tor_auth`, called first in
  `Config::validate`, declared from `mod.rs` as `mod tor_auth`. A Tor
  `control_auth` password holding a line feed, or a carriage return in a
  named instance's password, is refused at load, naming the instance's key
  and not echoing the password. An ordinary password, quotes included, and
  both cookie forms are accepted.
- `socket_path.rs`: tests for the default Unix socket path (`resolve_for`),
  declared from `mod.rs` as `mod socket_path`. A root process takes
  `/run/fips/<name>`, or `/var/run/fips/<name>` under the macOS and FreeBSD
  policy when `/run/fips` is absent, even with a valid `XDG_RUNTIME_DIR` and
  no directory present, and never a `/tmp` path. A non-root process keeps the
  XDG and `/tmp` fallbacks. The older resolver tests stay in `mod.rs`'s inline
  `tests` module.
- `root_search.rs`: tests for the warning a root start gives for the user
  configs it read (`warn_for`), declared from `mod.rs` as `mod root_search`.
  A root process that took its config from the search warns once for each
  file it read outside the system config paths (the user config directory,
  `~/.fips.yaml`, `./fips.yaml`), naming the file and `--config`. It does
  not warn for the system config, when `--config` named the file, or when
  not running as root. Every search path after the system paths draws the
  warning. It is logged at ERROR, which no `node.log_level` value filters
  out, so a planted file cannot hide the warning about itself.
- `gateway.rs`: tests for the gateway's start-up warnings about its
  configuration (`src/config/gateway.rs`), declared from that file as
  `mod warning_tests`. A port forward whose target the host routes out of the
  mesh interface draws one warning naming its listen port and target
  (`GatewayConfig::warn_mesh_forwards`); a forward routed out of the LAN, or
  whose route was not looked up, draws none. The mesh interface is the name
  given (the daemon's `tun.name`), not a fixed `fips0`. A config that sets
  any `gateway.conntrack.*` key still loads and draws one warning naming each
  key set (`GatewayConfig::warn_conntrack`), since the gateway never applies
  them; one that sets none draws no warning. The older gateway config tests
  stay in `gateway.rs`'s inline `tests` module.
