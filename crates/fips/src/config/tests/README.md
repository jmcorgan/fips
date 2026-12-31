# Configuration tests

Unit tests for files in `crates/fips/src/config/`. Each file here is a test module of a
source file one level up, declared from that file with
`#[cfg(test)] #[path = "tests/<file>.rs"]`, so it stays a child module of
that file and can reach its private items.

- `gateway_prefix.rs`: tests for `gateway.global_prefix` and
  `gateway.enabled` (`gateway.rs`), the keys the OpenWrt init script reads:
  off when absent, kept when the config is written back, and which spellings
  read as a boolean (`true`, `True`, `TRUE` and their `false` forms) and which
  are refused (`yes`, `on`, `1`, mixed case, a quoted value). The init script
  takes the same set, so a change here is a change there too.
  `gateway.rs`'s other tests are still inline there, so this one is declared
  as `mod prefix_tests`, not `mod tests`.
- `udp_interface.rs`: tests for the interface-name rules in
  `Config::validate` (`mod.rs`): the UDP `interface` field, and the Ethernet
  `interface` rules that share the same name check.
- `rekey_switch.rs`: tests for the removed `node.rekey.enabled` key: a file
  that still sets it loads through `Config::load_from_paths`, the key is
  ignored and never written back, and one warning names it. The load runs
  under `LoadLog::hold` (`loadlog.rs`), as the daemon's does, so the test
  also checks that the warning is held during the load and arrives when the
  held log is replayed.
- `tick_setting.rs`: tests for the removed `node.tick_interval_secs` key,
  in the same shape as `rekey_switch.rs`, whose `load_capturing` helper it
  uses: a file that still sets it loads, any value is ignored and never
  written back, and one warning names it and says the tick runs once a
  second. A layered load whose first file sets it also loads, and the later
  file's values apply.
- `removed_nsec.rs`: tests for the removed `node.identity.nsec` key: both
  `Config::load_file` and `Config::load_from_paths` refuse a file that still
  sets it, before the empty-config check, so a file whose only setting is the
  key is refused for the key; the error names the file and the key file the
  node would read (beside the last config loaded), the mode and
  `node.identity.persistent: true`, and never the key. A null value loads.
- `ephemeral_refusal.rs`: tests for an ephemeral start over an existing
  key file in `resolve_identity` (`mod.rs`): refused before anything is
  written or moved, naming the key path and `node.identity.persistent`, a
  dangling symlink included; repeated clean ephemeral starts are not refused
  and leave no key; a persistent start still uses the key. Also
  `key_file_npub`, which names a key an earlier release set aside: it reads
  an ordinary key file and nothing from a symlink, a non-key or an
  oversized file.
- `key_save.rs`: tests for a key save that fails part way
  (`write_key_file`, `mod.rs`). A first persistent start that cannot write
  its key leaves no key file, and the next start generates and saves one; a
  failed overwrite keeps the old key and its mode; neither leaves a
  temporary file, nor does a save that fails at the rename. A
  `fips.key.tmp` left by an interrupted save is replaced, and so is a
  symlink there, without touching its target. The write is made to fail by
  a file size limit of zero, which holds for the whole process, so those two
  tests run in a child process (`testutil::shortage::run_in_child`). That an
  overwrite by root keeps the old file's owner needs root, so its test is
  `#[ignore]`d and run by `testing/root-tests.sh`. Unix only: the replacing
  of an existing key on Windows is covered by no test.
- `windows_legacy.rs`: tests for what Windows no longer reads from the
  drive-relative `\etc\fips`: `etc_files` (`mod.rs`) reports the peer lists
  left there as well as the config and key; the config search does not
  probe it (`cfg(windows)`, so GitHub CI's Windows job only); and a start
  that loads no config keeps its key in `SYSTEM_CONFIG_DIR`.
- `buffers.rs`: tests for the internal buffer sizes in `Config::validate`
  (`mod.rs`): the floor of 1 on `node.buffers.host_channel`, and its default
  for a file that does not name it.
- `grants.rs`: tests for `node.native_api.grants`: the default writes no
  key, an entry reads from the documented shape, the IPv6 adapter's built-in
  grant in `NativeApiConfig::effective_grants` (`node.rs`) keeps port 256
  unless an entry takes it and keeps its feed and learn request either way,
  and the rules `Config::validate` refuses an entry by.
- `sockets.rs`: tests for `ipv6tun_socket` and `ipv6tun_client` (`mod.rs`),
  which place the IPv6 adapter's status socket beside the control socket: on
  Unix a sibling with `-ipv6tun` before the extension, distinct for any two
  control sockets in one directory, none for a path with no file name, and
  for a client a symlink to the control socket followed first while a path
  that does not exist is used as given; on Windows the control port plus 2.
- `merge.rs`: tests for how a later file's `tun` and `dns` sections and
  `node.identity.persistent` layer over an earlier one's, with
  `TunConfig::merge` and `DnsConfig::merge` (`crates/fips/src/ipv6tun/config.rs`)
  holding the sections' rules. Through `Config::load_from_paths` (`mod.rs`),
  with real files, each on-off setting takes the value of the last file that
  names it, and a bare section header names nothing. Through `Config::merge`,
  which has only parsed values, the TUN turns on but not off and
  `dns.enabled` is always taken. Each optional field is replaced only when a
  later file sets one.
- `signal_ttl_floor.rs`, `attempt_timeout_floor.rs` and
  `offer_limit_floors.rs`: tests that a node built from a configuration
  with a Nostr rendezvous setting below its protocol floor runs at the
  floor: `signal_ttl_secs` at 120 s, `attempt_timeout_secs` at 10 s,
  `max_concurrent_incoming_offers` at 16 and `max_concurrent_offers_per_npub`
  at 4, a per-sender limit of 0 included; that each at or above its floor is
  kept; and that a signal lifetime raised to 120 s is refused by the
  replay-window check when `replay_window_secs` is not above 240 s.
- `path.rs`: tests for the multipath settings: `node.path` (`PathConfig`,
  `node.rs`) reads every key and defaults to multipath on, kinds mixed
  and this implementation's own values for the rest, each transport's `role`
  (`transport.rs`) takes all four values and defaults to `normal`, `kind` is
  taken by UDP and TCP and refused elsewhere, a configuration that names
  none of them writes none back, `Config::validate` refuses a zero dwell,
  probe interval or sample count, more than 255 samples and a margin under
  1.0 or not a number with a message naming the key, and the section layers
  per key across files through `Config::load_from_paths`.
- `floors.rs`: tests for `Config::apply_floors` (`floors.rs`): a value outside
  its protocol bound runs at the bound with one warning, target
  `fips::config`, naming the key, the configured value and the value used,
  among them an MMP one-way delay window (`node.mmp.owd_window_size`,
  `node.session_mmp.owd_window_size`) below 2, which runs at 2, and above
  4096, which runs at 4096; a session idle timeout of 0, which turns the
  removal off, is kept; a lookup forward interval above 2 s runs at 2 and one
  below 2 is kept, each with one warning; a value inside its bound, and every
  shipped default, is kept without a warning; a second call changes nothing;
  and `Node::with_identity` applies the bounds as `Node::new` does. The bloom
  acceptance cap, a float, has its own tests: a cap outside `[0.20, 1.0)`
  (below 0.20, 1.0 or more, or NaN) runs at 0.20 with one warning, and a cap
  inside it is left alone with none. So does the child echo threshold, a float
  too: below 0.8 it runs at 0.8 with one warning, and 0.8 and above, and NaN,
  are left alone. So does the lookup retry ladder
  (`node.lookup.attempt_timeouts_secs`), a list: an empty ladder runs as the
  default ladder, and a ladder over 255 entries runs its first 255, each with
  one warning; the default ladder and a 255-entry ladder are left alone, and a
  second call changes neither. So do the transports' `mtu` keys: on each of
  the six types, unnamed and named, a value below 256 runs at 256 with one
  warning naming that instance's key, and 256 and above, and one left unset,
  are kept. Also the test-only
  `node.cache.test_coord_ttl_secs`: it is written back only when set, survives
  layering through `load_from_paths` and loads through `load_file`, is used by
  `CacheConfig::coord_ttl` only in a `test-overrides` build, and is kept with
  its warning on every `apply_floors` call. `floors.rs` has no inline test
  block, so it declares this file as its `mod tests`, and the tests are
  `floors::tests`.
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
  `Config::validate` (`mod.rs`). A `node.native_api.max_flows` of 0 is
  refused at load, naming the key, and 1, the smallest working ceiling, is
  accepted.
- `tor_auth.rs`: tests for `Config::validate_tor_auth`, called from
  `Config::validate` (`mod.rs`). A Tor `control_auth` password holding a
  line feed, or a carriage return in a named instance's password, is
  refused at load, naming the instance's key and not echoing the password.
  An ordinary password, quotes included, and both cookie forms are
  accepted.
- `socket_path.rs`: tests for the default Unix socket path (`resolve_for`,
  `mod.rs`). A root process takes `/run/fips/<name>`, or
  `/var/run/fips/<name>` under the macOS and FreeBSD policy when
  `/run/fips` is absent, even with a valid `XDG_RUNTIME_DIR` and no
  directory present, and never a `/tmp` path. A non-root process keeps the
  XDG and `/tmp` fallbacks. The older resolver tests stay in `mod.rs`'s
  inline `tests` module. Unix only.
- `root_search.rs`: tests for the search a start without `--config` makes
  (`search_for`, `mod.rs`). A root start reads only the system config paths,
  never the user config directory, `~/.fips.yaml` or `./fips.yaml`, and
  refuses a file there that root does not own, naming the file, its owner
  and `--config`, or whose owner cannot be read; a system path with nothing
  there is passed over. A root-owned system file that is group- or
  world-writable is refused too, naming the file, which write bit is set,
  its mode and the `chmod 600` or `chmod 640` that fixes it; modes 0600,
  0640, 0644 and 0400 are read, a file root does not own is refused for its
  owner first, and a writable user file is only skipped. `stat_of` reports a
  file's owner and permission bits, following a symlink to its target. The
  user files a root start finds present are listed as skipped. Any other
  start reads every search path and skips nothing. `load_as`, which
  `Config::load` calls with the running uid, is tested end to end on files
  in a temporary directory: under root a user file's settings do not apply
  and a warning names the file, a system file of mode 0664 or 0646 is
  refused and one of 0600 or 0640 is read; under any other uid the user file
  layers over the system file, writable or not. `Config::load_file`, which
  `--config` uses, reads a world-writable file as given. The effective uid
  and the file lookup are parameters, since the tests neither run as root
  nor write the system paths; the one line in `Config::load` passing the
  real ones is not exercised. Unix only.
- `defaults.rs`: one test per configuration section with a hand-written
  `Default` (the `node.*` sections in `node.rs`, `PeerConfig` in `peer.rs`,
  `DnsConfig` in `crates/fips/src/ipv6tun/config.rs`, `LanRendezvousConfig` in
  `crates/fips/src/mdns/mod.rs`): `Default::default()` equals what serde fills in for a
  file that names none of the section's keys, compared by `Debug` output so
  fields that are never written back are covered too. `NodeConfig` and
  `Config` are also parsed from a file that names every nested section with
  nothing under it, because a section a file leaves out comes from its
  `Default` on both paths and so compares nothing. Each `Default` builds its
  values from the serde default functions, so a value is defined once; these
  tests catch a `Default` that writes a literal again and gets it wrong. They
  hold `mod.rs`'s `ENV_MUTEX`, because the default socket paths read
  `XDG_RUNTIME_DIR`, and release it before asserting, so a failure does not
  poison it for the tests in `mod.rs` that take it.
- `nostr_peers.rs`: tests for which configured peers use Nostr traversal
  (`peer.rs`): `PeerAddress::is_nat` holds for a `udp` address of `nat` in
  any letter case and on a named UDP instance, and not for a dialled address
  or another transport; `PeerConfig::uses_nostr` holds for a `via_nostr`
  peer and for a peer with a `nat` address, and not for a peer with only
  dialled addresses. The node answers offers only from these peers under
  the `configured_only` and `disabled` policies. `peer.rs` still carries an
  inline test block, so it declares this file as `mod nostr_peers`.
- `gateway.rs`: tests for the gateway's start-up warnings about its
  configuration (`gateway.rs`), declared from that file as
  `mod warning_tests`. A port forward whose target the host routes out of the
  mesh interface draws one warning naming its listen port and target
  (`GatewayConfig::warn_mesh_forwards`); a forward routed out of the LAN, or
  whose route was not looked up, draws none. The mesh interface is the name
  given (the daemon's `tun.name`), not a fixed `fips0`. A config that sets
  any key of the removed `gateway.conntrack` section still loads and draws
  one warning naming each key set (`GatewayConfig::warn_conntrack`), since
  the section never had an effect; one that sets none draws no warning, and
  a config written back by `to_yaml` carries no `conntrack` section. The
  older gateway config tests
  stay in `gateway.rs`'s inline `tests` module.

`mod.rs` declares the others as `mod udp_interface_tests`, `mod rekey_switch`,
`mod tick_setting`, `mod removed_nsec`, `mod ephemeral_refusal`,
`mod key_save`, `mod windows_legacy`, `mod buffers`, `mod grants`,
`mod sockets`, `mod merge`,
`mod signal_ttl_floor`, `mod attempt_timeout_floor`, `mod offer_limit_floors`,
`mod path_tests`, `mod native_flows`, `mod tor_auth`, `mod socket_path`,
`mod root_search` and `mod defaults`, not as `mod tests`, because `mod.rs`
still carries an inline `mod tests` block of that name. That block, and the
inline blocks in the other files here, predate the rule that unit tests live
in this directory; moving them is a separate change. Once `mod.rs`'s block
has moved, its tests and these can share the usual `mod tests;` declaration.
