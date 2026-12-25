# crates/fips/src/config

The YAML configuration: the types every `fips.yaml` key deserializes
into, the search and layering of config files, validation and the
bounds applied before a node runs, the node identity's key files, and the
default paths of the Unix sockets. The module is `crate::config`,
declared `pub` in `../lib.rs`, which re-exports `Config`, `ConfigError`,
`IdentityConfig`, `NymConfig`, `TorConfig` and `UdpConfig` at the crate
root.

`Config` has six sections: `node` (`NodeConfig`), `tun` and `dns` (whose
types, `TunConfig` and `DnsConfig`, live in `../ipv6tun/config.rs`),
`transports`, `peers`, and on Linux `gateway`. The daemon
(`../bin/fips.rs`) and the gateway (`../bin/fips-gateway.rs`) load it;
`fipsctl` and `fipstop` use only the path helpers and the key file
functions. Nearly every subsystem reads its section from the loaded
`Config` the node holds.

## Loading

`Config::load` reads the files `Config::search_paths` lists, lowest
priority first: on Unix `/etc/fips/fips.yaml`, probed so existing
installs keep working; then on macOS, FreeBSD and Windows the packaged
system directory (`SYSTEM_CONFIG_DIR`: `/usr/local/etc/fips` or
`C:\ProgramData\fips`, the only system path on Windows); the user config
directory; the legacy `~/.fips.yaml`; and `./fips.yaml`. On Unix a
process running as root reads only the system paths, and refuses a file
there that root does not own or that is group- or world-writable
(`search_for`, which takes the owner and mode from `stat_of`, following a
symlink to the file it names); `load_as` names in a warning each config it
finds at a user location and does not read.
`load_from_paths` layers them: in `node`, and for `tun.enabled`,
`dns.enabled` and `node.identity.persistent`, a key a later file sets
wins and a key set only earlier survives; the other sections follow
`Config::merge`. Deprecated keys are folded while parsing (a
`node.discovery` block into `node.lookup` and `node.rendezvous`), and
removed keys (`node.rekey.enabled`, `node.tick_interval_secs`) are
ignored with a warning. The removed `node.identity.nsec` is the exception:
the config never holds the node's key, and a file that still sets one is
refused with `RemovedNsec`, by both loaders and before the empty-config
check, since ignoring it would start the node as another identity. A file
that loads to nothing reachable (`node.identity.persistent` off, no
transports, no peers, no gateway) is taken to be blanked by accident and
refused with `EmptyConfig`, judged on the merged result.

The daemon loads before it has a log subscriber, so it loads under
`LoadLog::hold` and replays the held warnings once logging is set up.
After loading, `validate` refuses inconsistent settings and
`apply_floors` (in `floors.rs`) brings protocol-bounded values inside
their bounds.

## Files

- `mod.rs`: `Config` and its load, merge, validate and `to_yaml`;
  `ConfigError`; `IdentityConfig`, `resolve_identity` and the key file
  functions (`read_key_file`, `write_key_file`, `write_pub_file`,
  `key_file_path`, `pub_file_path`, `legacy_key_fallback`); the warnings
  about configs left in or loaded from legacy locations (`warn_legacy*`);
  the root search rule (`search_for`, `load_as`); and the socket path resolvers
  (`resolve_default_socket`, `default_control_path`,
  `default_gateway_path`, `ipv6tun_socket`, `ipv6tun_client`,
  `is_managed_socket_parent`). Re-exports the section types from the
  files below.
- `node.rs`: every `node.*` subsection (`LimitsConfig`,
  `RateLimitConfig`, `RetryConfig`, `NetmonConfig`, `CacheConfig`,
  `LookupConfig`, `RendezvousConfig` with its Nostr and LAN parts,
  `TreeConfig`, `BloomConfig`, `SessionConfig`, the MMP configs,
  `ControlConfig`, `NativeApiConfig` and its grants, `BuffersConfig`,
  `RekeyConfig`, `EcnConfig`, `PathConfig`, `SwitchConfig`,
  `ProbeConfig`) and `NodeConfig` itself.
- `transport.rs`: `TransportsConfig` and the per-transport types
  (`UdpConfig`, `EthernetConfig`, `TcpConfig`, `TorConfig` with its
  directory service, `BleConfig`, `NymConfig`), and `TransportInstances`,
  which lets each transport be configured as one unnamed instance or as
  a map of named ones.
- `peer.rs`: `PeerConfig`, `PeerAddress`, `ConnectPolicy` and
  `TransportSpec`, the static peers. `PeerConfig::uses_nostr` names the
  peers reached by Nostr traversal (`via_nostr`, or a `udp` address of
  `nat`), whose offers the node answers under the `configured_only` and
  `disabled` policies.
- `gateway.rs`: `GatewayConfig`, `GatewayDnsConfig`, `PortForward`,
  `Proto`, the `gateway` section. Compiled on Linux
  only. `testing/openwrt/scenarios.sh` reads this file's text.
- `floors.rs`: the bounds and `Config::apply_floors`. A value outside its
  bound is not refused: the node runs at the bound and logs one warning
  naming the key, the configured value and the value used. It also warns
  about values kept but capped where used, about a lookup forward interval
  below 2 s, which is kept, and about the test-only key
  `node.cache.test_coord_ttl_secs`, which only a `test-overrides` build
  honours.
- `loadlog.rs`: `LoadLog`, the tracing layer that holds events raised
  during a load and replays them later, all under target `fips::config`.
- `tests/`: unit tests kept outside their source files; its README names
  each.

## Rules for this level

- **A config written for an older release keeps loading.** Removed keys
  are ignored with a warning naming them, deprecated keys are folded into
  their replacements, and an out-of-bounds value runs at its bound.
  Refusing a key that deployed configs carry stops nodes from starting on
  upgrade.
- **Unknown keys are refused below `node`, not in it.** The transport,
  peer and Nostr rendezvous types carry `deny_unknown_fields`;
  `NodeConfig` does not, which is how the deprecated `node.discovery`
  block still parses. A new `NodeConfig` field that must not be written
  back when unset is an `Option`, for the same reason.
- **A default value is written once.** A field's default lives in the
  serde default function its `#[serde(default = "...")]` names, and the
  section's hand-written `Default` calls that function rather than
  repeating the literal, so `Config::default()` and a file that leaves the
  key out cannot disagree. A section with a container `#[serde(default)]`
  (`PathConfig`, `SwitchConfig`, `ProbeConfig`) has only its `Default`.
  `tests/defaults.rs` checks each section.
- **Losing an identity is not recoverable.** A node's npub, address and
  IPv6 address all derive from its key. `resolve_identity` aborts when a
  key file exists but cannot be read rather than generating a new one,
  `legacy_key_fallback` finds a key stranded at the legacy system
  directory, and an ephemeral start beside an existing `fips.key` is
  refused rather than run as a new identity. `write_key_file` refuses a
  symlink at the path, and writes to `fips.key.tmp` and renames it over the
  path, so a write that fails leaves what was there: no file, or the old
  key. An empty or partial `fips.key` would refuse every later start.
- **Key material is zeroized.** The nsec read from a key file and held in
  `ResolvedIdentity` is cleared on drop. The config never holds a key: a
  file that still sets `node.identity.nsec` is refused.
- **A root process never takes a user-writable socket path.** The
  default socket resolver gives root `/run/fips` (or `/var/run/fips` on
  macOS and FreeBSD) only, never `XDG_RUNTIME_DIR` or `/tmp`. Other
  processes may fall back to those, which is safe only because the
  clients check who serves a socket (`../utils/sockpeer.rs`).
- **The shipped OpenWrt config must parse.** A test in the repository
  checks crate (`crates/repo-checks/src/tests/openwrt_config.rs`) parses
  the OpenWrt package's `fips.yaml` with this module's `Config`, so a type
  change that breaks it fails the unit tests. It reads the file from
  outside this crate, which is why it is not here. (The same crate's
  `packaging.rs` reads the packaged configs too, but checks only the Cargo
  features they name.)
- New unit tests go in `tests/`. `mod.rs`, `node.rs`, `transport.rs`,
  `gateway.rs` and `peer.rs` still carry older inline `mod tests` blocks.
