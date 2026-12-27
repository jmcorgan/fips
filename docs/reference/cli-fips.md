# `fips`

The FIPS mesh network daemon.

## Synopsis

```text
fips [-c FILE] [--log-file FILE]
```

On Windows the same binary additionally accepts `--install-service`,
`--uninstall-service`, and (used internally by the service control
manager) `--service`. On macOS it also accepts `--ble-agent` and
`--ble-agent-socket`, which run it as the Bluetooth agent instead of the
daemon.

## Description

`fips` is the FIPS daemon. It loads a YAML configuration, resolves an
identity, brings up the TUN adapter, listens on configured transports,
authenticates peers, maintains the spanning tree, and forwards mesh
traffic. There is one daemon per node.

The daemon stays in the foreground, logging to stdout (or to the file
named by `--log-file` or `node.log_file`), until it receives `SIGINT` or
`SIGTERM`. An error that stops it before logging is set up, such as a
configuration that does not load, is also written to stderr, unless a
log file is open and stderr is not a terminal. On Windows, the service
variant is controlled through the standard service control manager.

## Options

| Flag | Argument | Description |
| ---- | -------- | ----------- |
| `-c`, `--config` | `FILE` | Use `FILE` as the configuration. Skips the default search paths. |
| `--log-file` | `FILE` | Log to `FILE` instead of stdout, rolled by size at `node.log_max_size_mb` and kept to `node.log_max_files` rolled files. Overrides `node.log_file`, and is opened before the configuration loads, so a configuration error is logged there too. The macOS package passes it from the launchd plist. See [configuration.md](configuration.md). |
| `-V` | — | Print the short version, `<version> (rev <git-hash>)`. The `rev` part is omitted when the build could not read a git revision, as in a package built from a git worktree. |
| `--version` | — | Print the long version: short version plus build target triple. |
| `-h`, `--help` | — | Print usage and exit. |
| `--install-service` | — | (Windows only) Install `fips` as a Windows service named `fips`, set to start automatically and to run this executable with `--service`, and print `Service 'fips' installed successfully.` When a service named `fips` already exists, print `Service 'fips' already exists, updating configuration...` and repoint it at this executable instead: its binary path, arguments, display name, type and error control are rewritten, its start type and account are kept, and the old and new binary paths are printed when they differ, followed by `Service 'fips' updated.` A service description that cannot be set prints `Warning: could not set service description:` on stderr and does not fail the install. Either way it then prints the `sc.exe start fips` command, the configuration file the service reads and the log file it writes. Requires Administrator. |
| `--uninstall-service` | — | (Windows only) Uninstall the Windows service, stopping it first when it is running. Requires Administrator. |
| `--service` | — | (Windows only, internal) Run as a Windows service. Invoked by the service control manager — not for direct use. |
| `--ble-agent` | — | (macOS only) Run as the BLE agent rather than the daemon. The agent owns the Bluetooth radio in the user's login session and lends it to the daemon, which macOS does not let use Bluetooth itself. The per-user LaunchAgent `com.fips.ble-agent` starts it. It logs to `--log-file` when given, to stdout when that is a terminal, and otherwise to `~/Library/Logs/fips/ble-agent.log`. |
| `--ble-agent-socket` | `PATH` | (macOS only, with `--ble-agent`) The daemon's agent socket for the agent to connect to. Default: `/var/run/fips/ble-agent.sock`, the fixed path the daemon listens on. Whatever the path, the agent serves the socket only if a root process answers it. |

There are no other CLI flags; all other daemon behaviour is governed by
the YAML configuration. See [configuration.md](configuration.md).

## Exit Codes

| Code | Meaning |
| ---- | ------- |
| `0` | Clean shutdown after `SIGINT` / `SIGTERM`. Also, on Unix, a stop received during start-up when start-up has not finished 5 s later: the daemon logs `Start-up did not finish within the stop grace; exiting without a drain` and exits without a drain. On Windows, also a successful `--install-service` or `--uninstall-service`. |
| `1` | Failed to open the log file, seed the signing context from the system random source, load configuration, resolve identity, create the identity from its key, construct the node, or start the node. A log file named by `--log-file` that cannot be opened is reported on stderr alone. Otherwise the reason is reported before exit: in the log, or for a failure before logging is set up, such as a configuration that does not load, on stderr and in any open log file, as [Description](#description) says. A configuration that configures nothing (no identity, transports, peers or gateway section) counts as a load failure; see [Files](#files). On Windows, also a failed `--install-service`, `--uninstall-service` or `--service`, with the reason on stderr. On macOS with `--ble-agent`, a log file that cannot be opened (on stderr) or an agent that fails (`FIPS BLE agent failed`, in its log); the agent exits `0` on `SIGINT` / `SIGTERM`. |

## Environment

| Variable | Description |
| -------- | ----------- |
| `RUST_LOG` | Tracing filter directive. When set and not empty, it replaces the whole filter the daemon builds from `node.log_level`, including the `nostr` and `nostr_sdk` limits below. A target it does not cover is not logged, so start it with a level, as in `info,fips::ipv6tun=debug`; `fips::ipv6tun=debug` alone turns every other target off. Examples: `info`, `debug`, `fips=trace,fips::node::handlers::mmp=debug`. See [Log targets](#log-targets). |
| `XDG_RUNTIME_DIR` | Used to derive the default control-socket path when `/run/fips` does not exist and the daemon is not running as root. See [control-socket.md](control-socket.md). |
| `FIPS_CONFIG` | (Windows service mode only) Path to the configuration file when the daemon runs under the service control manager. |
| `FIPS_ENCRYPT_WORKERS` | (Unix only) Number of encrypt worker threads. Default: the number of CPUs, which is also used when the value does not parse. `0` runs one worker. Read when the node starts. |
| `FIPS_DECRYPT_WORKERS` | (Unix only) Number of decrypt worker threads. Default: the number of CPUs; a value that does not parse runs the default. `0` runs no decrypt workers: frames are decrypted on the daemon's main receive loop, and the start-up log says `FIPS_DECRYPT_WORKERS=0 → in-line decrypt in rx_loop`. Each decrypt worker holds about 2 MiB from start-up, idle or not, for a queue of 16,384 packets. Read when the node starts. |

Without `RUST_LOG`, the daemon logs the `nostr_sdk` and `nostr`
targets at `info` for any `node.log_level` but `trace`. At `debug` that
keeps raw relay frames from flooding the journal, and at `warn` or
`error` it means their `info` lines still appear. At `trace` the frames
are logged. A `RUST_LOG` value replaces that limit
too, so `RUST_LOG=debug` logs the frames. Add
`nostr_sdk=info,nostr=info` to it to keep them out.

## Log targets

Each log line names, after its level, the target that wrote it, as in
`INFO fips::ipv6tun::lifecycle: TUN device active:`. A target is the
module of the code that logged the line: `fips` for the daemon's own
start and stop lines, and a path under `fips::` for the rest, such as
`fips::node`, `fips::transport`, `fips::peer`, `fips::nostr` or
`fips::control`. A crate the daemon uses logs under its own name, as
`nostr_sdk` does. A `RUST_LOG` directive for a target also covers the
targets under it, so `fips::ipv6tun=debug` covers every IPv6 adapter
target below.

A few lines carry a target other than their module's:

- Lines raised while the configuration loads, and the floor and clamp
  warnings, log as `fips::config`; see [Start-up log](#start-up-log).
- The warning that the `inet fips` firewall polices an interface other
  than the TUN logs as `fips::control::firewall_state`.
- The Nostr rendezvous logs as `fips::nostr::runtime`,
  `fips::nostr::driver`, `fips::nostr::stun` and
  `fips::nostr::traversal`, except the warning that a datagram from a
  traversed peer's address carried another FMP version, which logs as
  `fips::node::dataplane::rx_loop`.
- `Peer promoted to active` logs as `fips::node::handlers::handshake`.
- `profile capture stopped: write error on the sink` logs as
  `fips::instr`.
- A line ending in `accept failed` logs as `fips::utils::accept`, for
  the TCP, Tor and Bluetooth transports and for the control, adapter
  status, gateway control and native API sockets. The macOS line
  `BLE: agent accept failed` keeps its module's target.

The IPv6 adapter (the TUN device, its DNS responder and the ICMPv6
replies it makes) and the hosts file log under these targets:

| Target | Lines |
| ------ | ----- |
| `fips::ipv6tun::tun` | The TUN device: its reader and writer starting (debug), packets read and written (trace), a packet read that is too short or not IPv6 (debug), read and write errors, TCP MSS clamping of a SYN, an ICMPv6 Destination Unreachable for a destination outside the mesh and its rate limiting, self-addressed packets turned back to the host, and the device's shutdown. On Windows the writer starting, the packets written, the read and write errors and the shutdown log under `fips::ipv6tun::tun::windows_tun` instead. |
| `fips::ipv6tun::tun::platform` | (Linux) The `ip6` policy rule for `fd00::/8` not added or not removed, and a mesh address or `fd00::/8` route that an earlier run left on the TUN, removed (debug). |
| `fips::ipv6tun::tun::windows_tun` | (Windows) The TUN device: its writer starting (debug), packets written (trace), read and write errors, TCP MSS clamping of an inbound SYN, an oversized packet dropped, the device's shutdown, and an address or route already on the adapter (debug). |
| `fips::ipv6tun::mss` | The TCP MSS clamp's per-destination decisions (trace). |
| `fips::ipv6tun::icmp` | An ICMPv6 Packet Too Big sent toward the host, and its rate limiting (debug). |
| `fips::ipv6tun::queue` | `Host not reading; dropping packets toward it`, with the count dropped, at the first drop and at each doubling of the count. |
| `fips::ipv6tun::lifecycle` | TUN and DNS responder start and stop: the `TUN device active:` block with the device's name, address and MTU, the effective MTU, the largest TCP MSS (debug), `Failed to initialize TUN, continuing without it`, `Shutting down TUN interface`, `Failed to shutdown TUN interface`, the DNS responder's bind address or the reason it did not start, `Mesh interface index unresolved; DNS mesh filter falls back to` the destination address (Unix) or the mesh source address (Windows) when the responder starts but cannot find the TUN's interface index, and `DNS responder stopped`. On Windows, `Failed to shut down the Wintun session`. Also `Supervised child panicked; reporting its exit` for an IPv6 adapter task or thread that panicked, and `IPv6 adapter link task ended abnormally` (debug). |
| `fips::ipv6tun::dns` | The DNS responder's queries (debug and trace): a datagram dropped and why, a query refused with its rcode, a `.fips` name resolved, a reply to a mesh source withheld, and receive and send errors. |
| `fips::ipv6tun::status` | The IPv6 adapter status socket: where it listens, a control socket path that gives no status socket path, a failure to bind, a refused connection from outside localhost, and a connection's errors (debug). |
| `fips::ipv6tun::config` | A `dns.ttl` above 2147483647 and the value used instead. |
| `fips::ipv6tun::outbound` | A packet from the host whose source is not this node's address, refused (debug). |
| `fips::hosts` | The hosts file: loaded or reloaded with its entry count, the number of names taken from peer aliases in the configuration (debug), absent (debug), unreadable (the names last read are kept), read again after a failure, a line that is not `hostname npub`, an invalid entry, and an invalid peer alias. |

Releases before v0.6.0 logged most of these lines under
`fips::upper::*`, the hosts file as `fips::upper::hosts`. Two groups
logged elsewhere: the ICMPv6 Packet Too Big lines as
`fips::node::handlers::session`, and TUN and DNS responder start and
stop as `fips::node::lifecycle`. The moves are listed in
[upgrade-a-node-to-v0.6.md](../how-to/upgrade-a-node-to-v0.6.md#rust_log-targets).
A filter naming an old target still parses and matches nothing.

## Start-up log

The daemon writes these lines as it starts, in this order. The target
is `fips` unless a line says otherwise.

1. `Logging to file`, with `path`, `max_bytes` and `max_files`, when the
   daemon owns a log file: the first line in that file. Then
   `node.log_file ignored: the log is already open`, with `configured`,
   when `node.log_file` is set but `--log-file` or the Windows service
   opened the log.
2. `FIPS <version> starting`.
3. `Loaded config file`, with `path`, once for each file read, in the
   order read; or `No config files found, using defaults`.
4. What the configuration load logged, under `fips::config` and each at
   its own level. The configuration is read before logging is set up,
   since it chooses the log level and file, so these lines are held
   and written here. They include the warning for each removed or
   deprecated key that is set (such as `node.discovery.*` or
   `node.rekey.enabled`), and on a root start without `--config` a
   `Config file not read` warning naming each file that was skipped;
   see [Files](#files).
5. On macOS and FreeBSD, a warning under `fips::node::acl` for each of
   `hosts`, `peers.allow` and `peers.deny` left in `/etc/fips` and
   missing from the current path. On Windows, a warning under
   `fips::config` for a config read from `%APPDATA%\fips` but not from
   `C:\ProgramData\fips`.
6. The identity. The warnings and the `Generated a new identity` line
   log under `fips::config`, and the result under `fips`. The warnings
   come first: a key file that is a symlink, a key file readable beyond
   its owner (with its `mode`), a key used from the legacy path, a
   public key file that could not be written,
   and a generated key that could not be saved, so the node runs with
   an ephemeral identity. When a persistent start finds no key file
   and generates one while a key moved aside by an earlier ephemeral
   start is still beside it, it warns `Node identity changed`, with
   `path`, the new `npub`, the key set aside (`aside`) and its npub
   (`previous_npub`), and says how to return to that identity. When
   no key was set aside but `fips.pub` named a different npub, an info
   line `Generated a new identity` gives `previous_npub` and `npub`
   instead. Then one of `Loaded persistent identity from key file`,
   `Generated persistent identity, saved to key file` (each with
   `path`) or `Using ephemeral identity (new keypair each start)`. On
   Windows, a warning under `fips::config` then names any file left in
   `\etc\fips`.
7. Floor and clamp warnings, under `fips::config`, one for each value
   outside its bound, with `key`, `configured` and `used`, and a message
   giving the bound. The node runs with `used`, except where the table
   says it keeps the configured value or ignores it. The lookup retry rung
   warning, the table's last row, carries `key`, `ladder` and
   `interval` instead. See the table below.
8. `Node created:`, followed by lines giving the node's `npub`,
   `node_addr`, mesh `address`, `state` (`created`) and `leaf_only`.
9. The start. On Unix it opens with `Shutdown signal handler installed`,
   with `since_start_ms`, under `fips::shutdown`. Then each transport,
   under its transport's own target, or for a transport that did not
   start, `Transport failed to start` with `transport_type`, `name` when
   the transport has one, and `error` (`fips::node::lifecycle`). Then
   `Transports initialized` with the count (`fips::node::lifecycle`),
   the worker pools (`Spawned FMP-encrypt worker pool` and
   `Spawned FMP-decrypt worker pool`, with `workers`, on Unix, under
   `fips::node::lifecycle::workers`; a pool that started fewer workers
   than configured logs `Crypto worker pool started with fewer workers
   than configured`, with `pool`, `live` and `configured`, in place of
   its line), the rendezvous services that are enabled, such as
   `Nostr overlay discovery enabled`, or `Failed to start Nostr overlay
   discovery` with `error` when it did not start
   (`fips::node::lifecycle`), and the TUN device and DNS responder
   (`fips::ipv6tun::lifecycle`). When no transport came up, the start
   fails with `Node start failed: no operational transports came up;
   tearing down partially-started children` (`fips::node::lifecycle`).
   When one did but a configured optional child failed to start or a
   configured interface is absent, `Node started DEGRADED: one or more
   configured optional children failed to start, or a configured
   interface is absent` follows, with `degraded_children` and
   `absent_interfaces` (`fips::node::lifecycle`). When
   `node.netmon.enabled` is false, the warning `node.netmon.enabled =
   false; a transport medium change will strand established peers on
   sockets bound to the old path until the link dead timeout` follows
   (`fips::node::handlers::netmon`). Then `Node started:`,
   followed by lines giving its `state`, `transports` and `connections`
   (`fips::node::lifecycle`), and `FIPS running`.

A failure on the way ends the start with an error and exit code `1`.
A log file named by `--log-file` that cannot be opened is reported on
stderr alone, as `Cannot open log file`, before anything else runs.
Three kinds come before logging is set up and are reported as
[Description](#description) says: a signing context that cannot be
seeded (`Cannot read the system random source`, or
`The secp256k1 context was in use before start-up seeded it`),
`Failed to load configuration`, and a `node.log_file` that cannot be
opened (`Cannot open log file`). The rest are logged:
`Failed to resolve identity`, `Failed to create identity`,
`Failed to create node`, which includes a configuration that fails
validation, or `Failed to start node`, which follows the
`Node start failed` warning when no transport came up.

On a stop the daemon logs, on Unix, `Shutdown signal received` with
`signal` (`fips::shutdown`), then `RX loop exited`,
`FIPS shutting down` and `FIPS shutdown complete`. On Unix a stop that
arrives during start-up logs
`Stop requested during start-up; waiting for start-up to finish`, with
`grace_secs` (`fips::shutdown`), and the start then runs on for up to
5 s; see [Exit Codes](#exit-codes).

The floor and clamp warnings:

| Key | Configured | The node |
| --- | ---------- | -------- |
| `node.link_dead_timeout_secs` | below 30, `0` included | runs at 30 |
| `node.cache.coord_ttl_secs` | below 300 | runs at 300 |
| `node.bloom.update_debounce_ms` | below 500 | runs at 500 |
| `node.bloom.max_inbound_fpr` | outside `[0.20, 1.0)`, or not a number | runs at 0.20 |
| `node.bloom.child_echo_threshold` | below 0.8 | runs at 0.8 |
| `node.rendezvous.nostr.signal_ttl_secs` | below 120 | runs at 120 |
| `node.rendezvous.nostr.attempt_timeout_secs` | below 10 | runs at 10 |
| `node.rendezvous.nostr.max_concurrent_incoming_offers` | below 16 | runs at 16 |
| `node.rendezvous.nostr.max_concurrent_offers_per_npub` | below 4 | runs at 4 |
| `node.lookup.attempt_timeouts_secs` | empty | runs the default ladder |
| `node.lookup.attempt_timeouts_secs` | more than 255 entries | runs the first 255 |
| `node.lookup.recent_expiry_secs` | below 10 | runs at 10 |
| `node.lookup.forward_min_interval_secs` | above 2 | runs at 2 |
| `node.lookup.forward_min_interval_secs` | below 2 | keeps the value, and warns that repeated lookups are sent on sooner |
| `node.session.idle_timeout_secs` | from 1 to 89 | runs at 90 |
| `node.mmp.owd_window_size`, `node.session_mmp.owd_window_size` | below 2, or above 4096 | runs at 2, or at 4096 |
| `transports.<type>.mtu`, or `transports.<type>.<name>.mtu` for a named instance | below 256 | runs at 256 |
| `node.rate_limit.handshake_max_resends` | above 5 | keeps the value, but a handshake an mDNS advert directs at a node not configured to dial resends at most 5 times |
| `node.rate_limit.handshake_timeout_secs` | above 30 | keeps the value, but a link rekey attempt ends within 30 s |
| `node.cache.test_coord_ttl_secs` | set | ignores it, except in a build with the `test-overrides` feature |
| `node.lookup.attempt_timeouts_secs` | a retry rung not longer than `node.lookup.forward_min_interval_secs` | keeps the ladder, and warns that a transit may suppress the retry |

## Files

`fips` looks for `fips.yaml` in the following locations, lowest to
highest priority. All present files are merged in priority order; the
highest-priority value wins.

| Priority | Path | Purpose |
| -------- | ---- | ------- |
| 1 | `/usr/local/etc/fips/fips.yaml` (macOS, FreeBSD), `C:\ProgramData\fips\fips.yaml` (Windows), `/etc/fips/fips.yaml` (other Unix) | System-wide defaults |
| 2 | `~/.config/fips/fips.yaml` (`%APPDATA%\fips\fips.yaml` on Windows) | User preferences |
| 3 | `~/.fips.yaml` | Legacy user config |
| 4 | `./fips.yaml` | Deployment-specific overrides |

On macOS and FreeBSD both system directories are probed: `/etc/fips`
first, then `/usr/local/etc/fips`, so the packaged file wins over a
leftover `/etc/fips` copy from an earlier install. Windows probes only
`C:\ProgramData\fips`. Releases before v0.6.0 also probed `\etc\fips` on
the current drive, where any local user can create files; nothing there
is read now, and the daemon warns at start about a `fips.yaml`,
`fips.key`, `peers.allow` or `peers.deny` it finds there. Move the
settings you need into `C:\ProgramData\fips\fips.yaml`.

On Unix, when `fips` runs as root without `-c`, it reads only priority
1, the system config, and never priorities 2 to 4, since another account
may be able to write those files. Each such file it finds is named in a
warning saying it was not read. It refuses to start when a config file
at priority 1 is not owned by root, naming the file and its owner, or
when its group or any user can write it, naming the file and its mode;
`chmod 600` or `chmod 640` fixes the second. A symlink there is judged
by the file it points to. Pass `-c` to name the file to use; a file
named with `-c` is read as given.

If the file given with `-c`, or the files found on the search path taken
together, configure nothing (`node.identity.persistent` off, no transports, no
peers and no `gateway` section), `fips` refuses to start and names the file or
files, rather than start an ephemeral node with no transports. This covers an
empty or comments-only file, and one that sets only other settings such as
`node.log_level`. A blank file beside one that configures the node is accepted.
With no config file found at all, `fips` starts on the built-in defaults. See
[configuration.md](configuration.md#empty-configuration).

Adjacent to the highest-priority config file the daemon keeps the
identity files:

| File | Mode | Purpose |
| ---- | ---- | ------- |
| `fips.key` | `0600` | Bech32 nsec for the persistent identity, written only in persistent mode (Unix; on Windows the file takes its directory's ACL, which `install-service.ps1` restricts to SYSTEM and Administrators). |
| `fips.pub` | `0644` | Bech32 npub of the running identity, written on every start. In persistent mode it corresponds to `fips.key`. |

When `node.identity.persistent` is `false` (the default), a fresh
keypair is generated on every start and only `fips.pub` is written.
A `fips.key` found there stops the start with an error naming it and
`node.identity.persistent`; the file is left as it is.

On Windows the service writes its log to `C:\ProgramData\fips\fips.log`,
rolled at `node.log_max_size_mb` (default 10 MiB) with `node.log_max_files`
old files kept (default four); a foreground run logs to the console.

On Windows, `install-service.ps1` restricts `C:\ProgramData\fips` to
SYSTEM and Administrators. Reading or editing files there,
`fipsctl keygen`, `fipsctl address` with no argument, and a foreground
run that relies on `C:\ProgramData\fips\fips.yaml` need an elevated
prompt; unelevated, a foreground run may skip that file without saying
so or fail with an access error. Run the installer before `fipsctl keygen`,
and again after moving files into the directory, since a moved file
keeps its old permissions.

The control socket path is derived per
[control-socket.md](control-socket.md).

## See also

- [`fipsctl`](cli-fipsctl.md) — control-socket client.
- [`fipstop`](cli-fipstop.md) — live-status TUI.
- [configuration.md](configuration.md) — YAML reference.
- [control-socket.md](control-socket.md) — control-socket protocol.
- [manage-daemon-logs.md](../how-to/manage-daemon-logs.md): find the
  log, limit its size and choose what it holds.
