# FIPS Configuration

FIPS uses YAML-based configuration with a cascading multi-file priority system.
All parameters have sensible defaults. With no configuration file at all, a
node starts on those defaults: an ephemeral identity and no transports or
peers, so it stops with no operational transports until a config adds one. A
configuration file that is present but configures nothing is refused instead;
see [Empty Configuration](#empty-configuration).

## Configuration Loading

### Search Paths

When started without the `-c` flag, FIPS searches for `fips.yaml` in these
locations, lowest to highest priority:

| Priority | Path | Purpose |
|----------|------|---------|
| 1 (lowest) | `/usr/local/etc/fips/fips.yaml` (macOS, FreeBSD), `C:\ProgramData\fips\fips.yaml` (Windows), `/etc/fips/fips.yaml` (other Unix) | System-wide defaults |
| 2 | `~/.config/fips/fips.yaml` (`%APPDATA%\fips\fips.yaml` on Windows) | User preferences |
| 3 | `~/.fips.yaml` | Legacy user config |
| 4 (highest) | `./fips.yaml` | Deployment-specific overrides |

All found files are loaded and merged in priority order. Values from higher
priority files override those from lower priority files. Keys under
`node`, `tun` and `dns` are layered one by one: a key a file does not set
keeps the value a lower priority file gave it. This holds for the on-off
settings too: set `tun.enabled`, `dns.enabled` or
`node.identity.persistent` to `false` in a higher priority file to turn it
off there. The other sections are replaced whole: a higher priority file
that sets a transport type under `transports` (such as `udp`), a non-empty
`peers` list or a `gateway` section replaces that whole section, so repeat
in it every key you want kept. This allows a system
administrator to set site-wide defaults in the priority 1 path above,
`/usr/local/etc/fips/fips.yaml` on macOS and FreeBSD,
`C:\ProgramData\fips\fips.yaml` on Windows and
`/etc/fips/fips.yaml` on other Unix systems, while individual
deployments override specific values in `./fips.yaml`.

On macOS and FreeBSD both directories are probed: `/etc/fips` first,
then `/usr/local/etc/fips`, so the packaged file wins over a leftover
`/etc/fips` copy from an earlier install. Windows probes only
`C:\ProgramData\fips`, the directory the Windows service reads. Releases
before v0.6.0 also probed `\etc\fips` on the current drive, where any
local user can create files; nothing there is read now, and the daemon
warns at start about a `fips.yaml`, `fips.key`, `peers.allow` or
`peers.deny` it finds there. Move the settings you need into
`C:\ProgramData\fips\fips.yaml`.

On Unix, a daemon or gateway running as root without `-c` reads only
priority 1, the system config. It never reads priorities 2 to 4 (root's
user config, `~/.fips.yaml` and `./fips.yaml` in whatever directory it was
started from), since another account may be able to write those files,
and names each one it finds in a warning saying it was not read. It
refuses to start when a config file at priority 1 is not owned by
root, naming the file and its owner, or when it is group- or
world-writable, naming the file and its mode (`chmod 600` or `chmod 640`
fixes it). A symlink there is judged by the file it points to. The
packaged services pass `-c` and are not affected. To start a root node
by hand from another file, pass `-c` with the config file to use; it is
read as given.

### CLI Option

```text
fips -c /path/to/config.yaml
```

When `-c` is specified, only that file is loaded (search paths are skipped).

### Empty Configuration

`fips` refuses to start when the configuration it loaded configures nothing:
`node.identity.persistent` off, no `transports`, no `peers` and no `gateway`
section. With `-c` the check applies to that file;
without it, to the files found on the search path merged together. Such a
config is almost always one emptied or truncated by accident, and starting on
it would run an ephemeral node with nothing to talk over. The check covers a file
that is empty or holds only comments, a byte-order mark, document markers,
`{}` or an empty `node:` section, and also one that sets only other settings,
such as `node.log_level`, which no node can start on without a transport.
The error names the file, or every file found:

```text
config file /etc/fips/fips.yaml configures nothing (no identity, transports,
peers or gateway section); refusing to start on built-in defaults (ephemeral
identity, no transports, no peers)
```

On platforms other than Linux, which have no gateway, the parenthesis reads
"no identity, transports or peers".

The check is on the configuration as a whole, so a blank file on the search
path beside one that configures the node is accepted, while a blank file with
the other search paths missing is refused. Finding no file at all is not
refused. `fips-gateway` loads its configuration the same way and exits with
the same error.

### Partial Configuration

Every field has a built-in default. A configuration file only needs to specify
values that differ from defaults. For example, a minimal config might contain
only the identity and peer list, inheriting all other defaults.

### Values Outside a Bound

Some keys have a bound the protocol sets. A value outside it is not refused:
the node runs at the bound and logs one warning at start, on the
`fips::config` log target, naming the key (`key`), the configured value
(`configured`) and the value used (`used`), so a config that sets such a
value keeps starting. The keys
handled this way are `node.link_dead_timeout_secs`,
`node.cache.coord_ttl_secs`, `node.bloom.update_debounce_ms`,
`node.bloom.max_inbound_fpr`, `node.bloom.child_echo_threshold`,
`node.lookup.attempt_timeouts_secs`,
`node.lookup.recent_expiry_secs`, `node.lookup.forward_min_interval_secs`
(a value below its bound is kept, with the same warning),
`node.session.idle_timeout_secs`,
`node.mmp.owd_window_size`, `node.session_mmp.owd_window_size`, and under
`node.rendezvous.nostr` the keys `signal_ttl_secs`, `attempt_timeout_secs`,
`max_concurrent_incoming_offers` and `max_concurrent_offers_per_npub`, and
the `mtu` of every transport instance. Two
more keep the configured value and are capped only where the bound applies,
with the same warning saying where: `node.rate_limit.handshake_timeout_secs`
and `node.rate_limit.handshake_max_resends`. Each key's row gives its bound.

These bounds are applied before the checks that refuse a config, so a check
that couples two keys, such as the one on `node.netmon.debounce_ms`, sees the
value the node runs with. A value no bound can make usable is refused
instead, and the node does not start.
A few keys, such as `node.log_max_files`, are bounded with no warning.

## YAML Structure

The configuration is organized into six top-level sections (`gateway:`
is Linux only):

```yaml
node:        # Node behavior, protocol parameters, and tuning
tun:         # TUN virtual interface
dns:         # DNS responder for .fips domain
transports:  # Network transports (UDP, Ethernet, Bluetooth, Tor, ...)
peers:       # Static peer list
gateway:     # LAN gateway service (Linux only)
```

### Control Socket (`node.control.*`)

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.control.enabled` | bool | `true` | Enable the control socket. The IPv6 adapter's status socket is bound beside it only while this is `true`. |
| `node.control.socket_path` | string | *(auto)* | **Unix:** Socket file path. Resolution is shared by daemon and clients. A process running as root always uses `/run/fips/control.sock`, or `/var/run/fips/control.sock` on macOS/FreeBSD when `/run/fips` is absent, creating the directory at bind, and never the XDG or `/tmp` fallbacks. Any other process uses `/run/fips/control.sock` when `/run/fips` exists; then `/var/run/fips/control.sock` on macOS/FreeBSD when its private directory exists; then `$XDG_RUNTIME_DIR/fips/control.sock`; finally `/tmp/fips-control.sock`. A privileged macOS daemon selects `/var/run/fips/control.sock` even when the private directory must be created after boot. **Windows:** TCP port number (default: `21210`); the control socket listens on `127.0.0.1` at this port. The IPv6 adapter's status socket is derived from this value: on Unix a sibling with `-ipv6tun` before the extension (`control-ipv6tun.sock` beside `control.sock`), on Windows this port plus 2 (see [control-socket.md](control-socket.md#ipv6-adapter-status-socket)). |

The control socket provides access to node state and runtime management
via the `fipsctl` command-line tool. In addition to read-only status
queries, `fipsctl connect` and `fipsctl disconnect` enable runtime peer
management. See the [`fipsctl` reference](cli-fipsctl.md) for the
command list.

On Unix, the control socket is a Unix domain socket with filesystem
permissions (mode 0770, group `fips`; mode 0700, for the daemon's own user
and root alone, where there is no `fips` group). On Windows, it is a TCP
listener on localhost. TCP does not provide filesystem-level ACLs, so any local
user can connect to the control port.

> **Security note (Windows):** The TCP control socket on Windows is a
> known limitation. Any process running on the local machine can connect
> to the control port and issue commands, including `connect`,
> `disconnect`, `path_pin` and `path_unpin`. This is acceptable for
> single-user workstations but may be inappropriate for shared machines.
> Future improvements may include named pipe support (with Windows ACLs)
> or an authentication token mechanism. On shared Windows systems,
> consider using firewall rules to restrict access to the control port.

All tunable protocol parameters live under `node.*`, organized as sysctl-style
dotted paths. The top-level sections (`tun`, `dns`, `transports`, `peers`)
handle infrastructure concerns only.

## Node Parameters (`node.*`)

### Identity (`node.identity.*`)

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.identity.persistent` | bool | `false` | Persist identity across restarts via key file. |

The config never holds the node's key. Identity resolution:

1. **Persistent key file**: when `persistent: true`, the key is loaded from
   `fips.key` adjacent to the config file; if no key file exists, a new keypair
   is generated and saved there
2. **Ephemeral**: when `persistent: false` (default), a fresh keypair is
   generated on each start

`node.identity.nsec` was removed in v0.6.0. A config file that still sets it
is refused at start, by `fips` and by `fips-gateway`, with an error naming
the file and the key file the key belongs in. To migrate, put the key alone
on one line in `fips.key` beside the config, mode 0600, set
`node.identity.persistent: true`, and delete the `nsec` line. A null
`nsec:` set no key and is still accepted.

`fips.pub` (mode 0644) is written adjacent to the highest-priority config file
on every start. `fips.key` (mode 0600) is written only in persistent mode. In
ephemeral mode a `fips.key` found at startup refuses the start, naming its
path and `node.identity.persistent`, and is left as it is: running ephemeral
beside it would silently give the node a new identity. Set
`node.identity.persistent: true` to use the key, or move the file away to run
ephemeral. Releases before v0.6.0 moved such a key aside to
`fips.key.unused` instead; a persistent start that finds one there, and no
`fips.key`, still warns and names the npub it holds.

### General

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.leaf_only` | bool | `false` | Leaf-only mode, under development: the node reports itself leaf-only (`is_leaf_only` in `show_status` and `show_bloom`), but forwarding and routing are unchanged. The planned mode, in which the node neither forwards traffic nor takes part in routing, is not implemented |
| `node.base_rtt_ms` | u64 | `100` | Initial RTT estimate for new links before measurements converge |
| `node.heartbeat_interval_secs` | u64 | `10` | Heartbeat send interval per peer for liveness detection |
| `node.link_dead_timeout_secs` | u64 | `30` | No-traffic timeout before a peer is declared dead and removed. At least 30: a smaller value is raised to 30, with a warning at start naming the key, the configured value and the value used |
| `node.drain_timeout_secs` | u64 | `2` | Upper bound in seconds on the `Draining` shutdown phase. On shutdown the node broadcasts Disconnect to its peers and then waits up to this long for the links to clear, exiting as soon as the last peer is gone. `0` skips the wait. The key is absent from a default config file rather than written with its default value, so an unset key and the 2-second default are the same thing |
| `node.log_level` | string | `"info"` | Tracing filter default. Case-insensitive; one of `trace`, `debug`, `info`, `warn`, `error`. Overridden by the `RUST_LOG` environment variable when set |
| `node.log_file` | string | unset | Log to this file instead of to stdout, rolled by the daemon at `node.log_max_size_mb`. Leave unset wherever the platform already rotates the captured stream — journald and syslog both do, and logging to a file there would only duplicate what they hold. Set it where nothing rotates: launchd redirects stdout to a plain file and never truncates it, and gives the daemon no way to reopen one rotated out from under it, so the daemon has to own the file. The live file keeps this name, so `tail -F` follows it across a roll; rolled files are `<name>.1` (newest) to `<name>.<log_max_files>`, and no other file in the directory is touched. The `--log-file` flag overrides this key; the macOS package passes it from the launchd plist, so an upgraded config needs no edit. The Windows service always logs to `fips.log` in its config directory and ignores this key |
| `node.log_max_size_mb` | u64 | `10` | Size in MiB at which an owned log file is rolled. Applies to `--log-file`, `node.log_file` and the Windows service log. `0` is raised to `1` |
| `node.log_max_files` | u32 | `4` | How many rolled log files to keep beside the live one; the oldest is deleted as a new roll is made, as are any left numbered past this count after it is lowered. The live file is never deleted. `0` is raised to `1`, and anything above `100` lowered to `100`. With the defaults an owned log takes at most about 50 MiB |

The maintenance tick (retry checks, timeout cleanup, tree refresh) runs once
a second and is not configurable. The `node.tick_interval_secs` key was
removed in v0.6.0; a config that still sets it loads, the key is ignored, and
the daemon logs a warning naming it.

### Resource Limits (`node.limits.*`)

Controls capacity for connections, peers, and links.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.limits.max_connections` | usize | `256` | Max handshake-phase connections |
| `node.limits.max_peers` | usize | `128` | Max authenticated peers |
| `node.limits.max_links` | usize | `256` | Max active links |
| `node.limits.max_pending_inbound` | usize | `1000` | Max pending inbound handshakes |

### Rate Limiting (`node.rate_limit.*`)

Handshake rate limiting protects against DoS on the Noise IK handshake path.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.rate_limit.handshake_burst` | u32 | `100` | Token bucket burst capacity |
| `node.rate_limit.handshake_rate` | f64 | `10.0` | Tokens per second refill rate |
| `node.rate_limit.handshake_timeout_secs` | u64 | `30` | Stale handshake cleanup timeout, and how long a session's first SessionSetup is resent before the attempt is given up. Plus one tick (1 s), it is also how long the node that started a session rekey waits to hear the peer under the new keys before deciding without it (31 s at the defaults). The node that answered the rekey goes on answering messages under the previous keys for 10 s longer than that, and for at least 41 s however low this is set, since the other node may wait longer. A link rekey attempt is given up within 30 s whatever this says: above 30, every link rekey timer derived from it runs at its 30 s value (the pending hold kept for a peer's rekey still uses the configured value), and a warning at start names the key, the configured value and the 30 used there. Initial link handshakes and session handshakes use the configured value. On BLE it is also how long a channel on which no handshake has completed stays open, counted from its admission or from the last time the node held a handshake or link on it (see the [BLE connection pool](#ble-transportsble)) |
| `node.rate_limit.handshake_resend_interval_ms` | u64 | `1000` | Initial resend interval of a link setup handshake message. Not used for a link rekey, whose msg1 is resent at 1, 3, 7 and 15 s (as many of those as `handshake_max_resends` allows, and only those that fall before the rekey is given up, at the earlier of one tick after the last and `handshake_timeout_secs`, which a link rekey caps at 30 s); nor for session handshakes: a session's first SessionSetup and its first SessionMsg3 are resent at 1, 3, 7, 15 and 31 s (the SessionSetup only while `handshake_timeout_secs` lasts), the last message of a session rekey at 1, 3, 7 and 15 s, and the first message of a session rekey first after twice the measured round trip (at least 1 s, and at most `handshake_timeout_secs` less one tick, divided by three: 9 s at the defaults) and then at doubling intervals until `handshake_timeout_secs` |
| `node.rate_limit.handshake_resend_backoff` | f64 | `2.0` | Link setup handshake resend backoff multiplier (1s, 2s, 4s, 8s, 16s with defaults). Not used for link rekeys or session handshakes |
| `node.rate_limit.handshake_max_resends` | u32 | `5` | Max resends per handshake attempt: of a link handshake message, a link rekey msg1 included, and of a session's first SessionSetup and first SessionMsg3. Does not limit the first message of a session rekey, which is resent until `handshake_timeout_secs`. For the last message of a session rekey, resends due at or after the wait above are not sent. At 0, a session whose first SessionMsg3 was lost is repaired by a rekey 30 s after the message was sent. A handshake to a node this node is not configured to dial, at an address an mDNS advert gave, resends at most 5 times (six msg1 in all) whatever this says; above 5 a warning at start says so |
| `node.rate_limit.established_handshake_burst` | u32 | derived | Burst capacity of the established-link bucket. Derived default is `node.limits.max_peers` (128). `0` is refused at startup, since it would refuse every rekey and restart msg1 from an established peer; omit the key for the derived default |
| `node.rate_limit.established_handshake_rate` | f64 | derived | Refill rate of that bucket. Derived default is `(max_peers / max(node.rekey.after_secs, 1)) * (1 + handshake_max_resends)`, floored at 1.0/s — 6.4/s at shipped defaults. A set value that is not a finite number above 0 is refused at startup |
| `node.rate_limit.session_setup_burst` | u32 | `64` | Per-link-peer burst for inbound session-setup messages that would open a new session. `0` is refused at startup, since it would refuse every inbound session setup |
| `node.rate_limit.session_setup_rate` | f64 | `16.0` | Per-link-peer refill rate for those messages, in tokens per second. A value that is not a finite number above 0 is refused at startup |

Msg1 whose source matches an established link (rekey and restart
maintenance traffic) draws on a second bucket rather than competing with
stranger admission. Both keys are optional; leaving them unset keeps the
derived sizing, which tracks `max_peers` and the rekey period
automatically instead of becoming a constant nobody revisits.
`max_peers: 0` (unlimited) has no peer-count-derived size, so the
derivation falls back to `handshake_burst` / `handshake_rate`.

The node's total admitted msg1 rate is the **sum** of the two buckets: 228
burst and 16.4/s at shipped defaults, of which the established half is
reachable only by a source that already matches a live link. Size against
the sum when budgeting handshake crypto load for a host.

The `session_setup_*` pair is a separate limiter on the session layer, not
the link layer. It is keyed on the authenticated link peer a session datagram
arrived over, so each neighbour gets its own budget and a flood is
attributable. Setup messages naming a peer this node is already established
with (inbound rekey and restart traffic) draw on a second per-link bucket
derived from `max_peers`, `node.rekey.after_secs` and `handshake_max_resends`,
exactly as `established_handshake_*` is, so a stranger flood cannot suppress
rekey traffic sharing the link.

At the defaults one neighbour can force at most `session_setup_rate` times
the 40 s a held setup lives half-open setups (640), of which each address
holds at most two per link peer, and `session_setup_rate` acks per second
(16): a responder sends one ack per admitted setup, answers a byte-identical
resent setup with the same ack, and does not resend it on a timer. The
node-wide ceiling is still that times the peer count, since the limiter bounds
each neighbour rather than the aggregate. A legitimate peer whose traffic
reaches this node over the *same* link as an attacker's shares that
attacker's stranger bucket, so establishment behind a flooded neighbour is
refused until the bucket refills; the initiator's own resend schedule (at 1,
3, 7 and 15 s) covers a short drain.

### Retry / Backoff (`node.retry.*`)

Connection retry with exponential backoff.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.retry.max_retries` | u32 | `5` | Max retry rounds of a peer with `auto_reconnect: false`, after the first dial; `0` stops the retries of a failed dial for every peer, but not reconnection after a link-dead removal |
| `node.retry.base_interval_secs` | u64 | `5` | Base backoff interval |
| `node.retry.max_backoff_secs` | u64 | `300` | Cap on exponential backoff (5 minutes) |

Retries are counted in dial rounds. A round dials up to four of a peer's
addresses at once, including endpoints from its Nostr advert (an address
that fails to start does not use up one of the four), and counts as one
failed attempt once every dial it started has failed, however many addresses
the peer has. The retry limit and the backoff both advance once per round.

`max_retries` bounds the retry rounds of a configured peer whose
`auto_reconnect` is false, including before its first connection: a peer
that never connects is dialed once at start-up, retried up to `max_retries`
times, then given up. A peer with `auto_reconnect: true` (the default) uses
the same backoff but is not bound by `max_retries`: while `max_retries` is
above `0` it is retried without limit, both before its first connection and
after an MMP link-dead removal.

With `max_retries: 0` a failed dial schedules no retry for any peer,
whatever its `auto_reconnect`, so a peer whose start-up dial fails is not
dialed again, except that a `via_nostr` peer is dialed once more when the
advert that dial started to fetch arrives. This does not turn off reconnection after an MMP link-dead
removal: a peer with `auto_reconnect: true` that is removed as link-dead is
still redialed until it connects, and with `0` those redials do not back off,
so the peer is redialed about once per handshake timeout. Peers queued by
open discovery are likewise redialed about once per handshake timeout until
their queue entry expires. See `peers[].auto_reconnect` below.

### Medium-Change Detection (`node.netmon.*`)

Detects that the host moved between transport media — WLAN to LAN, WLAN to 5G,
an interface arriving or leaving — and rebinds the send path immediately.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.netmon.enabled` | bool | `true` | Whether medium-change detection runs |
| `node.netmon.poll_interval_secs` | u64 | `5` | How often the path to each peer is sampled (backstop period where an event-driven backend exists). **Must be at least 1 while `enabled`; `0` is refused at startup.** |
| `node.netmon.debounce_ms` | u64 | `250` | How long to wait for the picture to settle before acting (`0` disables). **Refused at startup when `debounce_ms × 8` reaches `node.link_dead_timeout_secs`** — see below. |

Both refusals stop the node rather than degrade it, so they are worth knowing
before they are met.

A handover is ridden out for up to **8** settling rounds (`MAX_DEBOUNCE_ROUNDS`)
of `debounce_ms` each before a change is reported. If that worst case reaches
`node.link_dead_timeout_secs`, the liveness reaper tears the peering down before
the detector ever reports, so the machinery runs and cannot help — the node
refuses to start rather than run in that shape. At the shipped defaults the
margin is wide (8 × 250 ms = 2 s against 30 s), and since
`link_dead_timeout_secs` never runs below 30 s (a smaller value is raised to 30
before this check), the refusal needs a `debounce_ms` of 3750 or more. It
couples two keys in different blocks; the refusal names both values and the
multiplier.

Established UDP peers use a per-peer `connect()`-ed socket for the send fast
path. `connect(2)` makes the kernel resolve the route once and pin the local
source address to whichever interface carried it then; it never re-evaluates.
Without detection, a medium change therefore leaves every peer transmitting
from an abandoned address while the peer answers where it last heard the node —
the peering reports itself connected and carries nothing until
`link_dead_timeout_secs` tears it down, typically 60–90s per switch.

On a detected change the node drops the sockets of the peers the change names
(the wildcard listen socket resolves a route per packet, so sends keep working,
and a correctly bound connected socket is reinstalled on a later tick) and
heartbeats those of them on a connectionless transport at once so the far side
re-pins to the new source address. A peer reached over TCP, Tor, Nym or BLE is
left to its periodic heartbeat. A peer the change does not name is left alone
entirely. No peering is torn down: sessions, tree positions and routes survive
the switch.

**What counts as a change.** For each peer whose transport address is a numeric
IP endpoint, the node asks the kernel which local address it would use to reach
*that peer* — a `connect(2)` on a UDP socket, which resolves the route and sends
nothing. A change is reported when a peer present in two consecutive samples is
now reached from a different local address, or has stopped being reachable at
all.

Because the question is asked per peer, an interface the node does not peer over
cannot trigger anything: a container bridge, a VPN, a `veth` pair or a tunnel
appearing is not the route to any peer, so it does not enter the sample. A peer
on the same LAN, reached by its subnet route rather than the default route, is
covered as well as one across the internet, and so is a more specific route
moving under a single peer.

The converse is the residual. The probe answers for the peer's *current*
address, and that address is the source of the last authentic packet it sent,
so a peer that roams between two of its own addresses which leave this host by
different interfaces is indistinguishable from a local path move. The reaction
is scoped to the peers named in the change, so such a peer moves nothing but
its own send path — but it is the peer, not this host, that decided the
fingerprint changed.

Peers appearing and leaving are ignored on their own — that is ordinary node
behaviour and says nothing about the medium. A peer seen for the first time is
the one exception, and it is not judged against history but against its own
send path: if its `connect()`-ed socket is pinned to a source the routing table
would no longer choose, it is reported. Without that, a medium change in the
window between a peer authenticating and the detector's next sample would be
the detector's first sight of that peer, and would be adopted silently while
the peer's socket stayed pinned to the path the host had just left. A peer
joining onto a path that has not moved has its socket pinned exactly where its
traffic goes, so it still reports nothing. A peer whose address is not a
probeable IP endpoint contributes nothing: a MAC on Ethernet or BLE, a `.onion`
or Nym recipient reached through a local proxy, an IPv6 literal with a scope
suffix, or a peer still carrying the hostname it was configured with (resolving
one would put a DNS lookup on the sample path; the address becomes numeric as
soon as an authenticated packet arrives from the peer). A node holding no peers
detects nothing, which is correct — it has nothing bound to the old path.

The cost is five non-blocking syscalls per peer per sample, counted with
`strace` on Linux: `socket(2)` and `bind(2)`, a `connect(2)` that sends no
packet, a `getsockname(2)`, and the `close(2)` the socket takes on drop. A peer
with no route costs four, because the lookup fails at `connect(2)`. Nothing goes
on the wire and no name is resolved. At the default `max_peers` of 128 that is
640 syscalls per sample. A detected change is resampled until it settles, so
with the default `debounce_ms` it costs between two samples and nine, which is
between 1280 and 5760 syscalls at 128 peers; the backstop timer also takes one
sample every `poll_interval_secs` whether or not anything moved.
`node.limits.max_peers` bounds the per-sample total only where it is set: at
`max_peers: 0`, which means unlimited, there is no bound and the cost tracks the
live peer count instead.

Detection uses the best backend the platform has:

| Platform | Backend | Latency |
|----------|---------|---------|
| Linux, Android | `NETLINK_ROUTE` multicast (as `ip monitor`) | kernel event, milliseconds |
| macOS, FreeBSD | `PF_ROUTE` socket | kernel event, milliseconds |
| iOS | `PF_ROUTE` socket (checked on a real iPhone, TestFlight build, no fallback warning) | kernel event, milliseconds |
| Windows | timer | up to `poll_interval_secs` |
| any, from an embedder | `NetmonTrigger::poke()`, beside the platform's backend | at once, or one debounce period (`debounce_ms`) later when the callback runs ahead of the routing table |

Where a backend exists, `poll_interval_secs` is only a backstop: a netlink
socket drops messages under memory pressure and the subscription can fail to
start in a restricted sandbox, so the timer keeps running underneath. A backend
that cannot start is logged once at `warn` and the node falls back to the timer.

An application that embeds the node can wake the detector itself. It takes a
handle from `Node::netmon_trigger()` and calls the handle's `poke()` from its
platform's network callback; the node then samples the path to every peer at
once, with the same debounce and pacing as a kernel event. This is how an
Android app gets event-driven detection: Android refuses an app the netlink
group bind, so the kernel source there falls back to the timer, while the
app's `ConnectivityManager` callback knows when the default network moved. An
iOS app does the same from its path monitor (`NWPathMonitor`). iOS takes the
same code path as macOS and opens a `PF_ROUTE` socket. Apple does not
document routing sockets as available on iOS (the SDK ships no
`net/route.h`), but this was checked on a real iPhone (TestFlight build):
inside a packet tunnel extension the node starts with no fallback warning.
If a later iOS refuses the socket, the detector logs that warning and runs
on the timer. Calling `poke()` from `NWPathMonitor` is still advised rather
than relying on the kernel source alone. `poke()` can be called from
any thread, before or after `start()`, and the handle keeps working across a
`stop()` and the next `start()`; a node built anew has a new handle. A poke
while no detector runs is held for the next start, and with `enabled: false`
it does nothing. Each poke costs at least one sample, and a second a debounce
period later when the first shows nothing moved (none with `debounce_ms: 0`),
so wire it only to callbacks that mean the attachment moved (on Android
`onAvailable`, `onLost` and `onLinkPropertiesChanged` of the default
network), not to ones that fire every few seconds such as
`onCapabilitiesChanged`.

None of this covers Bluetooth: a BLE adapter's state is not an IP attachment and
is invisible to this detector. The connected-socket fast path is Linux and macOS
only; elsewhere there are no pinned sockets to rebind, and the heartbeat alone
carries the new address.

### Cache Parameters (`node.cache.*`)

Controls caching of tree coordinates and identity mappings.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.cache.coord_size` | usize | `50000` | Max entries in the coordinate cache's main segment, which also stores at most `16 × coord_size` coordinate addresses in total (a deeper entry is stored and counts its depth against that total). Hints a link peer's budget cannot pay for go to a probation segment of `max(1, coord_size / 32)` further entries, so the cache can hold up to `coord_size + max(1, coord_size / 32)` entries |
| `node.cache.coord_ttl_secs` | u64 | `300` | Coordinate cache entry TTL (5 minutes). At least 300: a smaller value is raised to 300, with a warning at start naming the key, the configured value and the value used. `node.cache.test_coord_ttl_secs` is a test-only key that only a build with the `test-overrides` cargo feature honours, below the floor; any other build, every release package included, ignores it with a warning |
| `node.cache.identity_size` | usize | `10000` | Max entries in identity cache (LRU, no TTL) |

### Mesh Lookup (`node.lookup.*`)

Controls bloom-guided mesh lookup (LookupRequest/LookupResponse): finding
the current coordinates of a mesh address the node already knows.

> **Renamed in v0.5.0.** These six keys were `node.discovery.*`. See
> [Deprecated keys](#deprecated-keys) for the full mapping. A deployed
> `node.discovery:` block still loads and still applies, with a one-time
> deprecation warning at startup.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.lookup.ttl` | u8 | `64` | Hop limit for LookupRequest forwarding |
| `node.lookup.attempt_timeouts_secs` | array&lt;u64&gt; | `[3, 3, 3, 6]` | Per-attempt timeouts. Each entry is the deadline for one `LookupRequest` before sending the next attempt with a fresh `request_id`. Length determines total attempt count; default gives 4 attempts and a 15s total budget. An empty list runs as the default, and entries beyond the 255th are dropped, each with a warning. Every entry but the last should be at least one second longer than the transits' `forward_min_interval_secs`, or a transit that forwarded one attempt may drop the next; the default is sized for the shipped 2s interval, and the node warns at startup when an entry before the last is not longer than its own `forward_min_interval_secs` |
| `node.lookup.recent_expiry_secs` | u64 | `10` | Dedup cache expiry for recent request IDs. An answer that comes back after its request has expired may be dropped, so at least 10: a smaller value is raised to 10, with a warning at start naming the key, the configured value and the value used |
| `node.lookup.backoff_base_secs` | u64 | `0` | Optional post-failure suppression base in seconds; doubles per consecutive failure. `0` disables (default); the per-attempt sequence is the only retry pacing |
| `node.lookup.backoff_max_secs` | u64 | `0` | Cap on optional post-failure backoff |
| `node.lookup.forward_min_interval_secs` | u64 | `2` | Transit-side rate limiting: minimum interval between forwarded lookups for the same target from the same link peer. At most 2: a larger value would drop other nodes' lookup retries, and runs at 2, with a warning at start naming the key, the configured value and the value used. A value below 2 is kept, with the same warning, and sends more repeated lookups on to other nodes |

### Peer Rendezvous (`node.rendezvous.*`)

How the node finds peers to connect to at all, over the Nostr overlay and
on the local link. Distinct from mesh lookup above, which resolves
coordinates for a mesh address that is already known.

> **Renamed in v0.5.0.** `node.discovery.nostr.*` is now
> `node.rendezvous.nostr.*`, and `node.discovery.lan.*` is now
> `node.rendezvous.lan.*`. See [Deprecated keys](#deprecated-keys).

#### Nostr Rendezvous (`node.rendezvous.nostr.*`)

Optional Nostr-mediated overlay rendezvous. This layer publishes replaceable
endpoint adverts (`fips-overlay-v1`), consumes advert-derived endpoint
fallbacks for configured peers, and can optionally discover non-configured
peers (`policy: open`). `udp:nat` remains the trigger for NAT traversal
offer/answer + punch-through, after which the established UDP socket is handed
into the normal FIPS transport/session stack. Unless the policy is `open`, a
node answers a traversal offer only from a configured peer that uses Nostr
traversal (see `node.rendezvous.nostr.policy`).
Inbox-relay discovery falls back to the local DM relay list if remote relay
metadata cannot be fetched.
The Nostr discovery runtime is compiled into every build of the crate; it
is enabled at runtime via `node.rendezvous.nostr.enabled: true` and stays
inert otherwise.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.rendezvous.nostr.enabled` | bool | `false` | Enable Nostr-mediated overlay discovery |
| `node.rendezvous.nostr.policy` | string | `"configured_only"` | Discovery and offer policy: `disabled`, `configured_only`, `open`. For adverts, `disabled` uses none, `configured_only` uses those of peers configured with `via_nostr: true`, and `open` also discovers peers that are not configured. For inbound traversal offers, `configured_only` and `disabled` answer only the configured peers that use Nostr traversal (`via_nostr: true`, or an address with `transport: udp` and `addr: "nat"`); an offer from any other npub is dropped before it is answered or punched, with a warning at most once a minute naming the sender. `open` answers an offer from any npub. In every case the node answers only while Nostr is enabled and it is below `node.limits.max_peers`, and after a successful hole punch it dials the offerer over the punched socket, subject to `max_peers` again and the peer ACL (see `transports.udp.accept_connections`). Nostr traversal therefore needs both nodes to configure each other, or the answering node to run `open` |
| `node.rendezvous.nostr.open_discovery_max_pending` | usize | `64` | Max open-discovery peers queued in outbound retry/connection state at once |
| `node.rendezvous.nostr.max_concurrent_incoming_offers` | usize | `16` | Max concurrent inbound traversal offers processed at once (rate limit against offer spam). At least 16: a smaller value is raised to 16, with a warning at start |
| `node.rendezvous.nostr.max_concurrent_offers_per_npub` | usize | `4` | Max concurrent inbound traversal offers accepted from any one sender npub, so a single identity cannot hold the whole pool. Sits inside `max_concurrent_incoming_offers`, which stays the outer bound; a larger value is inert. At least 4: a smaller value, 0 included, is raised to 4, with a warning at start |
| `node.rendezvous.nostr.advert_cache_max_entries` | usize | `2048` | Max cached overlay adverts retained from relay traffic. When the cache is full, an advert from a new author that is neither a configured peer nor linked to this node is refused until an entry expires; configured and linked authors are always cached |
| `node.rendezvous.nostr.seen_sessions_max_entries` | usize | `4096` | Max seen-session IDs retained for replay detection. A full cache refuses new traversal offers until an entry expires, rather than forgetting a session whose offer could still be replayed. The default holds a full `replay_window_secs` of the offers the inbound signal rate limit admits |
| `node.rendezvous.nostr.advertise` | bool | `true` | Publish local endpoint adverts |
| `node.rendezvous.nostr.advert_relays` | list[string] | `["wss://relay.damus.io", "wss://nos.lol", "wss://offchain.pub"]` | Relays used for service adverts |
| `node.rendezvous.nostr.dm_relays` | list[string] | `["wss://relay.damus.io", "wss://nos.lol", "wss://offchain.pub"]` | Relays used for encrypted signaling events |
| `node.rendezvous.nostr.stun_servers` | list[string] | `["stun:stun.l.google.com:19302", "stun:stun.cloudflare.com:3478", "stun:global.stun.twilio.com:3478"]` | STUN servers used for local reflexive address discovery |
| `node.rendezvous.nostr.share_local_candidates` | bool | `false` | Whether to advertise local (RFC 1918 / ULA) interface addresses as host candidates in the traversal offer. Off by default: in most deployments peers aren't on the same broadcast domain, and sharing private host candidates causes misleading punch successes when an asymmetric L3 path (VPN, Tailscale subnet route, overlapping address space) makes a peer's private IP one-way reachable. Enable only when peers are on the same physical LAN |
| `node.rendezvous.nostr.app` | string | `"fips-overlay-v1"` | Traversal application namespace, published in the advert's `protocol` tag (the `d` tag itself is hardcoded to `fips-overlay-v1`) |
| `node.rendezvous.nostr.signal_ttl_secs` | u64 | `120` | Signaling TTL in seconds. At least 120: a smaller value is raised to 120, with a warning at start |
| `node.rendezvous.nostr.attempt_timeout_secs` | u64 | `10` | Overall traversal attempt timeout in seconds. At least 10: a smaller value is raised to 10, with a warning at start |
| `node.rendezvous.nostr.replay_window_secs` | u64 | `300` | Replay tracking retention window in seconds. Must exceed `signal_ttl_secs` plus 60 s of clock-skew grace on each side, or the node refuses to start; the check uses the signal lifetime the node runs with, at least 120, so the window must exceed 240 |
| `node.rendezvous.nostr.punch_start_delay_ms` | u64 | `2000` | Delay before punch traffic starts |
| `node.rendezvous.nostr.punch_interval_ms` | u64 | `200` | Interval between punch packets |
| `node.rendezvous.nostr.punch_duration_ms` | u64 | `10000` | How long to keep punching before failure |
| `node.rendezvous.nostr.advert_ttl_secs` | u64 | `3600` | Advert TTL in seconds |
| `node.rendezvous.nostr.advert_refresh_secs` | u64 | `1800` | How often adverts are refreshed in seconds |
| `node.rendezvous.nostr.startup_sweep_delay_secs` | u64 | `5` | Settle delay after Nostr discovery starts before the one-shot startup advert sweep runs (only used under `policy: open`). Allows the relay subscription backlog to populate the in-memory advert cache before the sweep fires |
| `node.rendezvous.nostr.startup_sweep_max_age_secs` | u64 | `3600` | Maximum advert age (`now - created_at`) considered by the one-shot startup sweep (only used under `policy: open`). Adverts older than this are skipped on startup; the per-tick sweep still considers them up to `valid_until_ms` |
| `node.rendezvous.nostr.failure_streak_threshold` | u32 | `5` | Consecutive NAT-traversal failures against a peer before an extended cooldown is applied. At this threshold the daemon also actively re-fetches the peer's advert from `advert_relays` to evict cache entries for peers that have gone away. The entry is evicted only when at least one relay finishes its answer and none holds the advert; if none answers, it stays. An advert fetch no relay answers, at any retry of a peer that is not in a cooldown, starts the count over, so failures while the relays are out of reach do not add up to a cooldown |
| `node.rendezvous.nostr.extended_cooldown_secs` | u64 | `1800` | Cooldown applied to a peer once `failure_streak_threshold` is hit. Suppresses both open-discovery sweep enqueues and per-attempt retry firings until elapsed (30 minutes default) |
| `node.rendezvous.nostr.warn_log_interval_secs` | u64 | `300` | Minimum interval between `NAT traversal failed` WARN log lines for the same peer. Subsequent failures inside the window log at DEBUG to reduce log spam on public-test nodes with many cache-learned peers |
| `node.rendezvous.nostr.failure_state_max_entries` | usize | `4096` | Maximum entries retained in the per-npub failure-state map. Bounds memory under high cache turnover; oldest entries (by last failure time) are evicted when the cap is exceeded |
| `node.rendezvous.nostr.protocol_mismatch_cooldown_secs` | u64 | `86400` | Cooldown applied after observing a fatal protocol mismatch on a Nostr-adopted bootstrap transport (e.g. `Unknown FMP version` from a peer running a different FMP-protocol version). Independent of `extended_cooldown_secs` and much longer (24 hours default) because the mismatch is structural; re-traversing is wasted effort until one side upgrades |

If `stun_servers` is omitted, the built-in default list above is used. If it is
specified in YAML, the configured list fully overrides the defaults.
Initiators use only this local list for outbound STUN queries; peer-advertised
STUN values are published for diagnostics/interoperability but are not used as
arbitrary egress targets.
The built-in advert and DM relay defaults point at widely-operated public
relays (Damus, nos.lol, Primal) as best-effort endpoints; operators are
encouraged to override them with their own relay preferences for production
deployments.
Advert freshness is enforced semantically: events with expired NIP-40
`expiration` tags are dropped, and adverts are also bounded by a created-at
staleness window derived from `advert_ttl_secs` (with a grace multiplier).
The current in-tree STUN parser handles IPv4 and IPv6 mapped-address
attributes. Local traversal candidates include active non-loopback private
interface addresses (RFC1918 IPv4 and IPv6 ULA) plus probed local egress
addresses for the punch socket port.
During punching, compatible private-subnet candidates and reflexive candidates
are attempted in parallel; the first successful path wins.

#### LAN Rendezvous (`node.rendezvous.lan.*`)

Peer rendezvous on the local link via mDNS / DNS-SD (RFC 6762 / RFC
6763). When enabled, the node publishes a `_fips._udp.local.` service
advert carrying its `npub` (and optional scope) and concurrently
browses for the same service type to learn same-broadcast-domain peers.
The result is sub-second peer pairing with no Nostr-relay roundtrip,
STUN observation, or NAT traversal: the observed endpoint is by
construction routable from the consumer's LAN.

mDNS adverts are unauthenticated, so a LAN advert is treated only as a
routing hint. Identity is still proven end-to-end by the Noise IK
handshake the node initiates against the observed endpoint; a spoofed
advert carrying another peer's npub fails the handshake and is dropped.
The node dials an advertised address only when it lies on the link the
advert's address record arrived on, so an advert carried between subnets
by an mDNS reflector is not dialled. It dials from the UDP instance bound to
that link's interface (`transports.udp.interface`), or, when none is, from
the one a bare `udp` peer address takes. New LAN dials are paced: at most 8
handshakes to unconfigured LAN peers are in flight at once, and at most
2 to any one address.
LAN discovery requires an active UDP transport (peers dial the
advertised UDP port to begin the handshake). The advertised port is that of
the lowest-id UDP transport that accepts inbound handshakes. A node whose UDP
transports are all `outbound_only` or `accept_connections: false` advertises
nothing, but still browses for LAN peers and dials the ones it finds.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.rendezvous.lan.enabled` | bool | `false` | Master switch. Opt-in: enable for sub-second same-LAN pairing. Default-off avoids reintroducing a per-LAN identity broadcast on nodes that have deliberately disabled other discovery channels |
| `node.rendezvous.lan.service_type` | string | `"_fips._udp.local."` | DNS-SD service type. Primarily an override for integration tests running multiple isolated services on one loopback interface; leave at the default in production |
| `node.rendezvous.lan.scope` | string | *(none)* | Optional application/network scope carried in a `scope=<name>` TXT entry. Browsers with a scope set only surface peers advertising the same scope, so nodes on the same physical LAN configured for different mesh networks do not cross-feed. Intentionally separate from `node.rendezvous.nostr.app` so relay-visible adverts can stay generic while LAN discovery is isolated per private network |

### Spanning Tree (`node.tree.*`)

Controls tree construction and parent selection.

| Parameter                              | Type  | Default | Description                                      |
|----------------------------------------|-------|---------|--------------------------------------------------|
| `node.tree.announce_min_interval_ms`   | u64   | `500`   | Per-peer TreeAnnounce rate limit                 |
| `node.tree.parent_hysteresis`          | f64   | `0.2`   | Cost improvement fraction required for same-root parent switch (0.0–1.0) |
| `node.tree.hold_down_secs`             | u64   | `30`    | Suppress non-mandatory re-evaluation after parent switch |
| `node.tree.reeval_interval_secs`       | u64   | `60`    | Periodic cost-based parent re-evaluation interval (0 = disabled) |
| `node.tree.flap_threshold`             | u32   | `4`     | Parent switches in window before dampening engages  |
| `node.tree.flap_window_secs`           | u64   | `60`    | Fixed window, opened by the first switch, for counting parent switches |
| `node.tree.flap_dampening_secs`        | u64   | `120`   | Extended hold-down duration once the flap threshold is reached |

### Bloom Filter (`node.bloom.*`)

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.bloom.update_debounce_ms` | u64 | `500` | Least interval between two filter updates to one peer. At least 500: a smaller value is raised to 500, with a warning at start naming the key, the configured value and the value used |
| `node.bloom.max_inbound_fpr` | f64 | `0.20` | Antipoison cap: reject inbound `FilterAnnounce` frames whose advertised false-positive rate exceeds this value. A value below `0.20`, at or above `1.0`, or NaN runs as `0.20`, with a warning at start naming the key, the configured value and the value used. The default `0.20` corresponds to fill 0.7248 at k=5 (≈2,114 entries on the 1 KB filter); a saturated/poisoned filter is still ~100% FPR and rejected. Senders send their outgoing filter whatever its false-positive rate, so this cap alone decides whether a filter is kept |
| `node.bloom.child_echo_threshold` | f64 | `0.8` | Child echo guard: refuse a `FilterAnnounce` from a tree child, keeping its previous filter, when the filter contains more than this share of a filter recently sent to that child (the latest, or one of the three distinct ones before it that was replaced less than 99 s ago) beyond what its own fill explains by chance (overlap above `fill + threshold × (1 − fill)`). Applies only when the child already has a stored filter, and to each of those sent filters only when it has at least 128 set bits; an echo of an older filter passes. A refused filter is held, one per child, and accepted 99 s later, or 99 s after the filter it matched was replaced if that came during the wait, so an honest child whose subtree looks like an echo is merged late: usually within about 200 s of its first refusal. A later announce that is accepted, or refused by this guard, replaces the held one; if it is refused, it waits in turn, but no longer than 99 s from the first refusal while the latest filter sent to the child, which it matches, stays the same. Two children whose subtrees trade places after two links are lost can stay refused for longer, while the filter sent to each and the one each announces all change more often than every 99 s. At least `0.8`: a smaller value would refuse honest children's filters, and is raised to `0.8`, with a warning at start naming the key, the configured value and the value used. `1.0` or above, or NaN, disables the guard. Rejections are counted in `bloom.child_role_rejected` |

Bloom filter size (1 KB), hash count (5), and size classes are protocol
constants and not configurable.

### ECN Signaling (`node.ecn.*`)

Controls hop-by-hop ECN (Explicit Congestion Notification) signaling. When
enabled, transit nodes detect congestion on outgoing links (via MMP loss/ETX
metrics or kernel buffer drops) and set the CE flag on forwarded FMP frames.
Destination nodes mark ECN-capable IPv6 packets with CE before TUN delivery
per RFC 3168, enabling end-host TCP congestion control to react.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.ecn.enabled` | bool | `true` | Enable ECN congestion signaling (CE flag relay and local congestion detection) |
| `node.ecn.loss_threshold` | f64 | `0.05` | MMP loss rate threshold for CE marking (0.0–1.0). When the outgoing link's loss rate meets or exceeds this value, forwarded packets are CE-marked. |
| `node.ecn.etx_threshold` | f64 | `3.0` | MMP ETX threshold for CE marking (≥1.0). When the outgoing link's ETX meets or exceeds this value, forwarded packets are CE-marked. |

Congestion detection triggers on any of: outgoing link loss ≥ `loss_threshold`,
outgoing link ETX ≥ `etx_threshold`, or kernel receive buffer drops detected on
any local transport. CE is relayed hop-by-hop: once set on any hop, the flag
stays set for all subsequent hops to the destination.

### Rekey (`node.rekey.*`)

Sets when periodic Noise rekey starts, for forward secrecy. Both FMP
(link-layer IK) and FSP (session-layer XK) sessions perform fresh Diffie-Hellman
key exchanges after a time or message count threshold, whichever comes first.
After a cutover the old keys still decrypt for a while, on a link and on a
session alike: for 10 seconds after the first message showing the peer has
moved to the new keys, and never more than 120 seconds after the cutover.
The node that started a session rekey keeps sending under the old keys
until it hears the peer under the new ones, or until the
handshake timeout plus one tick has passed. A node always answers its peers' rekeys, and starts its own when
either threshold below is reached. A session starts no rekey of its own
within 10 seconds of a cutover or within 30 seconds of completing a rekey
its peer started, and never while its own rekey is in flight or waiting for
the peer; a rekey setup from the peer, which authenticates nothing until
its last handshake message, holds none of this back. A session resends a
rekey setup that has had no answer, first after twice the measured round
trip (at least 1 second, at most a third of the handshake timeout less one
tick), then at doubling intervals, and gives the rekey up if no answer came
within the handshake timeout; the next waits a backoff of one tick, doubled
for each rekey given up in a row (at most 8 seconds), plus up to 15
seconds. A session also starts a rekey, under the same holds
and whatever the thresholds, once it has sent data and heard nothing from
the peer under the current keys for 30 seconds, doubling that wait while
the silence lasts, up to `node.rekey.after_secs`; this finds a peer that
restarted or dropped the session.
A link resends a rekey msg1 that has had no answer at 1, 3, 7 and 15
seconds and gives the rekey up 30 seconds after the first copy (the earlier
of one tick after the last resend `node.rate_limit.handshake_max_resends`
allows and the handshake timeout, at most 30 s whatever the configured
timeout); the next waits a backoff of one tick,
doubled for each rekey given up in a row (at most 120 seconds at the
defaults), plus up to 15 seconds. A msg1 or msg2 the transport fails to
send counts as lost and does not end the rekey. A link starts no rekey of its
own within 30 seconds of answering one its peer started, nor, whatever the
thresholds, before the link is one tick past 30 seconds old and one tick
past 30 seconds since its last rekey. For links,
`node.rekey.after_secs` below 45 seconds (the 15 seconds of jitter plus the
30-second link age at which a peer answers a rekey) is taken as 45, with a
warning.
For sessions, a value above the largest the rekey timers take (4294967295
seconds, 2^62 messages) is taken as that largest value, which never falls
due. The `node.rekey.enabled` key was removed
in v0.6.0; a config that still sets it loads, the key is ignored, and the
daemon logs a warning naming it.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.rekey.after_secs` | u64 | `120` | Initiate rekey after this many seconds on a session. Refused at 15 or below at startup, since each session moves its rekey time by up to 15 seconds either way; a very large value turns the timer trigger off |
| `node.rekey.after_messages` | u64 | `65536` | Initiate rekey after this many messages sent on a session. `0` is refused at startup, since it would rekey on every check rather than turn the trigger off; a very large value turns it off |

### Multipath (`node.path.*`)

A link may hold more than one path to a peer: it keeps every path it has
proved, probes them, and moves its traffic between them with no new handshake.
[fips-multi-path-switchover.md](../design/fips-multi-path-switchover.md) has the
design. A peer without multipath is unaffected: it discards the probes and the
link stays on its one path.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.path.enabled` | bool | `true` | Send and answer path messages. `false` keeps every link on one path, as a node without multipath does, and path messages are discarded unanswered. |
| `node.path.min_samples` | u32 | `2` | Round-trip samples a path needs before it is chosen over the active path on its score. A failover does not wait for them. 1 to 255. |
| `node.path.mix_kinds` | bool | `true` | Let a link hold paths of another kind than its original path's, local beside Internet, so a link that came up over a local medium can move onto the peer's Internet address. Applied at both ends: `false` at either end keeps the link to its original path's kind. Paths of another anonymity class (Tor, Nym) are refused either way. |
| `node.path.switch.margin` | f64 | `1.3` | The factor by which another path's score must beat the active path's. A finite number of at least 1.0. |
| `node.path.switch.dwell_secs` | u64 | `2` | How long the other path must stay better by the margin before the link moves. Not 0. A failed active path is left at once, with no dwell; the return to it once it is Live again needs only a better score, not the margin, for the dwell. |
| `node.path.probe.active_ms` | u64 | `200` | Probe interval of the path either end has selected, whether or not it is carrying data. Not 0. |
| `node.path.probe.standby_ms` | u64 | `1000` | Probe interval of a Live or Suspect standby path. Not 0. |

Two per-transport settings go with these, and are read only with
`node.path.enabled`:

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `role` | string | `"normal"` | This transport's part in a link's paths, on every transport. `never`: no new path is made on it, and a path held on it from before ranks last. `backup`: carries a link only while no `normal` or `preferred` path is Live. `normal`: ranked by score, and within the switch margin of the best score by a known medium. `preferred`: carries a link whenever it is Live and scores within the switch margin of the best path. |
| `kind` | string | *(none)* | `local` or `internet`, in place of the kind the peer's address implies. UDP and TCP only: every other transport has the kind its medium fixes, and refuses the setting. |

A path's kind decides which paths may share a link. Ethernet and BLE are local,
and Tor and Nym are Internet. UDP and TCP take the kind of the peer's
address: loopback, link-local, RFC 1918 and ULA addresses are local, and every
other address, `100.64.0.0/10` included, is Internet. So a VPN or a private WAN
on RFC 1918 space reads as local, and such a transport should set `kind:
internet`. A link never mixes anonymity classes, whatever these settings say: a
link reached over Tor gains no path over a clear transport or over Nym.

A cable and Wi-Fi usually score within the margin of each other on a LAN, so
among the paths within the margin of the best score the node takes one on a
faster medium: a cable before a wireless network, and a wireless network before
BLE. It knows the medium of the Ethernet transport, which reads whether its
interface is wired or wireless when it binds it, and of BLE. UDP and TCP paths
are not ranked by medium: where a cable and Wi-Fi share a subnet, the paths to
a peer's two addresses leave by the same interface. To put a cable ahead of
Wi-Fi there, or wherever the medium is not known, set `role: preferred` on the
cable's transport. The peer needs multipath too, and the two transports need
addresses for each other, which configuration, local discovery or a Nostr
advert can supply.

### Session / Data Plane (`node.session.*`)

Controls end-to-end session behavior and packet queuing.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.session.default_ttl` | u8 | `64` | Default SessionDatagram TTL |
| `node.session.pending_packets_per_dest` | usize | `16` | Queue depth per destination during session establishment |
| `node.session.pending_max_destinations` | usize | `256` | Max destinations with pending packets |
| `node.session.idle_timeout_secs` | u64 | `90` | Idle session timeout; established sessions with no application data for this duration are removed. MMP reports (SenderReport, ReceiverReport, PathMtuNotification) do not count as activity. At least 90, because the other end may go on using the session until then: a value from 1 to 89 is raised to 90, with a warning at start naming the key, the configured value and the value used. `0` turns the removal off |
| `node.session.coords_warmup_packets` | u8 | `5` | Number of initial data packets per session that include the CP flag for transit cache warmup; also the reset count on CoordsRequired/PathBroken receipt |
| `node.session.coords_response_interval_ms` | u64 | `2000` | Minimum interval (ms) between standalone CoordsWarmup responses to CoordsRequired/PathBroken signals per destination |

The anti-replay window size (8192 packets) is a compile-time constant and not
configurable.

### Link-Layer MMP (`node.mmp.*`)

Metrics Measurement Protocol for per-peer link measurement. See
[../design/fips-mesh-layer.md](../design/fips-mesh-layer.md) for behavioral details.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.mmp.mode` | string | `"full"` | Operating mode: `full` (sender + receiver reports), `lightweight` (receiver reports only), or `minimal` (spin bit + CE echo only, no reports) |
| `node.mmp.log_interval_secs` | u64 | `30` | Periodic operator log interval for link metrics |
| `node.mmp.owd_window_size` | usize | `32` | One-way delay trend window, in samples, from 2 to 4096; a value outside runs at the nearer bound with a warning |

### Session-Layer MMP (`node.session_mmp.*`)

Metrics Measurement Protocol for end-to-end session measurement. Configured
independently from link-layer MMP because session reports are routed through
every transit link, consuming bandwidth proportional to path length.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.session_mmp.mode` | string | `"full"` | Operating mode: `full`, `lightweight`, or `minimal` |
| `node.session_mmp.log_interval_secs` | u64 | `30` | Periodic operator log interval for session metrics |
| `node.session_mmp.owd_window_size` | usize | `32` | One-way delay trend window, in samples, from 2 to 4096; a value outside runs at the nearer bound with a warning |

### Internal Buffers (`node.buffers.*`)

Channel sizes affecting throughput and memory. Primarily useful for performance
tuning under high load or on memory-constrained devices.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.buffers.packet_channel` | usize | `1024` | Transport to Node packet channel capacity |
| `node.buffers.tun_channel` | usize | `1024` | TUN to Node outbound channel capacity |
| `node.buffers.dns_channel` | usize | `64` | DNS to Node identity channel capacity |
| `node.buffers.host_channel` | usize | `4096` | Packets the queue toward the host holds (deliveries from peers, ICMPv6 answers, hairpinned packets), for the TUN writer thread or an embedder's app-owned TUN; a packet that finds it full is dropped and counted. Refused below 1 at startup |

### Native Datagram API (`node.native_api.*`)

**Experimental, off by default, and built on Linux, FreeBSD and macOS only.** A
client process connects to a Unix socket and asks either to open a flow to a
remote pubkey or to hold a local port. Both answers carry a file descriptor:
a flow's, which the client sends and receives datagrams on, or a listener's,
which arriving flows are delivered on. There is no IPv6 emulation and no TUN
device on this path.

The surface is not stable and is not a reliability layer. Nor is it the
application interface planned for the next protocol version (v2), which is
not yet designed. No compatibility promise is made about it: the keys
below, the line protocol behind them, and the Rust client that hides it may
change or be withdrawn in any release.

The listener is not built on macOS or Windows, and this section is ignored
there. Two separate things bound that: Windows has no `SCM_RIGHTS` and so no
way to hand a file descriptor to another process at all, while macOS has
`SCM_RIGHTS` but does not implement `SOCK_SEQPACKET` for `AF_UNIX`.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.native_api.enabled` | bool | `false` | Enable the native API socket |
| `node.native_api.socket_path` | string | *(auto)* | Socket file path. Resolved the same way as the control socket, with the filename `api.sock`; as root always `/run/fips/api.sock`, or `/var/run/fips/api.sock` on FreeBSD and macOS when `/run/fips` is absent. Otherwise `/run/fips/api.sock` when `/run/fips` exists; then `/var/run/fips/api.sock` on FreeBSD when its private directory exists; then `$XDG_RUNTIME_DIR/fips/api.sock`; finally `/tmp/fips-api.sock` |
| `node.native_api.pending_per_flow` | usize | `16` | Datagrams held for one flow while it waits to be accepted, or while an established flow's client is slow to read. Refused above 64 at startup: the whole batch is written onto a socket pair the client cannot read yet. Refused below 1: a flow that can hold nothing loses its peer's opening datagram between the arrival being announced and the client taking the flow |
| `node.native_api.backlog` | usize | `16` | Flows announced on one listener and not yet taken by its task. Refused below 1 at startup: a listener with no backlog admits no flow, so every arrival would be dropped |
| `node.native_api.max_flows` | usize | `256` | Flows and listeners this node holds at once; an arriving flow is checked against the flows alone. Refused below 1 at startup: a node that can hold no flow refuses every client connect and drops every arrival |
| `node.native_api.debug_commands` | bool | `false` | Answer the `inject`, `stats` and `arrive` debug commands. Not a supported interface |
| `node.native_api.grants` | list | `[]` | Who may use ports 256 to 1023, the identity feed (`keys`) and the learn request (`learn`); see [Grants](#grants) below |

> **Security note:** the socket is mode `0770`, owned by group `fips`, and
> that is the whole of the authorization model. **Any user in the `fips` group
> can impersonate this node on the mesh.** A process that can open the socket
> can send datagrams under this node's identity to any peer it names, and can
> hold a port and receive mesh traffic addressed to this node on it. There is
> no per-client authentication, no capability check and no audit trail beyond
> the daemon's own logs. Where there is no `fips` group the mode is `0700`,
> and only the daemon's own user and root can open the socket. On a node with
> the native API enabled, treat `fips` group membership exactly as you would
> treat the node's private key. This is why the API is disabled by default, and
> why enabling it is an explicit operator decision rather than something a
> package turns on. See
> [security.md](security.md#native-datagram-api).

A client may hold ports 1024 through 65535. Ports 0 through 255 are reserved
for protocol use and 256 through 1023 for FIPS standard services (the IPv6
shim among them), and the daemon refuses both ranges by name. A client that
names no local port is given one from the 49152-65535 range, starting the search
at a random port.

`debug_commands` is a separate gate on three commands that exist only so the
test harness can drive the receive and dispatch paths without a wire.
`inject` addresses a flow node-wide by id, so it writes bytes the client chose
into any flow on the node, including one another client opened or a listener
accepted. `arrive` makes the daemon dispatch a datagram as though a peer had
sent it, reaching any listener this node holds. A node with the key off
refuses each by name, so a client can tell "this node will not do that" from
"this build has no such command". Leave it off outside the test harness.

`fipsctl show native-flows` reports the open and pending flows, the bound
listeners and the `native` counters; see the [`fipsctl`
reference](cli-fipsctl.md) and
[control-socket.md](control-socket.md#read-only-queries). A Rust program links
the crate and speaks the API through the `fips::native::client` module, which
hides the line protocol; see
[../how-to/use-the-native-datagram-api.md](../how-to/use-the-native-datagram-api.md).

#### Grants

`node.native_api.grants` names who may use what a client is otherwise
refused: ports 256 through 1023, the feed of keys the node can route to, and
the request to register a key the client resolved. Each entry names exactly
one principal, a user id or a group id, and what it may use:

```yaml
node:
  native_api:
    grants:
      - uid: 990          # or gid: 990, exactly one of the two
        ports: [257]      # each 256 to 1023; bind and dial on the same number
        keys: false       # the identity feed
        learn: false      # the learn request
```

The IPv6 adapter's grant is built in and is not written in the list, so no
list drops it: it holds port 256, the identity feed and the learn request. A
grant applies whether or not `enabled` is set, since `enabled` switches the
unprivileged surface only. The daemon refuses at startup an entry that names
both a uid and a gid or neither, one that grants nothing, a port outside 256
to 1023, a port in two places, and, while `tun.enabled` is true, port 256,
which the adapter then holds. With the TUN disabled an entry may take port
256; the adapter keeps its feed and learn request, which its DNS responder
still uses. An embedder that installs an app-owned TUN on such a node fails
`start()`, naming the conflict.

No socket client is matched against an entry yet: the socket reads no caller
credentials, and it still refuses ports 0 through 1023 to every client. Until
it reads them, entries are checked at startup and grant nothing over the
socket.

## TUN Interface (`tun.*`)

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `tun.enabled` | bool | `false` | Enable TUN virtual interface |
| `tun.name` | string | `"fips0"` | Interface name. **Linux**: the TUN is created under this name, and nothing of that name is deleted first. An existing persistent TUN that no process holds (one made with `ip tuntap add`, say) is reopened and reconfigured, after the `fd00::/8` /128 addresses and the `fd00::/8` route that a node which exited without stopping left on it are removed. The node's own TUN is not persistent, so the kernel removes it when the node exits, killed or not. A clean stop also deletes the interface of this name, whatever created it, so a persistent TUN the node reopened is gone after a normal stop and survives only a node that is killed. An existing TUN that another process holds is refused as held by another process, and an existing interface of any other kind (a physical interface, a bridge, a veth) is refused and left untouched. **macOS and FreeBSD**: the kernel names the device (`utunN`, `tunN`) and this key is ignored. **Windows**: the adapter is named `FIPS` whatever this says; this value becomes the adapter's wintun tunnel type. A refused or failed TUN does not stop the node: it logs a warning and runs on without a TUN, and the IPv6 adapter's status socket reports `tun_state` `failed`; while a TUN is up, that socket reports as `tun_name` the device's name on Linux, macOS and FreeBSD, and this configured value on Windows, not the adapter name `FIPS`. The mesh firewall baseline `/etc/fips/fips.nft` polices only the interface its `fips_if` define names (`"fips0"` as shipped); if you change this, change the define to match, or the firewall polices nothing on the TUN, and the daemon warns when the TUN comes up that the loaded table polices another interface (see [Enable the mesh-interface firewall](../how-to/enable-mesh-firewall.md#if-you-rename-the-tun)). |
| `tun.mtu` | u16 | `1280` | Interface MTU (IPv6 minimum) |

## DNS Responder (`dns.*`)

Resolves `<npub>.fips` queries to FIPS IPv6 addresses. Resolution is pure
computation (npub to public key to address); resolved identities are registered
with the node for routing.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `dns.enabled` | bool | `true` | Enable DNS responder |
| `dns.bind_addr` | string | `"::1"` | Bind address. Default is IPv6 loopback only; the shipped `fips-dns-setup` configures systemd-resolved to forward `.fips` queries to `[::1]:5354`. A non-loopback address (e.g. `"::"` for all interfaces) answers every host that can reach it: set one only to serve other hosts, such as LAN clients, or a gateway that reaches the daemon over IPv4. On Linux, macOS and FreeBSD, when the daemon creates its own TUN, queries arriving on the mesh interface are dropped, so mesh peers are not served. Where the mesh interface index is unknown (an application-supplied TUN, Windows, or when the daemon logs 'Mesh interface index unresolved; DNS mesh filter falls back to ...' at start) and a TUN is up, mesh queries are dropped by address instead: on Linux, macOS and FreeBSD a query addressed to the node's own mesh address from any other source, so a LAN client querying that address directly is not answered either; on Windows a query from any `fd00::/8` source other than the node's own, so LAN clients with ULA addresses are not answered while a TUN is up. On Linux, with the wildcard bind `"::"`, a query from a mesh source address (`fd00::/8`) is answered only out of the interface it arrived on, so the reply to a host on one of those networks that forges a mesh source address is not sent into the mesh (it may still reach that host by another route, such as a default route on the interface the query arrived on; on a node that forwards IPv6 from that interface, a router that routes `fd00::/8` back to the node can return the reply into the node's TUN, where the IPv6 adapter refuses it if it left from a LAN address, the usual case; but if that interface has no preferred global-scope address (a ULA counts), the reply leaves from the node's mesh address, and it enters the mesh when the forged source is a node this node knows, such as a peer or a resolved name); two rare cases also go unanswered: a ULA client whose queries arrive by a different interface than the one that reaches it, and a local process that sends from its own mesh address to a non-mesh address of the node. On Linux, with one specific address (for example a LAN address), a socket always replies from that address and the kernel does not then hold the reply to the arrival interface, so a query from a mesh source address that arrives on any interface other than the mesh interface gets no reply at all; this includes on-link ULA clients, so use `"::"` to serve a ULA LAN. That needs the mesh interface index; with an application-supplied TUN, or when the daemon logs 'Mesh interface index unresolved', a specific bind instead answers a query from a mesh source address only when the routing table sends the reply back out of the interface the query arrived on, or delivers it locally to this node, and gives no reply otherwise, so on-link ULA clients are still answered and a forged mesh source is not. On FreeBSD, macOS and Android, with either bind, a query from a mesh source address is answered under that same routing-table rule (FreeBSD was measured not to hold a reply to the arrival interface, so no pin is used there); a specific bind with the mesh interface index known also gives no reply when the arrival interface is unknown. Measured on Linux and FreeBSD; macOS and Android run the same code but were not tested. The routing-table rule judges the outgoing interface by the source address the kernel picks for the reply, so it relies on the mesh interface carrying an IPv6 address (the daemon's TUN always does). When no interface holds the node's mesh address (an application-supplied TUN without one), it instead answers a mesh source address only when the reply is delivered locally or the client is on one of the arrival interface's own prefixes, so a ULA client reached through a LAN router is not answered; an application that puts the mesh address on some other interface while leaving its TUN without one is not covered, and a reply routed into that TUN is still sent; on Linux, source-based policy routing can also make a specifically bound socket take a different route than the rule assumed. On Windows the arrival interface is not read, and the reply goes to the query's source address by the routing table; while a TUN is up a query from a mesh source address gets no reply at all (above), so a host that forges one cannot have the reply sent into the mesh; with no TUN up there is no mesh route to send it by. |
| `dns.port` | u16 | `5354` | Listen port |
| `dns.ttl` | u32 | `300` | AAAA record TTL in seconds. Values above 2147483647 are treated as 2147483647. |

The answer for an `<npub>.fips` name is derived from the npub, so it
cannot go stale. The answer for a host alias can: after the alias is
pointed at another npub in `/etc/fips/hosts`, a client may keep the old
address for up to `dns.ttl` seconds. `dns.ttl` is not tied to
`node.cache.coord_ttl_secs`.

### Host Mapping

The DNS resolver checks a host map before falling back to direct npub
resolution, enabling names like `gateway.fips` instead of `npub1...fips`.
The host map is populated from two sources:

1. **Peer aliases** — the `alias` field on configured peers in `peers:`.
2. **Hosts file** — `/etc/fips/hosts`, one `hostname npub1...` per line.
   Blank lines and `#` comments are allowed.

On conflict, hosts-file entries take precedence over peer aliases. The
hosts file is auto-reloaded on modification (mtime change) without
restarting the daemon. If it cannot be read (no permission, or a byte that
is not UTF-8), the names last read stay in use, a warning is logged and the
file is read again until it can be, so a permission fix needs no restart.
Removing the file removes its names. Hostnames are case-insensitive.

The installer ships `/etc/fips/hosts` pre-populated with the public test
mesh roster (`test-us01` … `test-uk01`). Operator-style guide for
adding entries and the precedence rules:
[../how-to/host-aliases.md](../how-to/host-aliases.md).

## Transports (`transports.*`)

Every transport also takes `role`, and UDP and TCP take `kind`, which place it
among a link's paths. See [Multipath](#multipath-nodepath).

### UDP (`transports.udp.*`)

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `transports.udp.bind_addr` | string | `"0.0.0.0:2121"` | UDP bind address and port. Ignored when `outbound_only: true` (kernel-assigned ephemeral port is used regardless). `"[::]:2121"` carries IPv4 as well as IPv6 where the socket is dual-stack, the default on Linux and macOS; it dials an IPv4 peer only when no other UDP instance is bound to an IPv4 address, when the peer's address names the instance, or when the peer's mDNS advert arrived on an interface that only this instance is bound to (`transports.udp.interface`). |
| `transports.udp.mtu` | u16 | `1357` | Transport MTU; the default is the smallest that carries a 1280-byte IPv6 packet. Also sizes the receive buffers: a datagram longer than this plus 100 bytes (and than 1600 on a peer's connected socket) is dropped and counted in the transport's `recv_truncated`, so peers should use MTUs within 100 bytes of each other. Below 1071 a link cannot carry this node's `FilterAnnounce`, a 1,071-byte frame: the peering still comes up, the announce is refused and counted in `bloom.send_failed` and retried every tick, one warning per peering says the peer will not hold this node's filter, and a link with more than one path moves, after the switch dwell, to a Live path that carries the frame, even a slower one, unless that path's transport is in a lower `role` tier (`normal` and `preferred` are one tier, `backup` is below them and `never` below all). The value is not refused. At least 256: a smaller value is raised to 256, with a warning at start naming the key, the configured value and the value used |
| `transports.udp.recv_buf_size` | usize | `2097152` | UDP socket receive buffer size in bytes (2 MB). Linux kernel doubles the requested value internally. Granted in full to a process with `CAP_NET_ADMIN` (`SO_RCVBUFFORCE`); without it the kernel clamps to `net.core.rmem_max`, which must then be >= this value, and the daemon warns when clamped. See [../how-to/tune-udp-buffers.md](../how-to/tune-udp-buffers.md). |
| `transports.udp.send_buf_size` | usize | `2097152` | UDP socket send buffer size in bytes (2 MB). Granted in full to a process with `CAP_NET_ADMIN` (`SO_SNDBUFFORCE`); without it the kernel clamps to `net.core.wmem_max`, which must then be >= this value, and the daemon warns when clamped. |
| `transports.udp.advertise_on_nostr` | bool | `false` | Include this UDP transport in Nostr endpoint adverts. Implicitly forced false when `outbound_only: true`. |
| `transports.udp.public` | bool | `false` | If advertised: `true` publishes direct `host:port`; `false` publishes `udp:nat` rendezvous |
| `transports.udp.external_addr` | string | *(none)* | Explicit advertise-as override. Bare IP (`"203.0.113.45"` — bind port is appended) or full `host:port`. Takes precedence over the bound address and STUN autodiscovery. Useful when the public IP isn't on a local interface (cloud 1:1 NAT, EIP) or to skip STUN for a deterministic value. |
| `transports.udp.interface` | string | *(none)* | Bind the socket to one interface (e.g. `en0`), making this instance one path. Two instances bound to two interfaces give a peer two paths, one over each interface. **Linux** binds both directions (`SO_BINDTODEVICE`); a non-root embedder on a kernel before 5.7 needs `CAP_NET_RAW` (the packaged service runs as root). **macOS** binds egress only (`IP_BOUND_IF`): inbound on a wildcard `bind_addr` still arrives from any interface, so a bound instance also receives frames that arrived on another NIC (filtering by `IP_RECVIF` is planned). **Android, iOS and every other platform**: unsupported; naming an interface fails at start. The name must be 1 to 15 bytes with no `/`, whitespace or control characters; this is checked when the config is loaded. An instance whose interface is missing at start comes up without a socket, as an Ethernet transport does, and the node is `Degraded` until it binds: it binds when the interface appears, drops its socket when the interface goes away or is recreated under the same name, and binds again when it is back. A node whose only transport it is still starts. Presence is the interface existing: no carrier signal is read, and `show_transports` shows no presence for a UDP instance. |
| `transports.udp.outbound_only` | bool | `false` | Pure-client posture. When `true`, the transport binds to `0.0.0.0:0` (kernel-assigned ephemeral port) regardless of `bind_addr`, refuses inbound handshake msg1, and is never advertised on Nostr regardless of `advertise_on_nostr`. Such a node refuses a held peer's redial from a new address before any crypto, and the peering then waits for this node's own redial or for link-dead. |
| `transports.udp.accept_connections` | bool | `true` | Accept inbound handshake msg1 from new peers. Combine with `outbound_only: false` and `accept_connections: false` (plus `auto_connect` on peer entries) for a node that initiates outbound links but rejects fresh inbound handshakes. The handshake handler carves out msg1 from peers already established on this transport so rekey continues to work. The carve-out goes by the source address, so with `false` a held peer's redial from a new address is refused before any crypto, and the peering then waits for this node's own redial or for link-dead. This flag does not stop a link made through an inbound Nostr traversal offer: after the hole punch the node dials the offerer itself, so the handshake is outbound. Which offers are answered at all is set by `node.rendezvous.nostr.policy` (under the default `configured_only`, only configured peers that use Nostr traversal); of the offers answered, only the peer ACL refuses the peer: list it in `peers.deny`, or put `ALL` in `peers.deny` to admit only the peers in `peers.allow`. |
| `transports.udp.role` | string | `"normal"` | This instance's part in a link's paths: `never`, `backup`, `normal` or `preferred`. Read only with `node.path.enabled`. See [Multipath](#multipath-nodepath). |
| `transports.udp.kind` | string | *(none)* | `local` or `internet`, in place of the kind the peer's address implies, for this instance's paths. Read only with `node.path.enabled`. See [Multipath](#multipath-nodepath). |

### Ethernet (`transports.ethernet.*`)

Ethernet transport sends raw frames over the platform's raw-frame
socket: AF_PACKET SOCK_DGRAM on Linux, BPF (`/dev/bpf*`) on macOS.
Linux and macOS only. On Linux it requires `CAP_NET_RAW` or running as
root; on macOS it requires read/write access to a `/dev/bpf*` device.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `interface` | string | *(required)* | Network interface name (e.g., `"eth0"`, `"enp3s0"`). Two Ethernet transports that name the same interface are refused at load, whatever their `ethertype` |
| `ethertype` | u16 | `0x2121` | EtherType |
| `mtu` | u16 | *(auto)* | Override MTU. Default: interface MTU minus 3 (for frame type + length prefix), which is also the most used. At least 256: a smaller value is raised to 256, with a warning at start naming the key, the configured value and the value used. An interface whose own MTU is below 259 is refused; see below |
| `recv_buf_size` | usize | `2097152` | Socket receive buffer size in bytes (2 MB). On Linux it is granted in full with `CAP_NET_ADMIN` and otherwise clamped to `net.core.rmem_max` with a warning, as for UDP |
| `send_buf_size` | usize | `2097152` | Socket send buffer size in bytes (2 MB). On Linux it is granted in full with `CAP_NET_ADMIN` and otherwise clamped to `net.core.wmem_max` with a warning, as for UDP |
| `listen` | bool | `true` | Listen for neighbor beacons from other nodes. Renamed from `discovery` in v0.5.0; the old key is still accepted as an alias, so a deployed config loads unchanged |
| `announce` | bool | `false` | Broadcast announcement beacons on the LAN |
| `auto_connect` | bool | `false` | Auto-connect to discovered peers |
| `accept_connections` | bool | `false` | Accept incoming connection attempts from discovered peers. With `false`, a held peer's redial from a new address is refused before any crypto, and the peering then waits for this node's own redial or for link-dead |
| `beacon_interval_secs` | u64 | `30` | Announcement beacon interval in seconds (minimum 10) |
| `optional` | bool | `false` | Whether absence of the interface is normal. See below |
| `role` | string | `"normal"` | This transport's part in a link's paths: `never`, `backup`, `normal` or `preferred`. Read only with `node.path.enabled`. An Ethernet path is always local, and `kind` is refused here. See [Multipath](#multipath-nodepath) |

**Dynamic binding.** The interface does not have to exist when the daemon
starts. A transport whose interface is missing comes up *absent*: it is not a
start failure, it is not skipped, and it binds on its own the moment the
interface appears — sub-second where the kernel offers link events (netlink on
Linux, `PF_ROUTE` on the BSDs), within a second otherwise. An interface that
goes away at runtime unbinds and rebinds by the same path, so a `wifi reload`
or an unplugged adapter needs no restart. The binding follows the device, not
the name: an interface deleted and created again under the same name is a new
device, and the transport rebinds to it. On Linux the same holds for an
interface moved into another network namespace, as a container runtime or
`ip link set <name> netns` does: it is absent while it is away, and when it
is moved back the transport binds again. The kernel unhooks the transport's
socket when the interface leaves, and the interface keeps its index when it
returns, so a round trip too quick for the transport to see the absence is
still caught, from the socket, and the socket is replaced. The detach line
names the cause in its `reason=` field: `interface down` when the interface is
seen gone, `interface replaced` when it is found recreated or moved back
without its absence having been seen, and `socket died` for a socket that
failed while the interface stayed. Presence means `IFF_UP` — the
interface exists and is administratively up — and deliberately not
`IFF_RUNNING`: binding needs no carrier, and the socket keeps working across a
carrier flap without rebinding. A bridge with nothing plugged into it, such as
`br-lan` on a wifi-only router, is therefore bound and healthy rather than
permanently `Degraded`, and starts carrying traffic the moment a port comes up.
Whether an interface has carrier is reported separately, as `interface.carrier`
in `show_transports`.

An interface whose MTU is below 259 is refused, since after the 3-byte frame
header it leaves less than the 256 bytes every FIPS link must carry. Found at
start, it fails that transport, with a warning naming the interface, its MTU
and the 259 needed, and the transport is not retried until the daemon is
restarted. On an interface that appears or returns later, the refusal is logged
once at `error` and retried, so raising the interface's MTU is enough.

`optional` selects how that absence is reported:

| | absence | log | retries |
| --- | --- | --- | --- |
| `optional: false` (default) | node reports `Degraded` | `info` at boot / `warn` on a runtime detach, then `error` once if it lasts past 10 s | forever |
| `optional: true` | no health impact | `info`, and nothing after | forever |

Naming an interface in configuration is a statement that you expect it, so the
default is to complain; silence is opted into. Set `optional: true` for
hardware that is legitimately not always there — a dock adapter, a radio only
some boards carry.

`optional` describes **the interface's presence, not the transport's
importance**. An optional interface that is present is used exactly as hard as
any other. No value of it makes a missing interface fatal at startup: the only
fatal case remains "no transports at all came up".

Either way the edge is logged once, on entering absence and on recovery —
never once per retry.

The edge itself is not an error. An interface missing when the daemon starts
and bound a moment later is the ordinary boot race this mechanism exists to
absorb, so it is `info`; a runtime detach is `warn`, because a link coming and
going is ordinary weather for a mesh daemon and a cable unplugged for two
seconds does not need a human.

Ten seconds is the whole grace. Past that it is no longer a race against a
radio or a container coming up, so a **required** interface still missing is
reported once at `error` and stays `Degraded` until it returns. Start-time
absence and a runtime detach share the one deadline — they are the same
transition throughout this mechanism. An `optional` interface never reaches
`error`; that is what `optional` means.

Said once, not repeated. How long the absence has lasted is a *state*, and it
is published as one: `interface.since_secs` in `show_transports`, and
`Degraded` for as long as it holds. Re-announcing it on a timer would put a
second, lossier copy of that in the log.

Node health does not wait for the ten seconds — `Degraded` is published on the
first edge, and that is the signal to watch.

If a binding keeps dying moments after it is established (a socket that errors
persistently while the interface stays up), the binder stops treating each
bind as a recovery: it backs off on the same 1 s → 30 s curve, holds node
health at its degraded reading, and stays quiet until a binding survives ten
seconds. Without that damping a broken socket produces a health flap and a log
pair every second, which is the same cry-wolf failure the edge-only logging
rule exists to prevent.

A bind failure that is **not** absence — no `CAP_NET_RAW`, no readable
`/dev/bpf*`, a buffer the kernel refused — is a fault, not a state, and fails
that transport's start as it always has. The transport is not started again:
the node runs `Degraded` on its other transports, and the daemon exits only
when no transport came up. Only a missing interface is waited out.

**Buffers on macOS.** `recv_buf_size` and `send_buf_size` are not applied on
macOS. Each Ethernet transport asks instead for a 512 KiB BPF buffer when it
opens its `/dev/bpf*` device. The buffer macOS gives a new device otherwise,
`debug.bpf_bufsize` (4 KiB by default), holds two or three full frames, so a
burst that arrives before the reader wakes would overflow it. The kernel
grants at most `debug.bpf_maxbufsize`, 512 KiB by default, and the transport
uses the size granted. The kernel keeps two buffers of that size for each
device, 1 MiB at 512 KiB, and the daemon three more for reading, 1.5 MiB, so
each bound Ethernet transport on macOS holds about 2.5 MiB. Setting
`debug.bpf_maxbufsize` (`sysctl debug.bpf_maxbufsize=<bytes>`) higher does not
enlarge the buffer, since 512 KiB is all the transport asks for; setting it
lower shrinks the buffer, and the frames a full buffer loses are counted in
the transport's `kernel_drops`. The buffer is sized when the device is opened,
so a change takes effect at the next bind.

`fipsctl show transports` reports the current state per transport under
`interface`: `presence` (`absent` / `binding` / `present`), `carrier`,
`policy` (`required` / `optional`), `since_secs`, `binds`, and
`failed_attempts`.

**Named instances.** Multiple Ethernet interfaces can be configured by
using named sub-keys instead of flat parameters:

```yaml
transports:
  ethernet:
    lan:
      interface: "eth0"
      listen: true
      announce: true
    backbone:
      interface: "eth1"
      announce: false
```

Each named instance operates independently with its own socket and
neighbor state. The instance name is used in log messages and the
`name()` method on the Transport trait.

### TCP (`transports.tcp.*`)

TCP transport enables firewall traversal on networks that block UDP but
allow TCP (e.g., port 443). Uses FMP header-based framing with zero
overhead.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `transports.tcp.bind_addr` | string | *(none)* | Listen address (e.g., `"0.0.0.0:8443"`). If omitted, outbound-only mode. |
| `transports.tcp.mtu` | u16 | `1400` | Default MTU. TCP reports the configured `mtu` to FMP and checks sends against it; it does not report a per-connection MTU. Received frames are accepted up to 65535 bytes whatever the local value, so peers with different values interoperate. At least 256: a smaller value is raised to 256, with a warning at start naming the key, the configured value and the value used |
| `transports.tcp.connect_timeout_ms` | u64 | `5000` | Outbound connect timeout in milliseconds |
| `transports.tcp.nodelay` | bool | `true` | `TCP_NODELAY` (disable Nagle for low latency) |
| `transports.tcp.keepalive_secs` | u64 | `30` | TCP keepalive interval in seconds (0 = disabled) |
| `transports.tcp.recv_buf_size` | usize | `2097152` | Socket receive buffer size in bytes (2 MB) |
| `transports.tcp.send_buf_size` | usize | `2097152` | Socket send buffer size in bytes (2 MB) |
| `transports.tcp.max_inbound_connections` | usize | `256` | Maximum simultaneous inbound connections |
| `transports.tcp.max_inbound_per_source` | usize | `8` | Maximum simultaneous inbound connections from one source: one IPv4 address, or one IPv6 /64. Refusals are counted in the `source_rejected` statistic. To turn the limit off, set it at or above the transport's inbound cap (`max_inbound_connections`, or `node.limits.max_connections` when that is unset). If inbound TCP reaches FIPS through a local proxy (sslh, stunnel, a userland port forwarder), every peer arrives from the proxy's address and shares this limit; raise it. |
| `transports.tcp.advertise_on_nostr` | bool | `false` | Include this TCP transport in Nostr endpoint adverts |
| `transports.tcp.external_addr` | string | *(none)* | Explicit advertise-as override. Bare IP or full `host:port`. **Required** when `bind_addr` is wildcard (e.g. `"0.0.0.0:443"`) and `advertise_on_nostr: true`, since TCP has no STUN equivalent for autodiscovery. Common on cloud 1:1 NAT / EIP setups where the public IP isn't bindable on the host. |
| `transports.tcp.role` | string | `"normal"` | This instance's part in a link's paths: `never`, `backup`, `normal` or `preferred`. Read only with `node.path.enabled`. See [Multipath](#multipath-nodepath). |
| `transports.tcp.kind` | string | *(none)* | `local` or `internet`, in place of the kind the peer's address implies, for this instance's paths. Read only with `node.path.enabled`. See [Multipath](#multipath-nodepath). |

**Named instances.** Like other transports, multiple TCP instances can
be configured with named sub-keys:

```yaml
transports:
  tcp:
    public:
      bind_addr: "0.0.0.0:443"
    internal:
      bind_addr: "10.0.0.1:8443"
      max_inbound_connections: 64
```

### Tor (`transports.tor.*`)

Tor transport routes FIPS traffic through the Tor network for anonymity.
Requires an external Tor daemon providing a SOCKS5 proxy. Three modes:
`socks5` for outbound-only, `control_port` for outbound + monitoring,
`directory` for outbound + inbound via Tor-managed onion service.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `transports.tor.mode` | string | `"socks5"` | Tor access mode: `socks5` (outbound only), `control_port` (outbound + monitoring), or `directory` (outbound + inbound onion service) |
| `transports.tor.socks5_addr` | string | `"127.0.0.1:9050"` | SOCKS5 proxy address (host:port) |
| `transports.tor.connect_timeout_ms` | u64 | `120000` | Connect timeout in milliseconds. Tor circuits take 10–60s. |
| `transports.tor.mtu` | u16 | `1400` | Default MTU. Sends are checked against it. Received frames are accepted up to 65535 bytes whatever the local value, so peers with different values interoperate. At least 256: a smaller value is raised to 256, with a warning at start naming the key, the configured value and the value used |
| `transports.tor.control_addr` | string | `"/run/tor/control"` | Tor control port address: Unix socket path or host:port. Used in `control_port` mode; optional in `directory` mode for monitoring. |
| `transports.tor.control_auth` | string | `"cookie"` | Control port authentication: `"cookie"`, `"cookie:/path/to/cookie"`, or `"password:<secret>"`. Cookie authentication uses Tor's SAFECOOKIE exchange. A password may not contain a line break; such a config is refused at load. |
| `transports.tor.cookie_path` | string | `"/var/run/tor/control.authcookie"` | Path to Tor control cookie file. Used when `control_auth` is `"cookie"`. |
| `transports.tor.max_inbound_connections` | usize | `64` | Maximum inbound connections via onion service. |
| `transports.tor.directory_service.hostname_file` | string | `"/var/lib/tor/fips_onion_service/hostname"` | Path to Tor-managed hostname file containing the `.onion` address. |
| `transports.tor.directory_service.bind_addr` | string | `"127.0.0.1:8443"` | Local bind address for the listener that Tor forwards inbound connections to. Must match `HiddenServicePort` target in `torrc`. |
| `transports.tor.advertise_on_nostr` | bool | `false` | Include this Tor transport in Nostr endpoint adverts. Requires `node.rendezvous.nostr.enabled: true`; setting it while Nostr rendezvous is disabled is a config-load error. `advertised_port` has no effect unless this is `true`. |
| `transports.tor.advertised_port` | u16 | `443` | Public-facing onion port published in Nostr overlay adverts. Must match the virtual port in torrc's `HiddenServicePort <port> 127.0.0.1:<bind_port>` directive — that is the port other peers will use to reach this onion. |
| `transports.tor.role` | string | `"normal"` | This transport's part in a link's paths: `never`, `backup`, `normal` or `preferred`. Read only with `node.path.enabled`. A Tor path is always of kind Internet, and `kind` is refused here. A link made over Tor never gains a path over a clear transport or over Nym, nor a link made over one of those a path over Tor, whatever the role. See [Multipath](#multipath-nodepath). |

**Named instances.** Like other transports, multiple Tor instances can
be configured with named sub-keys for different SOCKS5 proxy endpoints.

**Directory mode** (recommended for production). Tor manages the onion
service via `HiddenServiceDir` in `torrc`. FIPS reads the `.onion`
address from the hostname file and binds a local TCP listener. This
enables Tor's `Sandbox 1` (seccomp-bpf). If `control_addr` is also
set, the transport connects to the control port for daemon monitoring
(non-fatal on failure).

**Control port mode.** Connects to the Tor daemon's control port for
monitoring only (bootstrap status, circuit health, traffic stats).
No inbound connections. Both `control_addr` and `control_auth` are
required.

The control client waits at most 30 s for the control port to accept
the connection, and at most 30 s for each reply. It refuses a reply
line longer than 8 KiB, a reply longer than 64 KiB, and a reply that
is not well-formed. In `control_port` mode any of these fails the Tor
transport at start, so the node starts DEGRADED without it; in
`directory` mode it only disables monitoring. Once the transport is
up, a monitoring query that fails this way clears the cached Tor
status, and the next monitoring round reconnects and authenticates
again before querying.

With cookie authentication the client never sends the cookie. It runs
Tor's SAFECOOKIE exchange: it sends a random nonce, the control port
must answer with a hash that proves it holds the cookie, and only then
does the client send its own hash. A port that refuses the exchange or
answers with the wrong hash fails authentication; there is no fallback
to sending the cookie itself. This keeps the cookie from a process
standing in for Tor on the control address and from anyone passively
watching a TCP control connection. It does not protect a TCP control
connection that crosses a network from an active on-path attacker,
who can relay the exchange to the real Tor and then use the
authenticated session, which stays unencrypted: the Tor control
protocol has no encryption. Prefer the Unix socket, or a loopback TCP
address.

Password authentication sends the password in clear. When
`control_addr` is a TCP address that is not loopback, the daemon logs
a warning at start that the password crosses the network in clear.

### UDP + Tor Bridge Example

A node bridging clearnet (UDP) and anonymous (Tor) portions of the mesh:

```yaml
node:
  identity:
    persistent: true

tun:
  enabled: true

transports:
  udp:
    bind_addr: "0.0.0.0:2121"
    mtu: 1472
  tor:
    socks5_addr: "127.0.0.1:9050"

peers:
  - npub: "npub1abc..."
    alias: "clearnet-peer"
    addresses:
      - transport: udp
        addr: "203.0.113.5:2121"
  - npub: "npub1def..."
    alias: "anonymous-peer"
    addresses:
      - transport: tor
        addr: "abc123...xyz.onion:2121"
```

### Tor Directory Mode Example

A node accepting inbound connections via Tor-managed onion service
(recommended for production — enables Sandbox 1):

```yaml
node:
  identity:
    persistent: true

tun:
  enabled: true

transports:
  tor:
    mode: "directory"
    socks5_addr: "127.0.0.1:9050"
    control_addr: "/run/tor/control"    # optional, for monitoring
    control_auth: "cookie"
    directory_service:
      hostname_file: "/var/lib/tor/fips/hostname"
      bind_addr: "127.0.0.1:8444"

peers:
  - npub: "npub1abc..."
    alias: "tor-peer"
    addresses:
      - transport: tor
        addr: "abcdef...xyz.onion:8443"
```

Requires a corresponding `torrc`:

```text
HiddenServiceDir /var/lib/tor/fips
HiddenServicePort 8443 127.0.0.1:8444
```

### Nym (`transports.nym.*`)

Nym transport routes FIPS traffic through the Nym mixnet for
metadata-resistant anonymity. Outbound-only: connections are made
through a `nym-socks5-client` SOCKS5 proxy that must be running
separately (e.g. as a service running alongside the fips daemon or as a
container). There is no inbound listener — a Nym-only node initiates
outbound links but is not reachable for unsolicited inbound handshakes.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `transports.nym.socks5_addr` | string | `"127.0.0.1:1080"` | `nym-socks5-client` SOCKS5 proxy address (host:port) |
| `transports.nym.connect_timeout_ms` | u64 | `300000` | Outbound connect timeout in milliseconds. Mixnet SOCKS5 connections traverse 3 mix nodes with timing obfuscation and can take several minutes, so this is generous (300s). |
| `transports.nym.mtu` | u16 | `1400` | Default MTU. Sends are checked against it. Received frames are accepted up to 65535 bytes whatever the local value, so peers with different values interoperate. At least 256: a smaller value is raised to 256, with a warning at start naming the key, the configured value and the value used |
| `transports.nym.startup_timeout_secs` | u64 | `120` | Seconds to wait for `nym-socks5-client` to become ready at startup before giving up |
| `transports.nym.role` | string | `"normal"` | This transport's part in a link's paths: `never`, `backup`, `normal` or `preferred`. Read only with `node.path.enabled`. A Nym path is always of kind Internet, and `kind` is refused here. A link made over Nym never gains a path over a clear transport or over Tor, nor a link made over one of those a path over Nym, whatever the role. See [Multipath](#multipath-nodepath). |

**Named instances.** Like other transports, multiple Nym instances can
be configured with named sub-keys for different SOCKS5 proxy endpoints.

### BLE (`transports.ble.*`)

Bluetooth Low Energy transport using L2CAP Connection-Oriented Channels.
Compiled on glibc Linux, Android and macOS. At build time, `build.rs` sets
`bluer_available` from the target triple (Linux and not musl) and sets
`ble_available` for that, Android or macOS; the BLE runtime is gated behind
`#[cfg(ble_available)]`, with `bluer_available` gating only the BlueZ
backend inside it. There is no Cargo feature flag to toggle. On musl
Linux or any other platform, BLE config still parses but the transport
runtime is absent and config entries become no-ops. On glibc Linux the
transport communicates with BlueZ via D-Bus through the `bluer` crate;
on Android the radio is supplied by the embedding application. On macOS
it uses CoreBluetooth: `adapter` is ignored, more than one `ble` instance
is a config error, and the packaged daemon, which macOS does not let use
Bluetooth, gets the radio from the `fips-ble-agent` LaunchAgent running in
a logged-in session of a `fips` group member (see the BLE section of
[the transport layer design](../design/fips-transport-layer.md)). Linux
and Android cannot dial a Mac, so a Mac needs `auto_connect: true` to
peer with them: the link forms only from the Mac's own dial. A Mac can
dial only scan-discovered peers, so a BLE peer address naming any
adapter but `ble0` is a config error on macOS.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `transports.ble.adapter` | string | `"hci0"` | HCI adapter name |
| `transports.ble.psm` | u16 | `0x0085` (133) | L2CAP Protocol/Service Multiplexer. Keep it within `0x0080` to `0x00FF`: a peer ignores an advertised PSM outside that range and dials its own configured one, so a node listening outside it is reached only by nodes configured with the same number. Linux neither listens on nor dials a number above `0x00FF` |
| `transports.ble.mtu` | u16 | `2048` | Default MTU. Actual MTU is negotiated per-link during L2CAP connection setup. At least 256: a smaller value is raised to 256, with a warning at start naming the key, the configured value and the value used |
| `transports.ble.max_connections` | usize | `7` | Maximum concurrent BLE connections |
| `transports.ble.connect_timeout_ms` | u64 | `10000` | Outbound connect timeout in milliseconds; also how long a new link is protected from eviction (never less than 10 s) |
| `transports.ble.advertise` | bool | `true` | Broadcast BLE beacon advertisements for peer discovery. Has no effect with `accept_connections: false`: there is then no listener to advertise |
| `transports.ble.scan` | bool | `true` | Listen for BLE beacon advertisements from other nodes |
| `transports.ble.auto_connect` | bool | `false` | Automatically connect to discovered peers |
| `transports.ble.accept_connections` | bool | `true` | Accept incoming L2CAP connections. With `false` no L2CAP listener is opened and nothing is advertised, so every inbound connection is refused before any crypto, a held peer's redial included, and the peering then waits for this node's own redial or for link-dead. |
| `transports.ble.probe_cooldown_secs` | u64 | `30` | Cooldown before re-probing the same BLE address |
| `transports.ble.role` | string | `"normal"` | This transport's part in a link's paths: `never`, `backup`, `normal` or `preferred`. Read only with `node.path.enabled`. A BLE path is always local, and `kind` is refused here. See [Multipath](#multipath-nodepath). |

**Address format.** BLE peer addresses use the form
`"adapter/device_address"` — for example, `"hci0/AA:BB:CC:DD:EE:FF"`.
The adapter chooses the `ble` transport running on it, by the adapter's
own name: an instance configured with `adapter: default` runs under the
name of the adapter BlueZ picked. A node with one BLE instance uses it
whatever adapter the address names. With several, an address naming an
adapter none of them runs on, or one that failed to start, is not dialled.
On Linux the dial leaves from the adapter the chosen instance runs on. The
device address may be written in either letter case.

**Advertising and scanning.** When `advertise` and `accept_connections`
are enabled, the transport advertises the FIPS service UUID continuously so
that nearby nodes can discover and connect via L2CAP, plus the L2CAP PSM
its listener actually bound, as a service-data structure (see
`crates/fips/src/transport/ble/psm.rs` for the wire layout and why
platforms with OS-assigned PSMs need it). The
advertisement carries no device name — alongside the PSM a name no longer
fits the 31-byte legacy PDU, so the node shows up in generic Bluetooth
scanners as an unnamed device with the FIPS UUID. When `scan` is enabled,
the transport continuously scans for other FIPS nodes' advertisements and
learns each peer's advertised PSM; a peer that advertises none, or one
outside `0x0080` to `0x00FF`, is dialled at the configured `psm`. Discovered
peers are probed immediately (L2CAP connect + pubkey exchange) with a
cooldown (`probe_cooldown_secs`) to prevent rapid re-probing of the same
address. A node whose FIPS session already uses a link keeps that link,
and a newcomer claiming the same node is declined. Before a link
verifies, if two nodes dial each other at the same time and both links
complete within 10 s of each other, both keep the link the node with
the smaller NodeAddr dialled; those 10 s are fixed, so that both nodes
judge the race alike, and no setting changes them. A newcomer at the
address of an older unverified link is declined; any other newcomer is
admitted beside the unverified link.

**Link MTU.** A connection on which the peer takes fewer than 256 bytes at
a time, the least any FIPS link must carry, is closed before anything is
sent on it, whichever side opened it. One whose radio reports no MTU is
kept. A Linux peer running v0.6.0 or earlier with `mtu` set below 256 no
longer links for this reason.

**Connection pool.** The `max_connections` parameter limits the number of
concurrent BLE connections. A link counts as a node's once that node's FIPS
session uses it; until then it is unverified, whatever key the remote
claimed when it connected. A verified link is never evicted. When the pool
is full, a new link evicts an unverified link that has had
`connect_timeout_ms` (never less than 10 s) to complete its handshake,
preferring a node's duplicate links and then the oldest; when no link may
be evicted, the new link is refused.

An unverified link on which no handshake has completed is closed once
`node.rate_limit.handshake_timeout_secs` has passed since it was admitted,
or since the node last held a handshake or link on it. A link on which a
handshake once completed leaves only by eviction or link loss, and the pool
evicts only when it is full. Set `max_connections` no higher than the number
of connections the Bluetooth adapter can hold, less any the host keeps for
other devices: if the adapter runs out of connections first, links still
waiting on a handshake can hold the rest until they time out, and no
eviction makes room.

### BLE Example

A node using BLE for local mesh discovery alongside UDP for internet peers:

```yaml
node:
  identity:
    persistent: true

tun:
  enabled: true

transports:
  udp:
    bind_addr: "0.0.0.0:2121"
  ble:
    adapter: "hci0"
    advertise: true
    scan: true
    auto_connect: true
    accept_connections: true

peers:
  - npub: "npub1abc..."
    alias: "internet-peer"
    addresses:
      - transport: udp
        addr: "203.0.113.5:2121"
    connect_policy: auto_connect
```

BLE peers on the local radio range are discovered automatically via
beacons — no static peer entries needed. Internet peers still require
explicit configuration.

## Peers (`peers[]`)

Static peer list. Each entry defines a peer to connect to.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `peers[].npub` | string | *(required)* | Peer's Nostr public key (npub-encoded) |
| `peers[].alias` | string | *(none)* | Human-readable name for logging |
| `peers[].addresses` | list | `[]` | Transport addresses for the peer. May be left empty (or omitted) when `via_nostr: true`, in which case the daemon resolves endpoints from the peer's Nostr advert at dial time. |
| `peers[].addresses[].transport` | string | *(required)* | Transport type: `udp`, `tcp`, `ethernet`, `tor`, `nym`, or `ble`. A `udp` entry may be qualified with a named instance as `udp/<instance>` (see below). |
| `peers[].addresses[].addr` | string | *(required)* | Transport address. UDP/TCP: `"host:port"` (IP or DNS hostname). Ethernet: `"interface/mac"` (e.g., `"eth0/aa:bb:cc:dd:ee:ff"`). BLE: `"adapter/device_address"` (e.g., `"hci0/AA:BB:CC:DD:EE:FF"`), where the adapter chooses among several `ble` instances. Tor: `".onion:port"` or `"host:port"` |
| `peers[].addresses[].priority` | u8 | `100` | Address priority (lower = preferred) |
| `peers[].connect_policy` | string | `"auto_connect"` | Connection policy: `auto_connect`, `on_demand`, or `manual`. Note: `on_demand` and `manual` are reserved for future use; the only policy currently honored at runtime is `auto_connect`. |
| `peers[].auto_reconnect` | bool | `true` | Retry this peer without limit (exponential backoff), both before its first connection and after MMP link-dead removal. With `node.retry.max_retries: 0` a failed dial schedules no retry, but a link-dead removal is still followed by redials, without backoff, until the peer connects. When `false`, a peer that never connects is given up after `node.retry.max_retries` retry rounds, and a peer removed as link-dead is not redialed |
| `peers[].via_nostr` | bool | `false` | Append Nostr advert-derived endpoints after static addresses for this peer |

**Named UDP instances.** Where several UDP transports are configured
under named sub-keys, a peer address can name the one it belongs to by
writing the transport field as `udp/<instance>`, for example
`udp/aware`. A bare `udp` matches any instance. The qualifier resolves
only for `udp`: writing it on any other transport type, or naming a UDP
instance that is not configured, fails config load with a validation
error rather than falling back to another instance.

## Gateway (`gateway.*`)

The `gateway.*` block configures the optional `fips-gateway`
service, which lets unmodified LAN hosts reach mesh destinations
through DNS proxy + virtual-IP NAT (and, optionally, exposes
LAN-side services back into the mesh through inbound port forwards).
The gateway is a separate service from the FIPS daemon but reads the
same `fips.yaml` file. The block is read only when `fips-gateway` is
running; the `fips` daemon ignores it. Linux only — the field is
gated behind `#[cfg(target_os = "linux")]`. For setup, see
[../how-to/deploy-gateway.md](../how-to/deploy-gateway.md); for the
end-to-end design, see
[../design/fips-gateway.md](../design/fips-gateway.md).

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `gateway.enabled` | bool | `false` | Enable the gateway. Must be `true` for `fips-gateway` to start. `True` and `TRUE` read as `true`; `yes`, `on`, `1` and a quoted `"true"` are refused, as for `gateway.global_prefix`, and the OpenWrt init script reads them as off. |
| `gateway.pool` | string | *(required)* | Virtual IPv6 pool CIDR (e.g., `"fd01::/112"`). Must not overlap any address space already in use on the LAN. The gateway routes the whole prefix to itself, so a name whose mesh address (in `fd00::/8`) lies inside it cannot be reached and gets `SERVFAIL`; a `/112` makes that vanishingly unlikely. The `/112` size yields 65 535 usable virtual IPs (address 0 in the pool is skipped), the most the pool uses whatever the CIDR width. The gateway holds at most 1000 live mappings at once and admits new names at up to 10 per second after a burst of 50; at 1000 live mappings, a new name replaces the oldest mapping that has never carried traffic, and gets `SERVFAIL` only when every mapping has carried traffic; a new name beyond the rate limit gets `SERVFAIL`. A pool smaller than `1000 + 10 x (TTL + grace)` addresses (2,200 at the defaults) can be exhausted by one LAN host naming new names; the gateway warns at start when the pool is below this. |
| `gateway.lan_interface` | string | *(required)* | LAN-facing network interface name (e.g., `"enp3s0"`). Only traffic arriving on this interface, and the gateway host's own, is translated onto the mesh; traffic to the pool from other interfaces is dropped, traffic to a pool address with no mapping is rejected, and traffic into `fips0` from other interfaces is dropped unless it is a reply. Also used for proxy-NDP entry installation so LAN clients can resolve the link-layer address of allocated virtual IPs. A VLAN device on a bridge does not serve clients whose traffic enters the bridge untagged when `br_netfilter` is loaded with `net.bridge.bridge-nf-call-ip6tables` 1, its default, or with the bridge's `nf_call_ip6tables` on (see the design document's LAN trust boundary). |
| `gateway.global_prefix` | bool | `false` | OpenWrt only: the `fips-gateway` init script reads it, and the gateway binary does not act on it. The script reads it as the daemon does: `true`, `True` and `TRUE` turn it on, a trailing comment is ignored, and `yes`, `on`, `1` or a quoted `"true"`, which the daemon refuses, leave it off. `true` gives the LAN the unrouted global-scope address `2001:2:f1b5::1/64`, so that Android and Chrome clients send AAAA queries on a router with no upstream IPv6. Leave it off on a router with upstream IPv6: LAN clients pick the address as the source for many global destinations and those connections fail. A start with it off deletes that address and waits 15 seconds for `odhcpd` to advertise it as withdrawn; on an upgrade from v0.5.0 to v0.5.2 the old package deletes it. A client that still holds an address in `2001:2:f1b5::/64`, by a DHCPv6 lease or because it missed the withdrawal, would hang on connections from it, so the start that deletes the address, and the first start after an upgrade from v0.5.x, add two routes for the prefix (`network.fips_old_prefix` and `network.fips_old_prefix_src`) with which they fail at once instead. The routes are removed at the first start seven days later, when the key is turned on, and when the gateway is turned off. The key does not change the LAN's `ra_default`, which the script sets to 2 while the gateway runs either way: the advertised default route is how LAN clients reach the pool with no upstream IPv6, at the cost that their connections to global IPv6 addresses there fail at once with an unreachable error from the router. See `packaging/openwrt-ipk/README.md`. |
| `gateway.pool_grace_period` | u64 | `60` | Seconds a virtual-IP allocation is retained after its last referencing session ends, before the address is returned to the free pool. Larger values reduce churn for short-lived flows; smaller values reclaim addresses faster. |

The `gateway.conntrack` section (`tcp_established`, `udp_timeout`,
`udp_assured`, `icmp_timeout`) was removed in v0.6.0. It never had an effect:
the gateway sets no conntrack timeout, so the host's own timeouts (the
`net.netfilter.nf_conntrack_*_timeout*` sysctls) govern its NAT sessions. A
config that still sets it loads, the section is ignored, and the gateway logs
a warning naming each key set. To change a timeout, set the host's sysctl; it
applies to every connection the host tracks, not only the gateway's.

### Gateway DNS (`gateway.dns.*`)

Settings for the gateway's DNS listener and its upstream link to the
FIPS daemon's `.fips` resolver. The gateway proxies `.fips` queries to
the daemon's resolver, which returns mesh addresses; the gateway then
allocates a virtual IP from the pool and rewrites the response.
Non-`.fips` queries are answered with `REFUSED`.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `gateway.dns.listen` | string | `"[::1]:5365"` | DNS listen address. The default binds IPv6 loopback on an unprivileged port, not 5353, the mDNS port, matching the canonical deployment where another resolver on the host (dnsmasq, systemd-resolved, BIND) holds port 53 and forwards `.fips` queries to the gateway over loopback. Bind on the LAN-side IP (e.g., `"192.168.1.1:53"`) or wildcard (`"[::]:53"`) only on hosts with no other resolver on 53 and where LAN clients query the gateway directly. Queries that arrive on `fips0` are not answered, whatever the bind, including those a local resolver forwards to the gateway's `fips0` address. See [../how-to/troubleshoot-gateway.md](../how-to/troubleshoot-gateway.md). |
| `gateway.dns.upstream` | string | `"[::1]:5354"` | Upstream FIPS daemon resolver. **Must match the daemon's `dns.bind_addr` and `dns.port`.** Defaults match the daemon defaults (`::1:5354`). A v4 upstream (`"127.0.0.1:5354"`) cannot reach a daemon bound on `[::1]:5354` — Linux IPv6 sockets bound to explicit `::1` do not accept v4-mapped traffic. If you change the daemon's `dns.bind_addr`, update this field accordingly. |
| `gateway.dns.ttl` | u32 | `60` | TTL in seconds on AAAA responses returned to LAN clients. Smaller values let the gateway recycle pool addresses faster; larger values reduce LAN-side query traffic. A name that has never carried traffic is answered with at most the time left until TTL after its creation, and lives TTL plus `pool_grace_period` from creation however often it is queried; a name that has carried traffic is answered with the full TTL and refreshed by each query. Values above 2147483647 are treated as 2147483647. |

### Inbound Port Forwards (`gateway.port_forwards[]`)

Optional list of inbound port-forward rules. Each rule maps a TCP or
UDP port on the gateway's `fips0` mesh-side address to a `host:port`
on the LAN. Mesh peers connect to the gateway's mesh address on the
listen port; the kernel rewrites the destination to the LAN target
(DNAT) and forwards the packets, and the gateway's LAN-side masquerade
makes them arrive from the gateway's LAN address. The mesh firewall baseline
does not filter these connections; see the gateway how-to for a rule
that does. This is the inverse of the outbound mode:
the LAN service is exposed to the mesh, not the other way around. See
[../how-to/deploy-gateway.md](../how-to/deploy-gateway.md) for the
operator recipe.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `gateway.port_forwards[].listen_port` | u16 | *(required)* | Port on `fips0` that mesh peers connect to. Must be non-zero. The `(listen_port, proto)` pair must be unique across the list. |
| `gateway.port_forwards[].proto` | string | *(required)* | Transport protocol: `tcp` or `udp`. |
| `gateway.port_forwards[].target` | string | *(required)* | LAN destination as IPv6 `[addr]:port` (e.g., `"[fd12:3456::10]:80"`). IPv4 targets are rejected at config-load time. The gateway must route the target out of a LAN interface, not `fips0`: traffic from the mesh forwarded back into the mesh is dropped, so a mesh address never works as a target. A ULA target such as the example is inside `fd00::/8`, which the daemon routes to `fips0`, so it works only with a more specific route to it on the LAN. The gateway looks up each target's route at start and warns, naming the forward, when it leaves by `fips0`. |

### Gateway Example

A typical gateway with both outbound (LAN-to-mesh) and inbound
(mesh-to-LAN) modes enabled:

```yaml
gateway:
  enabled: true
  pool: "fd01::/112"
  lan_interface: "enp3s0"
  dns:
    listen: "[::1]:5365"
    upstream: "[::1]:5354"
    ttl: 60
  pool_grace_period: 60
  port_forwards:
    - listen_port: 8080
      proto: tcp
      target: "[fd12:3456::10]:80"
    - listen_port: 5353
      proto: udp
      target: "[fd12:3456::10]:53"
```

## Minimal Example

A typical node configuration enabling TUN, DNS, and a single peer. Its key
is in `fips.key` beside the config:

```yaml
node:
  identity:
    persistent: true

tun:
  enabled: true
  name: fips0
  mtu: 1280

dns:
  enabled: true
  bind_addr: "127.0.0.1"
  port: 53

transports:
  udp:
    bind_addr: "0.0.0.0:2121"
    mtu: 1472

peers:
  - npub: "npub1tdwa4vjrjl33pcjdpf2t4p027nl86xrx24g4d3avg4vwvayr3g8qhd84le"
    alias: "node-b"
    addresses:
      - transport: udp
        addr: "172.20.0.11:2121"
    connect_policy: auto_connect
```

### Mixed UDP + Ethernet Example

A node bridging internet peers (UDP) and a local Ethernet segment with
neighbor beacons:

```yaml
node:
  identity:
    persistent: true

tun:
  enabled: true

transports:
  udp:
    bind_addr: "0.0.0.0:2121"
    mtu: 1472
  ethernet:
    interface: "eth0"
    listen: true
    announce: true
    auto_connect: true
    accept_connections: true

peers:
  - npub: "npub1tdwa4vjrjl33pcjdpf2t4p027nl86xrx24g4d3avg4vwvayr3g8qhd84le"
    alias: "internet-peer"
    addresses:
      - transport: udp
        addr: "203.0.113.5:2121"
    connect_policy: auto_connect
```

Ethernet peers on the local segment are discovered automatically via
beacons — no static peer entries needed. Internet peers still require
explicit configuration.

All `node.*` parameters use their defaults. To override specific values, add
only the relevant sections:

```yaml
node:
  identity:
    persistent: true
  limits:
    max_peers: 64
  retry:
    max_retries: 10
    max_backoff_secs: 600
  cache:
    coord_size: 100000
```

## Deprecated Keys

Every key below still loads. Nothing has been removed, so a config file
written against v0.4.x keeps working after an upgrade. The old spellings
are scheduled for removal at the next wire-protocol cutover, so migrate
when convenient rather than urgently.

### `node.discovery.*` split into `node.lookup.*` and `node.rendezvous.*`

The single `node.discovery` table mixed two unrelated jobs: resolving
coordinates for a mesh address already known (lookup), and finding peers
to connect to in the first place (rendezvous). It is now two tables.

| Deprecated key | Replacement |
|----------------|-------------|
| `node.discovery.ttl` | `node.lookup.ttl` |
| `node.discovery.attempt_timeouts_secs` | `node.lookup.attempt_timeouts_secs` |
| `node.discovery.recent_expiry_secs` | `node.lookup.recent_expiry_secs` |
| `node.discovery.backoff_base_secs` | `node.lookup.backoff_base_secs` |
| `node.discovery.backoff_max_secs` | `node.lookup.backoff_max_secs` |
| `node.discovery.forward_min_interval_secs` | `node.lookup.forward_min_interval_secs` |
| `node.discovery.nostr.*` (whole sub-table) | `node.rendezvous.nostr.*` |
| `node.discovery.lan.*` (whole sub-table) | `node.rendezvous.lan.*` |

Behaviour of a deployed `node.discovery:` block: each config file is
folded as it is parsed, before the cross-file merge, and a single warning
is logged on the `fips::config` target naming the move. Only the keys
actually present in the old block are applied; the rest keep their
defaults. The compat block is never written back out, so anything that
re-serializes the configuration emits the new spelling only.

**Mixing the two spellings inside one file is not a merge.** The fold
runs after that file is parsed, so a value under `node.discovery`
overwrites whatever the corresponding `node.lookup` or `node.rendezvous`
key held in the same file. Use one spelling per file.

### `transports.ethernet.discovery` renamed to `transports.ethernet.listen`

| Deprecated key | Replacement |
|----------------|-------------|
| `transports.ethernet.discovery` | `transports.ethernet.listen` |

This one is a plain alias rather than a compat fold, so both spellings
parse into the same field and no warning is logged. The name changed
because the key never controlled discovery in the `node.discovery`
sense: it decides whether the interface listens for neighbour beacons.

## Complete Reference

The full YAML structure with all defaults:

```yaml
node:
  identity:
    persistent: false                # true = load/save fips.key; false = ephemeral each start
  leaf_only: false
  base_rtt_ms: 100
  heartbeat_interval_secs: 10
  link_dead_timeout_secs: 30
  # drain_timeout_secs: 2            # bounded Draining phase; absent = 2s
  log_level: "info"                  # trace, debug, info, warn or error
  # log_file: "/var/log/fips/fips.log"  # unset = log to stdout
  # log_max_size_mb: 10              # roll an owned log file at this size
  # log_max_files: 4                 # rolled files kept, 1 to 100
  limits:
    max_connections: 256
    max_peers: 128
    max_links: 256
    max_pending_inbound: 1000
  rate_limit:
    handshake_burst: 100
    handshake_rate: 10.0
    handshake_timeout_secs: 30
    handshake_resend_interval_ms: 1000
    handshake_resend_backoff: 2.0
    handshake_max_resends: 5
    session_setup_burst: 64
    session_setup_rate: 16.0
  retry:
    max_retries: 5
    base_interval_secs: 5
    max_backoff_secs: 300
  netmon:
    enabled: true
    poll_interval_secs: 5
    debounce_ms: 250
  cache:
    coord_size: 50000
    coord_ttl_secs: 300
    identity_size: 10000
  lookup:
    ttl: 64
    attempt_timeouts_secs: [3, 3, 3, 6]
    recent_expiry_secs: 10
    backoff_base_secs: 0
    backoff_max_secs: 0
    forward_min_interval_secs: 2
  rendezvous:
    # nostr:                           # uncomment to enable Nostr rendezvous
    #   enabled: true                  # opt-in, default false
    #   policy: configured_only        # disabled | configured_only | open
    # lan:                             # uncomment to enable mDNS LAN rendezvous
    #   enabled: true                  # opt-in, default false
    #   scope: "my-mesh"               # optional per-network scope filter
  tree:
    announce_min_interval_ms: 500
    parent_hysteresis: 0.2              # cost improvement fraction for parent switch
    hold_down_secs: 30                  # suppress re-evaluation after switch
    reeval_interval_secs: 60            # periodic cost-based re-evaluation (0 = disabled)
    flap_threshold: 4                    # parent switches before dampening
    flap_window_secs: 60                 # fixed window for flap detection
    flap_dampening_secs: 120             # extended hold-down on flap
  bloom:
    update_debounce_ms: 500
    max_inbound_fpr: 0.20            # antipoison cap on inbound FilterAnnounce FPR
    child_echo_threshold: 0.8        # reject a tree child's filter that returns ours (1.0 = off)
  session:
    default_ttl: 64
    pending_packets_per_dest: 16
    pending_max_destinations: 256
    idle_timeout_secs: 90
    coords_warmup_packets: 5
    coords_response_interval_ms: 2000
  mmp:
    mode: full                       # full | lightweight | minimal
    log_interval_secs: 30
    owd_window_size: 32
  session_mmp:
    mode: full                       # full | lightweight | minimal
    log_interval_secs: 30
    owd_window_size: 32
  ecn:
    enabled: true                    # ECN congestion signaling (CE flag relay)
    loss_threshold: 0.05             # MMP loss rate threshold for CE marking (5%)
    etx_threshold: 3.0               # MMP ETX threshold for CE marking
  rekey:
    after_secs: 120                  # rekey interval (seconds)
    after_messages: 65536            # rekey after N messages sent
  path:
    enabled: true                    # multipath: keep and move between proven paths
    min_samples: 2                   # round trips before a move on its score
    mix_kinds: true                  # allow local beside Internet paths in one link
    switch:
      margin: 1.3                    # factor another path must beat the active by
      dwell_secs: 2                  # how long it must stay better
    probe:
      active_ms: 200                 # interval of either end's selected path
      standby_ms: 1000               # probe interval of a standby path
  control:
    enabled: true
    socket_path: null                # null = auto (platform runtime dir → XDG → /tmp)
  # native_api:                      # uncomment to enable the experimental native datagram API
  #   enabled: true                  # opt-in, default false; not on Windows
  #   socket_path: /run/fips/api.sock  # omit the key for the resolution above
  #   pending_per_flow: 16           # datagrams held for one flow; 1..=64
  #   backlog: 16                    # flows announced on one listener, awaiting its task; at least 1
  #   max_flows: 256                 # flows and listeners held at once
  #   debug_commands: false          # inject/stats/arrive; test harness only
  #   grants:                        # ports 256-1023, keys, learn; see Grants
  #     - uid: 990                   # or gid; exactly one
  #       ports: [257]
  buffers:
    packet_channel: 1024
    tun_channel: 1024
    dns_channel: 64
    host_channel: 4096               # packets queued toward the host; at least 1

tun:
  enabled: false
  name: "fips0"
  mtu: 1280

dns:
  enabled: true
  bind_addr: "::1"
  port: 5354
  ttl: 300

transports:
  udp:
    bind_addr: "0.0.0.0:2121"
    mtu: 1357
    recv_buf_size: 2097152           # 2 MB (kernel doubles to 4 MB actual)
    send_buf_size: 2097152           # 2 MB
  # ethernet:                        # uncomment to enable (requires CAP_NET_RAW)
  #   interface: "eth0"              # required: network interface name
  #   ethertype: 0x2121              # default EtherType
  #   mtu: null                      # null = interface MTU - 3 (typically 1497)
  #   recv_buf_size: 2097152         # 2 MB
  #   send_buf_size: 2097152         # 2 MB
  #   listen: true                   # listen for beacons
  #   announce: false                # broadcast beacons
  #   auto_connect: false            # connect to discovered peers
  #   accept_connections: false      # accept inbound handshakes
  #   beacon_interval_secs: 30       # beacon interval (min 10)
  # tcp:                             # uncomment to enable TCP transport
  #   bind_addr: "0.0.0.0:8443"     # listen address (omit for outbound-only)
  #   mtu: 1400                      # default MTU
  #   connect_timeout_ms: 5000       # outbound connect timeout
  #   nodelay: true                  # TCP_NODELAY
  #   keepalive_secs: 30             # keepalive interval (0 = disabled)
  #   recv_buf_size: 2097152         # 2 MB
  #   send_buf_size: 2097152         # 2 MB
  #   max_inbound_connections: 256   # resource protection limit
  #   max_inbound_per_source: 8      # per IPv4 address or IPv6 /64
  # tor:                             # uncomment to enable Tor transport
  #   mode: "socks5"                 # "socks5", "control_port", or "directory"
  #   socks5_addr: "127.0.0.1:9050" # SOCKS5 proxy address
  #   connect_timeout_ms: 120000    # connect timeout (120s for Tor circuits)
  #   mtu: 1400                     # default MTU
  #   # monitoring (control_port mode, or optional in directory mode):
  #   # control_addr: "/run/tor/control"   # Unix socket or host:port
  #   # control_auth: "cookie"             # "cookie" or "password:<secret>"
  #   # cookie_path: "/var/run/tor/control.authcookie"
  #   # directory mode (inbound via Tor-managed onion service):
  #   # directory_service:
  #   #   hostname_file: "/var/lib/tor/fips_onion_service/hostname"
  #   #   bind_addr: "127.0.0.1:8443"
  #   # max_inbound_connections: 64
  #   # advertise_on_nostr: false      # publish this onion in Nostr adverts
  #   #                                # (requires node.rendezvous.nostr.enabled)
  #   # advertised_port: 443           # public-facing onion port for Nostr adverts
  # nym:                              # uncomment to enable Nym mixnet transport (outbound-only)
  #   socks5_addr: "127.0.0.1:1080" # nym-socks5-client SOCKS5 proxy address
  #   connect_timeout_ms: 300000    # connect timeout (300s for mixnet)
  #   mtu: 1400                     # default MTU
  #   startup_timeout_secs: 120     # wait for nym-socks5-client to be ready
  # ble:                              # uncomment to enable BLE transport (Linux only, requires BlueZ)
  #   adapter: "hci0"                 # HCI adapter name
  #   psm: 0x0085                     # L2CAP PSM (133)
  #   mtu: 2048                       # default MTU (negotiated per-link)
  #   max_connections: 7              # max concurrent BLE connections
  #   connect_timeout_ms: 10000       # outbound connect timeout
  #   advertise: true                 # broadcast BLE beacons
  #   scan: true                      # listen for BLE beacons
  #   auto_connect: false             # connect to discovered peers
  #   accept_connections: true         # accept incoming L2CAP connections
  #   probe_cooldown_secs: 30         # cooldown before re-probing same address

peers:                               # static peer list
  # - npub: "npub1..."
  #   alias: "node-b"
  #   addresses:
  #     - transport: udp
  #       addr: "10.0.0.2:2121"
  #       priority: 100
  #   connect_policy: auto_connect
  #   auto_reconnect: true           # retry without limit; false: give up after max_retries
```
