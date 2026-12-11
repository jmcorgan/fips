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
priority files override those from lower priority files. This allows a system
administrator to set site-wide defaults in the priority 1 path above,
`/usr/local/etc/fips/fips.yaml` on macOS and FreeBSD,
`C:\ProgramData\fips\fips.yaml` on Windows and
`/etc/fips/fips.yaml` on other Unix systems, while individual
deployments override specific values in `./fips.yaml`.

On macOS and FreeBSD both directories are probed: `/etc/fips` first,
then `/usr/local/etc/fips`, so the packaged file wins over a leftover
`/etc/fips` copy from an earlier install. Windows likewise probes
`\etc\fips` on the current drive, then `C:\ProgramData\fips`, which is
the only directory the Windows service reads. The `\etc\fips` probe is
deprecated: any local user can create that file, so the daemon warns when
it loads a config from there, and from v0.6.0 the search no longer looks
there. Move the settings you need into `C:\ProgramData\fips\fips.yaml`.

On Unix, a daemon or gateway running as root without `-c` still reads
priorities 2 to 4: root's user config, `~/.fips.yaml` and `./fips.yaml`
in whatever directory it was started from. Another account may be able to
write those files, so it logs a warning naming each one it read. The
warning is logged at ERROR, so `node.log_level` set in one of those files
cannot hide it. The packaged services pass `-c` and are not affected. To
start a root node by hand, pass `-c` with the config file to use.

### CLI Option

```text
fips -c /path/to/config.yaml
```

When `-c` is specified, only that file is loaded (search paths are skipped).

### Empty Configuration

`fips` refuses to start when the configuration it loaded configures nothing:
no `node.identity.nsec`, `node.identity.persistent` off, no `transports`, no
`peers` and no `gateway` section. With `-c` the check applies to that file;
without it, to the files found on the search path merged together. Such a
config is almost always one emptied or truncated by accident, and starting on
it would run an ephemeral node with nothing to talk over, moving an existing
`fips.key` aside to `fips.key.unused` on the way. The check covers a file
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
| `node.control.enabled` | bool | `true` | Enable the control socket |
| `node.control.socket_path` | string | *(auto)* | **Unix:** Socket file path. Resolution is shared by daemon and clients. A process running as root always uses `/run/fips/control.sock`, or `/var/run/fips/control.sock` on macOS/FreeBSD when `/run/fips` is absent, creating the directory at bind, and never the XDG or `/tmp` fallbacks. Any other process uses `/run/fips/control.sock` when `/run/fips` exists; then `/var/run/fips/control.sock` on macOS/FreeBSD when its private directory exists; then `$XDG_RUNTIME_DIR/fips/control.sock`; finally `/tmp/fips-control.sock`. A privileged macOS daemon selects `/var/run/fips/control.sock` even when the private directory must be created after boot. **Windows:** TCP port number (default: `21210`); the control socket listens on `127.0.0.1` at this port. |

The control socket provides access to node state and runtime management
via the `fipsctl` command-line tool. In addition to read-only status
queries, `fipsctl connect` and `fipsctl disconnect` enable runtime peer
management. See the [`fipsctl` reference](cli-fipsctl.md) for the
command list.

On Unix, the control socket is a Unix domain socket with filesystem
permissions (mode 0770, group `fips`). On Windows, it is a TCP listener
on localhost. TCP does not provide filesystem-level ACLs, so any local
user can connect to the control port.

> **Security note (Windows):** The TCP control socket on Windows is a
> known limitation. Any process running on the local machine can connect
> to the control port and issue commands, including `disconnect`,
> `connect`, and `inject-config`. This is acceptable for single-user
> workstations but may be inappropriate for shared machines. Future
> improvements may include named pipe support (with Windows ACLs) or an
> authentication token mechanism. On shared Windows systems, consider
> using firewall rules to restrict access to the control port.

All tunable protocol parameters live under `node.*`, organized as sysctl-style
dotted paths. The top-level sections (`tun`, `dns`, `transports`, `peers`)
handle infrastructure concerns only.

## Node Parameters (`node.*`)

### Identity (`node.identity.*`)

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.identity.nsec` | string | *(none)* | Secret key in nsec (bech32) or hex format. If omitted, behavior depends on `persistent`. |
| `node.identity.persistent` | bool | `false` | Persist identity across restarts via key file. |

Identity resolution follows a three-tier priority:

1. **Explicit `nsec`** in config — always used when present, regardless of `persistent`
2. **Persistent key file** — when `persistent: true` and no `nsec`, loads from `fips.key`
   adjacent to the config file; if no key file exists, generates a new keypair and saves it
3. **Ephemeral** — when `persistent: false` (default) and no `nsec`, generates a fresh
   keypair on each start

`fips.pub` (mode 0644) is written adjacent to the highest-priority config file
on every start. `fips.key` (mode 0600) is written only in persistent mode. In
ephemeral mode a `fips.key` found at startup is moved aside to
`fips.key.unused` with a warning.

### General

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.leaf_only` | bool | `false` | Leaf-only mode: node does not forward traffic or participate in routing |
| `node.tick_interval_secs` | u64 | `1` | Periodic maintenance tick interval (retry checks, timeout cleanup, tree refresh) |
| `node.base_rtt_ms` | u64 | `100` | Initial RTT estimate for new links before measurements converge |
| `node.heartbeat_interval_secs` | u64 | `10` | Heartbeat send interval per peer for liveness detection |
| `node.link_dead_timeout_secs` | u64 | `30` | No-traffic timeout before a peer is declared dead and removed. It is also the silence, never less than 15 s, after which a restarted peer's handshake may replace a peering that is still heard from |
| `node.drain_timeout_secs` | u64 | `2` | Upper bound in seconds on the `Draining` shutdown phase. On shutdown the node broadcasts Disconnect to its peers and then waits up to this long for the links to clear, exiting as soon as the last peer is gone. `0` skips the wait. The key is absent from a default config file rather than written with its default value, so an unset key and the 2-second default are the same thing |
| `node.log_level` | string | `"info"` | Tracing filter default. Case-insensitive; one of `trace`, `debug`, `info`, `warn`, `error`. Overridden by the `RUST_LOG` environment variable when set |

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
| `node.rate_limit.handshake_timeout_secs` | u64 | `30` | Stale handshake cleanup timeout |
| `node.rate_limit.handshake_resend_interval_ms` | u64 | `1000` | Initial handshake message resend interval |
| `node.rate_limit.handshake_resend_backoff` | f64 | `2.0` | Resend backoff multiplier (1s, 2s, 4s, 8s, 16s with defaults) |
| `node.rate_limit.handshake_max_resends` | u32 | `5` | Max resends per handshake attempt. For an attempt not yet established, resends fall only while `handshake_timeout_secs` lasts and do not extend it: at the defaults a link msg1 or a session's first SessionSetup, whose resends fall due at 1, 3, 7, 15 and 31 s, gets four. An initiator that has reached the established state and is resending SessionMsg3 is not reaped by that timeout and sends all five |
| `node.rate_limit.established_handshake_burst` | u32 | derived | Burst capacity of the established-link bucket. Derived default is `node.limits.max_peers` (128) |
| `node.rate_limit.established_handshake_rate` | f64 | derived | Refill rate of that bucket. Derived default is `(max_peers / max(node.rekey.after_secs, 1)) * (1 + handshake_max_resends)`, floored at 1.0/s — 6.4/s at shipped defaults |
| `node.rate_limit.session_setup_burst` | u32 | `64` | Per-link-peer burst for inbound session-setup messages that would open a new session |
| `node.rate_limit.session_setup_rate` | f64 | `16.0` | Per-link-peer refill rate for those messages, in tokens per second |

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

At the defaults one neighbour can force at most
`session_setup_rate * handshake_timeout_secs` half-open responder candidates
(480) and `session_setup_rate` acks per second (16): a responder sends one ack
per admitted setup and does not resend it on a timer. The
node-wide ceiling is still that times the peer count, since the limiter bounds
each neighbour rather than the aggregate. A legitimate peer whose traffic
reaches this node over the *same* link as an attacker's shares that
attacker's stranger bucket, so establishment behind a flooded neighbour is
refused until the bucket refills; the initiator's own resend schedule (1s, 2s,
4s, 8s, 16s) covers a short drain.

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
dialed again. This does not turn off reconnection after an MMP link-dead
removal: a peer with `auto_reconnect: true` that is removed as link-dead is
still redialed until it connects, and with `0` those redials do not back off,
so the peer is redialed about once per handshake timeout. Peers queued by
open discovery are likewise redialed about once per handshake timeout until
their queue entry expires. See `peers[].auto_reconnect` below.

### Cache Parameters (`node.cache.*`)

Controls caching of tree coordinates and identity mappings.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.cache.coord_size` | usize | `50000` | Max entries in the coordinate cache's main segment, which also stores at most `16 × coord_size` coordinate addresses in total (a deeper entry is stored and counts its depth against that total). Hints a link peer's budget cannot pay for go to a probation segment of `max(1, coord_size / 32)` further entries, so the cache can hold up to `coord_size + max(1, coord_size / 32)` entries |
| `node.cache.coord_ttl_secs` | u64 | `300` | Coordinate cache entry TTL (5 minutes) |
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
| `node.lookup.recent_expiry_secs` | u64 | `10` | Dedup cache expiry for recent request IDs |
| `node.lookup.backoff_base_secs` | u64 | `0` | Optional post-failure suppression base in seconds; doubles per consecutive failure. `0` disables (default); the per-attempt sequence is the only retry pacing |
| `node.lookup.backoff_max_secs` | u64 | `0` | Cap on optional post-failure backoff |
| `node.lookup.forward_min_interval_secs` | u64 | `2` | Transit-side rate limiting: minimum interval between forwarded lookups for the same target from the same link peer. Raising it above the retry timeouts lets a transit drop lookup retries; see `attempt_timeouts_secs` |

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
into the normal FIPS transport/session stack.
Inbox-relay discovery falls back to the local DM relay list if remote relay
metadata cannot be fetched.
The Nostr discovery runtime is compiled into every build of the crate; it
is enabled at runtime via `node.rendezvous.nostr.enabled: true` and stays
inert otherwise.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.rendezvous.nostr.enabled` | bool | `false` | Enable Nostr-mediated overlay discovery |
| `node.rendezvous.nostr.policy` | string | `"configured_only"` | Advert discovery policy: `disabled`, `configured_only`, `open`. It governs how adverts are used, not inbound traversal offers: under every policy, while Nostr is enabled and the node is below `node.limits.max_peers`, the node answers a traversal offer from any npub and, if the hole punch succeeds, dials the offerer over the punched socket, subject to `max_peers` again and the peer ACL (see `transports.udp.accept_connections`) |
| `node.rendezvous.nostr.open_discovery_max_pending` | usize | `64` | Max open-discovery peers queued in outbound retry/connection state at once |
| `node.rendezvous.nostr.max_concurrent_incoming_offers` | usize | `16` | Max concurrent inbound traversal offers processed at once (rate limit against offer spam) |
| `node.rendezvous.nostr.max_concurrent_offers_per_npub` | usize | `4` | Max concurrent inbound traversal offers accepted from any one sender npub, so a single identity cannot hold the whole pool. Sits inside `max_concurrent_incoming_offers`, which stays the outer bound; a larger value is inert. Zero is rejected, since it refuses every inbound offer rather than disabling the limit |
| `node.rendezvous.nostr.advert_cache_max_entries` | usize | `2048` | Max cached overlay adverts retained from relay traffic. When the cache is full, an advert from a new author that is neither a configured peer nor linked to this node is refused until an entry expires; configured and linked authors are always cached |
| `node.rendezvous.nostr.seen_sessions_max_entries` | usize | `4096` | Max seen-session IDs retained for replay detection. A full cache refuses new traversal offers until an entry expires, rather than forgetting a session whose offer could still be replayed. The default holds a full `replay_window_secs` of the offers the inbound signal rate limit admits |
| `node.rendezvous.nostr.advertise` | bool | `true` | Publish local endpoint adverts |
| `node.rendezvous.nostr.advert_relays` | list[string] | `["wss://relay.damus.io", "wss://nos.lol", "wss://offchain.pub"]` | Relays used for service adverts |
| `node.rendezvous.nostr.dm_relays` | list[string] | `["wss://relay.damus.io", "wss://nos.lol", "wss://offchain.pub"]` | Relays used for encrypted signaling events |
| `node.rendezvous.nostr.stun_servers` | list[string] | `["stun:stun.l.google.com:19302", "stun:stun.cloudflare.com:3478", "stun:global.stun.twilio.com:3478"]` | STUN servers used for local reflexive address discovery |
| `node.rendezvous.nostr.share_local_candidates` | bool | `false` | Whether to advertise local (RFC 1918 / ULA) interface addresses as host candidates in the traversal offer. Off by default: in most deployments peers aren't on the same broadcast domain, and sharing private host candidates causes misleading punch successes when an asymmetric L3 path (VPN, Tailscale subnet route, overlapping address space) makes a peer's private IP one-way reachable. Enable only when peers are on the same physical LAN |
| `node.rendezvous.nostr.app` | string | `"fips-overlay-v1"` | Traversal application namespace, published in the advert's `protocol` tag (the `d` tag itself is hardcoded to `fips-overlay-v1`) |
| `node.rendezvous.nostr.signal_ttl_secs` | u64 | `120` | Signaling TTL in seconds |
| `node.rendezvous.nostr.attempt_timeout_secs` | u64 | `10` | Overall traversal attempt timeout in seconds |
| `node.rendezvous.nostr.replay_window_secs` | u64 | `300` | Replay tracking retention window in seconds |
| `node.rendezvous.nostr.punch_start_delay_ms` | u64 | `2000` | Delay before punch traffic starts |
| `node.rendezvous.nostr.punch_interval_ms` | u64 | `200` | Interval between punch packets |
| `node.rendezvous.nostr.punch_duration_ms` | u64 | `10000` | How long to keep punching before failure |
| `node.rendezvous.nostr.advert_ttl_secs` | u64 | `3600` | Advert TTL in seconds |
| `node.rendezvous.nostr.advert_refresh_secs` | u64 | `1800` | How often adverts are refreshed in seconds |
| `node.rendezvous.nostr.startup_sweep_delay_secs` | u64 | `5` | Settle delay after Nostr discovery starts before the one-shot startup advert sweep runs (only used under `policy: open`). Allows the relay subscription backlog to populate the in-memory advert cache before the sweep fires |
| `node.rendezvous.nostr.startup_sweep_max_age_secs` | u64 | `3600` | Maximum advert age (`now - created_at`) considered by the one-shot startup sweep (only used under `policy: open`). Adverts older than this are skipped on startup; the per-tick sweep still considers them up to `valid_until_ms` |
| `node.rendezvous.nostr.failure_streak_threshold` | u32 | `5` | Consecutive NAT-traversal failures against a peer before an extended cooldown is applied. At this threshold the daemon also actively re-fetches the peer's advert from `advert_relays` to evict cache entries for peers that have gone away |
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
by an mDNS reflector is not dialled. New LAN dials are paced: at most 8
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
| `node.bloom.update_debounce_ms` | u64 | `500` | Least interval between two filter updates to one peer. A value below `500` runs as `500`, with a warning at startup |
| `node.bloom.max_inbound_fpr` | f64 | `0.20` | Antipoison cap: reject inbound `FilterAnnounce` frames whose advertised false-positive rate exceeds this value. A value below `0.20`, at or above `1.0`, or NaN runs as `0.20`, with a warning at startup. The default `0.20` corresponds to fill 0.7248 at k=5 (≈2,114 entries on the 1 KB filter); a saturated/poisoned filter is still ~100% FPR and rejected. Senders send their outgoing filter whatever its false-positive rate, so this cap alone decides whether a filter is kept |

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

Controls periodic Noise rekey for forward secrecy. When enabled, both FMP
(link-layer IK) and FSP (session-layer XK) sessions perform fresh Diffie-Hellman
key exchanges after a time or message count threshold, whichever comes first.
A 10-second drain window keeps the old session active for decryption during
cutover.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.rekey.enabled` | bool | `true` | Initiate periodic Noise rekey on links and sessions. A peer-driven session rekey is still answered when this is off, so session keys can still rotate. Disabling rekey is unsupported: it runs the node on a less-tested path, and the option is removed in v2. |
| `node.rekey.after_secs` | u64 | `120` | Initiate rekey after this many seconds on a session |
| `node.rekey.after_messages` | u64 | `65536` | Initiate rekey after this many messages sent on a session |

### Session / Data Plane (`node.session.*`)

Controls end-to-end session behavior and packet queuing.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.session.default_ttl` | u8 | `64` | Default SessionDatagram TTL |
| `node.session.pending_packets_per_dest` | usize | `16` | Queue depth per destination during session establishment |
| `node.session.pending_max_destinations` | usize | `256` | Max destinations with pending packets |
| `node.session.idle_timeout_secs` | u64 | `90` | Idle session timeout; established sessions with no application data for this duration are removed. MMP reports (SenderReport, ReceiverReport, PathMtuNotification) do not count as activity |
| `node.session.coords_warmup_packets` | u8 | `5` | Number of initial data packets per session that include the CP flag for transit cache warmup; also the reset count on CoordsRequired/PathBroken receipt |
| `node.session.coords_response_interval_ms` | u64 | `2000` | Minimum interval (ms) between standalone CoordsWarmup responses to CoordsRequired/PathBroken signals per destination |

The anti-replay window size (2048 packets) is a compile-time constant and not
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

### Native Datagram API (`node.native_api.*`)

**Experimental, off by default, and built on Linux, FreeBSD and macOS only.** A
client process connects to a Unix socket and asks either to open a flow to a
remote pubkey or to hold a local port. Both answers carry a file descriptor:
a flow's, which the client sends and receives datagrams on, or a listener's,
which arriving flows are delivered on. There is no IPv6 emulation and no TUN
device on this path.

The surface is not stable, is not a reliability layer, and is not the v2
external process API. No compatibility promise is made about it: the keys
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

> **Security note:** the socket is mode `0770`, owned by group `fips`, and
> that is the whole of the authorization model. **Any user in the `fips` group
> can impersonate this node on the mesh.** A process that can open the socket
> can send datagrams under this node's identity to any peer it names, and can
> hold a port and receive mesh traffic addressed to this node on it. There is
> no per-client authentication, no capability check and no audit trail beyond
> the daemon's own logs. On a node with the native API enabled, treat `fips`
> group membership exactly as you would treat the node's private key. This is
> why the API is disabled by default, and why enabling it is an explicit
> operator decision rather than something a package turns on. See
> [security.md](security.md#native-datagram-api).

A client may hold ports 1024 through 65535. Ports 0 through 255 are reserved
for protocol use and 256 through 1023 for FIPS standard services (the IPv6
shim among them), and the daemon refuses both ranges by name. A client that
names no local port is given one from 49152 upward.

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

## TUN Interface (`tun.*`)

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `tun.enabled` | bool | `false` | Enable TUN virtual interface |
| `tun.name` | string | `"fips0"` | Interface name. The mesh firewall baseline `/etc/fips/fips.nft` polices only the interface its `fips_if` define names (`"fips0"` as shipped); if you change this, change the define to match, or the firewall polices nothing on the TUN (see [Enable the mesh-interface firewall](../how-to/enable-mesh-firewall.md#if-you-rename-the-tun)). |
| `tun.mtu` | u16 | `1280` | Interface MTU (IPv6 minimum) |

## DNS Responder (`dns.*`)

Resolves `<npub>.fips` queries to FIPS IPv6 addresses. Resolution is pure
computation (npub to public key to address); resolved identities are registered
with the node for routing.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `dns.enabled` | bool | `true` | Enable DNS responder |
| `dns.bind_addr` | string | `"::1"` | Bind address. Default is IPv6 loopback only; the shipped `fips-dns-setup` configures systemd-resolved to forward `.fips` queries to `[::1]:5354`. A non-loopback address (e.g. `"::"` for all interfaces) answers every host that can reach it: set one only to serve other hosts, such as LAN clients, or a gateway that reaches the daemon over IPv4. On Linux, macOS and FreeBSD, when the daemon creates its own TUN, queries arriving on the mesh interface are dropped, so mesh peers are not served. Where the mesh interface index is unknown (an application-supplied TUN, Windows, or when the daemon logs 'Mesh interface index unresolved; DNS mesh filter falls back to ...' at start) and a TUN is up, mesh queries are dropped by address instead: on Linux, macOS and FreeBSD a query addressed to the node's own mesh address from any other source, so a LAN client querying that address directly is not answered either; on Windows a query from any `fd00::/8` source other than the node's own, so LAN clients with ULA addresses are not answered while a TUN is up. On Linux, with the wildcard bind `"::"`, a query from a mesh source address (`fd00::/8`) is answered only out of the interface it arrived on, so the reply to a host on one of those networks that forges a mesh source address is not sent into the mesh (it may still reach that host by another route, such as a default route on the interface the query arrived on; and on a node that forwards IPv6 from that network into the mesh, a router that routes `fd00::/8` back to the node can return the reply, which the node then forwards into the mesh as it would any packet from that network to a mesh address); two rare cases also go unanswered: a ULA client whose queries arrive by a different interface than the one that reaches it, and a local process that sends from its own mesh address to a non-mesh address of the node. On Linux, with one specific address (for example a LAN address), a socket always replies from that address and the kernel does not then hold the reply to the arrival interface, so a query from a mesh source address that arrives on any interface other than the mesh interface gets no reply at all; this includes on-link ULA clients, so use `"::"` to serve a ULA LAN. That needs the mesh interface index; with an application-supplied TUN, or when the daemon logs 'Mesh interface index unresolved', a specific bind instead answers a query from a mesh source address only when the routing table sends the reply back out of the interface the query arrived on, or delivers it locally to this node, and gives no reply otherwise, so on-link ULA clients are still answered and a forged mesh source is not. On FreeBSD, macOS and Android, with either bind, a query from a mesh source address is answered under that same routing-table rule (FreeBSD was measured not to hold a reply to the arrival interface, so no pin is used there); a specific bind with the mesh interface index known also gives no reply when the arrival interface is unknown. Measured on Linux and FreeBSD; macOS and Android run the same code but were not tested. The routing-table rule judges the outgoing interface by the source address the kernel picks for the reply, so it relies on the mesh interface carrying an IPv6 address (the daemon's TUN always does). When no interface holds the node's mesh address (an application-supplied TUN without one), it instead answers a mesh source address only when the reply is delivered locally or the client is on one of the arrival interface's own prefixes, so a ULA client reached through a LAN router is not answered; an application that puts the mesh address on some other interface while leaving its TUN without one is not covered, and a reply routed into that TUN is still sent; on Linux, source-based policy routing can also make a specifically bound socket take a different route than the rule assumed. On Windows the arrival interface is not read, and the reply goes to the query's source address by the routing table; while a TUN is up a query from a mesh source address gets no reply at all (above), so a host that forges one cannot have the reply sent into the mesh; with no TUN up there is no mesh route to send it by. |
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
restarting the daemon. Hostnames are case-insensitive.

The installer ships `/etc/fips/hosts` pre-populated with the public test
mesh roster (`test-us01` … `test-uk01`). Operator-style guide for
adding entries and the precedence rules:
[../how-to/host-aliases.md](../how-to/host-aliases.md).

## Transports (`transports.*`)

### UDP (`transports.udp.*`)

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `transports.udp.bind_addr` | string | `"0.0.0.0:2121"` | UDP bind address and port. Ignored when `outbound_only: true` (kernel-assigned ephemeral port is used regardless). |
| `transports.udp.mtu` | u16 | `1357` | Transport MTU; the default is the smallest that carries a 1280-byte IPv6 packet. Also sizes the receive buffers: a datagram longer than this plus 100 bytes (and than 1600 on a peer's connected socket) is dropped and counted in the transport's `recv_truncated`, so peers should use MTUs within 100 bytes of each other |
| `transports.udp.recv_buf_size` | usize | `2097152` | UDP socket receive buffer size in bytes (2 MB). Linux kernel doubles the requested value internally. Host `net.core.rmem_max` must be >= this value. |
| `transports.udp.send_buf_size` | usize | `2097152` | UDP socket send buffer size in bytes (2 MB). Host `net.core.wmem_max` must be >= this value. |
| `transports.udp.advertise_on_nostr` | bool | `false` | Include this UDP transport in Nostr endpoint adverts. Implicitly forced false when `outbound_only: true`. |
| `transports.udp.public` | bool | `false` | If advertised: `true` publishes direct `host:port`; `false` publishes `udp:nat` rendezvous |
| `transports.udp.external_addr` | string | *(none)* | Explicit advertise-as override. Bare IP (`"203.0.113.45"` — bind port is appended) or full `host:port`. Takes precedence over the bound address and STUN autodiscovery. Useful when the public IP isn't on a local interface (cloud 1:1 NAT, EIP) or to skip STUN for a deterministic value. |
| `transports.udp.outbound_only` | bool | `false` | Pure-client posture. When `true`, the transport binds to `0.0.0.0:0` (kernel-assigned ephemeral port) regardless of `bind_addr`, refuses inbound handshake msg1, and is never advertised on Nostr regardless of `advertise_on_nostr`. |
| `transports.udp.accept_connections` | bool | `true` | Accept inbound handshake msg1 from new peers. Combine with `outbound_only: false` and `accept_connections: false` (plus `auto_connect` on peer entries) for a node that initiates outbound links but rejects fresh inbound handshakes. The handshake handler carves out msg1 from peers already established on this transport so rekey continues to work. This flag does not stop a link made through an inbound Nostr traversal offer: after the hole punch the node dials the offerer itself, so the handshake is outbound. Only the peer ACL refuses such a peer: list it in `peers.deny`, or put `ALL` in `peers.deny` to admit only the peers in `peers.allow`. |

### Ethernet (`transports.ethernet.*`)

Ethernet transport sends raw frames over the platform's raw-frame
socket: AF_PACKET SOCK_DGRAM on Linux, BPF (`/dev/bpf*`) on macOS.
Linux and macOS only. On Linux it requires `CAP_NET_RAW` or running as
root; on macOS it requires read/write access to a `/dev/bpf*` device.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `interface` | string | *(required)* | Network interface name (e.g., `"eth0"`, `"enp3s0"`) |
| `ethertype` | u16 | `0x2121` | EtherType |
| `mtu` | u16 | *(auto)* | Override MTU. Default: interface MTU minus 3 (for frame type + length prefix) |
| `recv_buf_size` | usize | `2097152` | Socket receive buffer size in bytes (2 MB) |
| `send_buf_size` | usize | `2097152` | Socket send buffer size in bytes (2 MB) |
| `listen` | bool | `true` | Listen for neighbor beacons from other nodes. Renamed from `discovery` in v0.5.0; the old key is still accepted as an alias, so a deployed config loads unchanged |
| `announce` | bool | `false` | Broadcast announcement beacons on the LAN |
| `auto_connect` | bool | `false` | Auto-connect to discovered peers |
| `accept_connections` | bool | `false` | Accept incoming connection attempts from discovered peers |
| `beacon_interval_secs` | u64 | `30` | Announcement beacon interval in seconds (minimum 10) |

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
| `transports.tcp.mtu` | u16 | `1400` | Default MTU. TCP reports the configured `mtu` to FMP and checks sends against it; it does not report a per-connection MTU. Received frames are accepted up to 65535 bytes whatever the local value, so peers with different values interoperate. |
| `transports.tcp.connect_timeout_ms` | u64 | `5000` | Outbound connect timeout in milliseconds |
| `transports.tcp.nodelay` | bool | `true` | `TCP_NODELAY` (disable Nagle for low latency) |
| `transports.tcp.keepalive_secs` | u64 | `30` | TCP keepalive interval in seconds (0 = disabled) |
| `transports.tcp.recv_buf_size` | usize | `2097152` | Socket receive buffer size in bytes (2 MB) |
| `transports.tcp.send_buf_size` | usize | `2097152` | Socket send buffer size in bytes (2 MB) |
| `transports.tcp.max_inbound_connections` | usize | `256` | Maximum simultaneous inbound connections |
| `transports.tcp.advertise_on_nostr` | bool | `false` | Include this TCP transport in Nostr endpoint adverts |
| `transports.tcp.external_addr` | string | *(none)* | Explicit advertise-as override. Bare IP or full `host:port`. **Required** when `bind_addr` is wildcard (e.g. `"0.0.0.0:443"`) and `advertise_on_nostr: true`, since TCP has no STUN equivalent for autodiscovery. Common on cloud 1:1 NAT / EIP setups where the public IP isn't bindable on the host. |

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
| `transports.tor.mtu` | u16 | `1400` | Default MTU |
| `transports.tor.control_addr` | string | `"/run/tor/control"` | Tor control port address: Unix socket path or host:port. Used in `control_port` mode; optional in `directory` mode for monitoring. |
| `transports.tor.control_auth` | string | `"cookie"` | Control port authentication: `"cookie"`, `"cookie:/path/to/cookie"`, or `"password:<secret>"`. Cookie authentication uses Tor's SAFECOOKIE exchange. A password may not contain a line break; such a config is refused at load. |
| `transports.tor.cookie_path` | string | `"/var/run/tor/control.authcookie"` | Path to Tor control cookie file. Used when `control_auth` is `"cookie"`. |
| `transports.tor.max_inbound_connections` | usize | `64` | Maximum inbound connections via onion service. |
| `transports.tor.directory_service.hostname_file` | string | `"/var/lib/tor/fips_onion_service/hostname"` | Path to Tor-managed hostname file containing the `.onion` address. |
| `transports.tor.directory_service.bind_addr` | string | `"127.0.0.1:8443"` | Local bind address for the listener that Tor forwards inbound connections to. Must match `HiddenServicePort` target in `torrc`. |
| `transports.tor.advertise_on_nostr` | bool | `false` | Include this Tor transport in Nostr endpoint adverts. Requires `node.rendezvous.nostr.enabled: true`; setting it while Nostr rendezvous is disabled is a config-load error. `advertised_port` has no effect unless this is `true`. |
| `transports.tor.advertised_port` | u16 | `443` | Public-facing onion port published in Nostr overlay adverts. Must match the virtual port in torrc's `HiddenServicePort <port> 127.0.0.1:<bind_port>` directive — that is the port other peers will use to reach this onion. |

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
| `transports.nym.mtu` | u16 | `1400` | Default MTU |
| `transports.nym.startup_timeout_secs` | u64 | `120` | Seconds to wait for `nym-socks5-client` to become ready at startup before giving up |

**Named instances.** Like other transports, multiple Nym instances can
be configured with named sub-keys for different SOCKS5 proxy endpoints.

### BLE (`transports.ble.*`)

Bluetooth Low Energy transport using L2CAP Connection-Oriented Channels.
Compiled on glibc Linux and on Android. At build time, `build.rs` sets
`bluer_available` from the target triple (Linux and not musl) and sets
`ble_available` for that or Android; the BLE runtime is gated behind
`#[cfg(ble_available)]`, with `bluer_available` gating only the BlueZ
backend inside it. There is no Cargo feature flag to toggle. On musl
Linux or any other platform, BLE config still parses but the transport
runtime is absent and config entries become no-ops. On glibc Linux the
transport communicates with BlueZ via D-Bus through the `bluer` crate;
on Android the radio is supplied by the embedding application.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `transports.ble.adapter` | string | `"hci0"` | HCI adapter name |
| `transports.ble.psm` | u16 | `0x0085` (133) | L2CAP Protocol/Service Multiplexer |
| `transports.ble.mtu` | u16 | `2048` | Default MTU. Actual MTU is negotiated per-link during L2CAP connection setup. |
| `transports.ble.max_connections` | usize | `7` | Maximum concurrent BLE connections |
| `transports.ble.connect_timeout_ms` | u64 | `10000` | Outbound connect timeout in milliseconds; also how long a new link is protected from eviction (never less than 10 s) |
| `transports.ble.advertise` | bool | `true` | Broadcast BLE beacon advertisements for peer discovery |
| `transports.ble.scan` | bool | `true` | Listen for BLE beacon advertisements from other nodes |
| `transports.ble.auto_connect` | bool | `false` | Automatically connect to discovered peers |
| `transports.ble.accept_connections` | bool | `true` | Accept incoming L2CAP connections |
| `transports.ble.probe_cooldown_secs` | u64 | `30` | Cooldown before re-probing the same BLE address |

**Address format.** BLE peer addresses use the form
`"adapter/device_address"` — for example, `"hci0/AA:BB:CC:DD:EE:FF"`.

**Advertising and scanning.** When `advertise` is enabled, the transport
advertises the FIPS service UUID continuously so that nearby nodes can
discover and connect via L2CAP, plus the L2CAP PSM its listener actually
bound, as a service-data structure (see `src/transport/ble/psm.rs` for the
wire layout and why platforms with OS-assigned PSMs need it). The
advertisement carries no device name — alongside the PSM a name no longer
fits the 31-byte legacy PDU, so the node shows up in generic Bluetooth
scanners as an unnamed device with the FIPS UUID. When `scan` is enabled,
the transport continuously scans for other FIPS nodes' advertisements and
learns each peer's advertised PSM; a peer that advertises none is dialled
at the configured `psm`. Discovered
peers are probed immediately (L2CAP connect + pubkey exchange) with a
cooldown (`probe_cooldown_secs`) to prevent rapid re-probing of the same
address. If two nodes probe each other at the same time (cross-probe),
a deterministic tie-breaker based on NodeAddr comparison ensures only
one connection is established.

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
| `peers[].addresses[].addr` | string | *(required)* | Transport address. UDP/TCP: `"host:port"` (IP or DNS hostname). Ethernet: `"interface/mac"` (e.g., `"eth0/aa:bb:cc:dd:ee:ff"`). BLE: `"adapter/device_address"` (e.g., `"hci0/AA:BB:CC:DD:EE:FF"`). Tor: `".onion:port"` or `"host:port"` |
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
| `gateway.enabled` | bool | `false` | Enable the gateway. Must be `true` for `fips-gateway` to start. |
| `gateway.pool` | string | *(required)* | Virtual IPv6 pool CIDR (e.g., `"fd01::/112"`). Must not overlap any address space already in use on the LAN. The gateway routes the whole prefix to itself, so a name whose mesh address (in `fd00::/8`) lies inside it cannot be reached and gets `SERVFAIL`; a `/112` makes that vanishingly unlikely. The `/112` size yields 65 535 usable virtual IPs (address 0 in the pool is skipped), the most the pool uses whatever the CIDR width. The gateway holds at most 1000 live mappings at once and admits new names at up to 10 per second after a burst of 50; at 1000 live mappings, a new name replaces the oldest mapping that has never carried traffic, and gets `SERVFAIL` only when every mapping has carried traffic; a new name beyond the rate limit gets `SERVFAIL`. A pool smaller than `1000 + 10 x (TTL + grace)` addresses (2,200 at the defaults) can be exhausted by one LAN host naming new names; the gateway warns at start when the pool is below this. |
| `gateway.lan_interface` | string | *(required)* | LAN-facing network interface name (e.g., `"enp3s0"`). Only traffic arriving on this interface, and the gateway host's own, is translated onto the mesh; traffic to the pool from other interfaces is dropped, traffic to a pool address with no mapping is rejected, and traffic into `fips0` from other interfaces is dropped unless it is a reply. Also used for proxy-NDP entry installation so LAN clients can resolve the link-layer address of allocated virtual IPs. A VLAN device on a bridge does not serve clients whose traffic enters the bridge untagged when `br_netfilter` is loaded with `net.bridge.bridge-nf-call-ip6tables` 1, its default, or with the bridge's `nf_call_ip6tables` on (see the design document's LAN trust boundary). |
| `gateway.pool_grace_period` | u64 | `60` | Seconds a virtual-IP allocation is retained after its last referencing session ends, before the address is returned to the free pool. Larger values reduce churn for short-lived flows; smaller values reclaim addresses faster. |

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

### Conntrack (`gateway.conntrack.*`, deprecated)

These keys have no effect. The gateway reads them but has never applied
them: it sets no conntrack timeout, so the host's own timeouts (the
`net.netfilter.nf_conntrack_*_timeout*` sysctls) govern the gateway's NAT
sessions whatever these say. A configuration that sets them still loads,
and the gateway warns at start, naming each key that is set. They are
removed in 0.6.0. To change a timeout, set the host's sysctl; it applies to
every connection the host tracks, not only the gateway's.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `gateway.conntrack.tcp_established` | u64 | *(none)* | No effect. |
| `gateway.conntrack.udp_timeout` | u64 | *(none)* | No effect. |
| `gateway.conntrack.udp_assured` | u64 | *(none)* | No effect. |
| `gateway.conntrack.icmp_timeout` | u64 | *(none)* | No effect. |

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

A typical node configuration enabling TUN, DNS, and a single peer:

```yaml
node:
  identity:
    nsec: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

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
    nsec: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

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
    nsec: "..."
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
    nsec: null                       # secret key in nsec or hex (null = depends on persistent)
    persistent: false                # true = load/save fips.key; false = ephemeral each start
  leaf_only: false
  tick_interval_secs: 1
  base_rtt_ms: 100
  heartbeat_interval_secs: 10
  link_dead_timeout_secs: 30
  # drain_timeout_secs: 2            # bounded Draining phase; absent = 2s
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
    # enabled: false is unsupported, less tested, and removed in v2
    enabled: true                    # periodic Noise rekey for forward secrecy
    after_secs: 120                  # rekey interval (seconds)
    after_messages: 65536            # rekey after N messages sent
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
  buffers:
    packet_channel: 1024
    tun_channel: 1024
    dns_channel: 64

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
