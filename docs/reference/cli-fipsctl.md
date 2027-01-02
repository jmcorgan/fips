# `fipsctl`

Command-line client for the FIPS daemon's control socket.

## Synopsis

```text
fipsctl [-s SOCKET] <subcommand> [args...]
```

## Description

`fipsctl` connects to a running daemon over its control socket
(Unix domain socket on Linux/macOS, TCP loopback on Windows), sends
one JSON request, and pretty-prints the response. Exits with a
non-zero status if the socket cannot be reached, the daemon returns an
error, or the request times out.

`fipsctl keygen` and `fipsctl address` are special cases: they do not
contact the daemon and operate purely on local files.

For the line-delimited JSON wire protocol, see
[control-socket.md](control-socket.md). For the YAML configuration
that defines the socket location, see
[configuration.md](configuration.md).

## Global Options

| Flag | Argument | Description |
| ---- | -------- | ----------- |
| `-s`, `--socket` | `PATH` | Override the control-socket path (Linux/macOS) or TCP port (Windows). `fipsctl` also reads the IPv6 adapter's status socket beside the one given (see [Files](#files)). |
| `-V` | — | Print the short version, `<version> (rev <git-hash>)`. The `rev` part is omitted when the build could not read a git revision, as in a package built from a git worktree. |
| `--version` | — | Print the long version: short version plus build target triple. |
| `-h`, `--help` | — | Print usage and exit. Per-subcommand help via `fipsctl <subcommand> --help`. |

## Subcommands

### `show <what>`

Read-only queries against the daemon. Each subcommand maps 1:1 to a
control-socket query (see [control-socket.md](control-socket.md)) and
prints the response's `data` object as pretty JSON.

| Subcommand | Control-socket command | Returns |
| ---------- | ---------------------- | ------- |
| `show status` | `show_status` | Node-level status: identity, version, peer/link/session counts, TUN state, recent sparklines. |
| `show peers` | `show_peers` | Authenticated peer list with link IDs, transport addresses, connectivity, MMP metrics, Noise/rekey state, Nostr traversal state, and each link's paths (`paths`): transport, peer address, state, role, whether active at either end, round trips, ETX and score. `fipsctl path show` adds what only a read at that instant gives. |
| `show links` | `show_links` | Active links (one per FMP-authenticated peer): direction, state, byte counters. |
| `show tree` | `show_tree` | Spanning-tree state: root, my coordinates, parent, peer declarations, and announce counters (`stats`), among them `loop_detected` (times this node became root because its parent's ancestry contained it and no other peer could be its parent) and `parent_switches` (other changes of parent, or to root, outside a parent loss, among them becoming root when the parent's ancestry ends at this node itself and no peer names a smaller root). |
| `show sessions` | `show_sessions` | End-to-end FSP sessions: state, traffic counters, session-MMP metrics, path MTU. |
| `show bloom` | `show_bloom` | Bloom-filter state: own filter sequence, leaf dependents, per-peer filter summaries, and announce counters (`stats`). |
| `show mmp` | `show_mmp` | MMP metrics summary: per-peer link-layer metrics and per-session session-layer metrics. |
| `show cache` | `show_cache` | Coordinate cache: TTL, fill ratio, per-destination coords and path MTU. |
| `show connections` | `show_connections` | Pending handshake connections: state, idle time, resend count. |
| `show transports` | `show_transports` | Transport instances: type, state, MTU, local address, per-transport stats, and — for Ethernet transports only — interface presence (`absent` / `binding` / `present`), carrier, absence policy (`required` / `optional`), time in the current phase, and bind/failed-attempt counts. A UDP instance shows no interface presence, even with `interface` set. |
| `show routing` | `show_routing` | Routing summary: pending lookups, retry state, forwarding/discovery/error/congestion counters. |
| `show identity-cache` | `show_identity_cache` | Cached `(node_addr → npub)` entries with last-seen timestamps. |
| `show native-flows` | `show_native_flows` | Native datagram API: open and pending flows with their ports, queue depth and age, bound listeners with their backlog, and the `native` counters. |

What the values mean, among them the node `state`, a peer's
`connectivity`, a path's `state` and `role`, `nostr_traversal`, the tree and
bloom counters, and which times are on the monotonic clock, is in
[control-socket.md](control-socket.md#field-reference).

### `acl <what>`

| Subcommand | Control-socket command | Returns |
| ---------- | ---------------------- | ------- |
| `acl show` | `show_acl` | Loaded peer-ACL state: allow/deny files, effective mode, default decision, the entries of each list, and the peers barred after a redial loop with the time each bar has left. |
| `acl unbar <peer>` | `unbar` | Clears the peer's redial-loop bar, so it may connect again. `<peer>` is an npub or a host name from `/etc/fips/hosts`. Fails with `peer not barred` when no bar runs. |

### `stats <what>`

Time-series metrics from the in-process history rings.

| Subcommand | Control-socket command | Description |
| ---------- | ---------------------- | ----------- |
| `stats list` | `show_stats_list` | Enumerate available metrics, their units, and the per-ring retention windows. |
| `stats metrics` | `show_metrics` | Dump current counter values for every protocol metric family (`forwarding`, `discovery`, `lookup`, `tree`, `bloom`, `congestion`, `errors`, `native`, `dataplane`, `handshake`, `session`, `mmp`, `transport`). |
| `stats peers` | `show_stats_peers` | List peers tracked in stats history (active or recently active). |
| `stats history <metric> [options]` | `show_stats_history` | Fetch a time-series window for one metric. |

`stats history` options:

| Flag | Argument | Default | Description |
| ---- | -------- | ------- | ----------- |
| `--peer` | `npub` or hostname | *(none)* | Required for per-peer metrics; resolves through `/etc/fips/hosts` if not an npub. |
| `--window` | `<N>s` / `<N>m` / `<N>h` | `10m` | Window duration. |
| `--granularity` | `1s` or `1m` | `1s` | Ring resolution. `1s` uses the fast ring; `1m` uses the slow ring. |
| `--plot` | — | off | Render a Unicode-block sparkline to stdout instead of JSON. |

### `keygen [options]`

Generate a new FIPS identity keypair locally. Does not contact the
daemon.

| Flag | Argument | Default | Description |
| ---- | -------- | ------- | ----------- |
| `-d`, `--dir` | `DIR` | `/usr/local/etc/fips` (macOS, FreeBSD), `/etc/fips` (other Unix), `C:\ProgramData\fips` (Windows) | Output directory for `fips.key` and `fips.pub`. Matches the directory the platform's packaging installs config into, which is where the daemon derives the key paths from. On Windows the directory is restricted by `install-service.ps1`, so keygen needs an elevated prompt; run the installer first. |
| `-f`, `--force` | — | off | Overwrite an existing `fips.key`. If the new key cannot be written, the old one is kept. |
| `-s`, `--stdout` | — | off | Print `nsec` then `npub` to stdout instead of writing files. |

`fips.key` is written with mode `0600` and `fips.pub` with mode `0644`
on Unix. After running `keygen`, set `node.identity.persistent: true`
in `fips.yaml`: an ephemeral start refuses to run beside a `fips.key`.

### `address [identity] [options]`

Print a node's mesh address (`fd00::/8`) and nothing else, so it can be
captured in a shell substitution. Does not contact the daemon, which
makes it usable from an installer or image build where no node is
running.

| Argument | Description |
| -------- | ----------- |
| `identity` | npub (bech32) or hostname from `/etc/fips/hosts`. Omit to use this node's own identity. |

| Flag | Argument | Default | Description |
| ---- | -------- | ------- | ----------- |
| `-k`, `--key` | `PATH` | *(none)* | Derive from this key file (an `nsec`) or public key file (an `npub`). Conflicts with `identity`. |

With neither an `identity` nor `--key`, the address comes from
`fips.key` in the default key directory (the same directory `keygen`
writes to), falling back to `fips.pub` beside it, since `fips.key` is
mode `0600` and an unprivileged run cannot read it.

The address is derived from the public key exactly as the daemon
derives its own: `fd` followed by the first 15 bytes of
SHA-256(pubkey).

### `connect <peer> <address> <transport>`

Tell the daemon to dial a peer over a specific transport.

A peer the daemon already holds is not always dialled. While its link is
live, nothing is dialled; with multipath enabled the address is held as a
path candidate instead. A peer that has gone quiet is dialled on the address
alongside its existing link. The reply says which happened; see
[control-socket.md](control-socket.md#mutating-commands) for the `refreshed`
and `detail` fields.

| Argument | Description |
| -------- | ----------- |
| `peer` | npub (bech32) or hostname from `/etc/fips/hosts`. |
| `address` | Transport endpoint, e.g. `192.168.1.10:2121`, `[2001:db8::1]:2121`, or a Tor onion. `nat`, with transport `udp`, starts a NAT traversal over Nostr instead of a direct dial. FIPS-mesh ULAs (`fd00::/8`) are rejected when the transport is a bare `udp`, `tcp` or `ethernet`; the `udp/<instance>` form is not checked. |
| `transport` | One of `udp`, `tcp`, `tor`, `nym`, `ethernet`, or `udp/<instance>`, the form a peer's configured address takes ([configuration.md](configuration.md#peers-peers)). A bare type is dialled on a running transport of that type. `udp/<instance>`, for example `udp/wired`, is dialled only on the UDP instance configured under that name, which must be running with a socket of the address's family (a dual-stack `[::]` socket also takes an IPv4 address); write the address as a numeric `ip:port`. Only `udp` takes an instance. When the type is not `udp`, or the named instance cannot carry the address, the address is not dialled and no other instance is used in its place. The command then either fails, normally with `no transport available for type: no operational transport for any of <npub>'s addresses` (a node with no outbound slot free fails earlier, with `no transport available for type: no outbound slots available for <npub>`), or succeeds without dialling: for a peer whose link is live with `detail` `peer live, not dialled`, and while a dial to the peer is already in flight with `refreshed` `false` and no `detail`, the same reply a new dial gives. |

### `disconnect <peer>`

Tell the daemon to drop a peer link.

| Argument | Description |
| -------- | ----------- |
| `peer` | npub (bech32) or hostname from `/etc/fips/hosts`. |

### `path <what>`

Show a peer's paths, or pin its traffic to a transport or to one path. A peer
is an npub (bech32) or a hostname from `/etc/fips/hosts`.

| Subcommand | Description |
| ---------- | ----------- |
| `path show <peer>` | Whether multipath is on and the peer capable, the link's cost and whether it is held after a switch, the pin, and each path: its transport, address, state, role, whether it is active at either end, round trips, ETX, score, whether it is acked, how long since it was last heard, unanswered probes, proven MTU, frames and bytes received, and failed frames. |
| `path pin <peer> <transport> [<address>]` | Pin the link. With an address it pins that path; without one it pins the transport, and paths are chosen among that transport's. `transport` is an instance name as configured, or the numeric id `path show` prints; a name several transports share is refused, with their ids. |
| `path unpin <peer>` | Clear the pin. |

A pin in force moves the link at once. While nothing it names is live, paths
are chosen as if it were not there, and it applies again when something it
names is. It ends:

- when it is unpinned;
- when its transport is removed;
- when the peer is replaced through a new handshake, such as a peer restart,
  whether seen at a handshake or inside this node's own rekey;
- when this node's own later dial to the peer is answered and the peering is
  replaced. It also ends where the peer was only rekeying, since the dialer
  cannot tell the two apart.

A crossed handshake won on the tie-break keeps it. `pin` and `unpin` are refused
on a node with `node.path.enabled: false`, where a pin would do nothing.

`path pin` prints the reply's `pinned`, the pin as the node now holds it:
`transport_id`, `transport`, `addr` and `in_force`. A pin that names nothing
live to the peer is kept but not in force, and `fipsctl` then also prints a
warning on stderr, such as this one for a pin of the transport named `wan`:

```text
warning: the pin to transport wan (id 2) is set but not in force: nothing
it names is live to the peer, so paths are chosen as if unpinned until one is
```

The warning is one line; it is wrapped here. For a pin of one path it names
`path <address> on transport wan (id 2)`. The exit status is still 0,
because the pin is set and applies once something it names is live.

**A numeric transport id is not stable across a restart.** The node numbers
its transports as it creates them at start: UDP instances first, then
Ethernet, TCP, Tor, Nym and BLE, and named instances of one type in no fixed
order. Transports it adopts while running, as for a NAT traversal, take the
next id. So the same configuration can give a transport another id after a
restart, and a pin given by an id read before it can name another transport
or none. Give the instance name where it is unique, and read the
ids again from `path show` or `show transports` before pinning by id.

What each field of `path show` means, and the `why` of the `Path switched`
log line a pin or a failover produces, is in
[control-socket.md](control-socket.md#paths).

### `bloom find [<address>...] [--file <file>]`

Show which of the Bloom filters this node holds contain the given node
addresses, as the JSON that `bloom_find` answers
([control-socket.md](control-socket.md#filter-membership) describes every
field). For each peer it covers the latest filter received from it, the last
honest one kept for a child that gives this node's own filter back, and the
one last sent to it. Use it to find out which peers claim a node, or whether
the entries in a filter are nodes you know.

| Argument | Description |
| -------- | ----------- |
| `address` | A node address, as an npub or as the 32 hex digits `show peers` prints as `node_addr`. Host names are not looked up. |
| `-f`, `--file <file>` | Read more addresses from this file, one on each line, or from standard input with `-`. Empty lines and lines starting with `#` are skipped. |

At least one address is needed, and at most 4,096 in all. An address that does
not parse ends the command with exit status 1 before anything is asked; the
message names the line it is on.

Each `holds` lists positions in `addresses`, from 0. To see the addresses
themselves, here those that the filters received from peers contain:

```sh
fipsctl bloom find --file nodes.txt |
  jq '.addresses as $a | .peer_filters[]
      | {display_name, tree_role, returns, received: [.received.holds[]? | $a[.]]}'
```

An address in `holds` can be a false positive, since a Bloom filter also claims
some addresses that were never put into it. The chance for one address is
`(set_bits / num_bits) ^ hash_count`.

### `probe <target>`

Diagnose whether a mesh endpoint is reachable, in five stages, and
report a per-stage verdict so a partial failure localizes itself.

| Argument | Description |
| -------- | ----------- |
| `target` | npub (bech32) or hostname from `/etc/fips/hosts`. |
| `--json` | Emit the report as JSON instead of human-readable text. |
| `--timeout <secs>` | Client-side ceiling. Defaults to the budget the daemon computed. |

The stages are:

1. **bloom** — does any peer's announced filter claim the target, and
   did a LookupRequest therefore go out? A miss ends the probe here and
   is a statement about the mesh's own knowledge: nobody has heard of
   this address. Skipped when the coordinates are already cached, and
   when the target is a directly connected peer.
2. **discovery** — waiting for a LookupResponse to answer with
   coordinates. Each request the node sends gets its own line under the
   stage, with the timeout that attempt was given and whether it drew a
   reply. Failing here is the opposite finding to a bloom miss: a peer's
   filter did claim the address, and nothing answered for it.
3. **path** — the least-common-ancestor walk between the two
   coordinates, plus the next hop this node would select. This is a
   **local computation, not a traceroute**: no hop beyond the first is
   contacted, and the tree distance is an upper bound on the real hop
   count because a crosslink cut-through can deliver in fewer hops.
   When no coordinates were available the walk is not computed at all:
   `path.coords_known` is false and every tree field is null, rather
   than a default that would read as a finding about the spanning tree.
4. **session** — a full Noise XK handshake over FSP. Completing it is
   genuine end-to-end evidence: our route reached them, their route
   reached us, and the remote holds the expected static key.
5. **rtt** — one MMP sender/receiver report exchange, for a real
   round-trip time.

![The probe's five stages, their failure reasons, and the bypass that skips
both lookup stages](../design/diagrams/fips-probe-stages.svg)

Exit status is 0 only for an overall verdict of `ok`; `partial`,
`failed` and `cancelled` all exit 1.

Each stage block in `--json` carries `verdict` (`pending`, `running`, `ok`,
`skipped` or `failed`), `reason`, `detail` and `elapsed_ms`. `reason` is
`null` for `pending`, `running` and `ok`, and names the finding otherwise;
the text column is what the report prints for it.

| Stage | `reason` | Verdict | Printed text |
| ----- | -------- | ------- | ------------ |
| bloom | `cached` | skipped | coordinates already cached |
| bloom | `direct_peer` | skipped | target is a directly connected peer |
| bloom | `bloom_miss` | failed | no peer filter holds this address |
| bloom | `backoff_suppressed` | failed | held down by lookup backoff |
| bloom | `no_tree_peers` | failed | claimed, but no tree peer to ask |
| bloom | `no_response` | failed | no response |
| discovery | `cached`, `direct_peer` | skipped | no lookup needed |
| discovery | `no_response` | failed | no reply to N requests, or no reply when the attempts are not known |
| discovery | `bloom_unconfirmed` | failed | a peer filter claimed this address; N requests went unanswered, or a peer filter claimed this address; nothing answered for it when the attempts are not known |
| discovery | `already_pending` | failed | joined a lookup already in flight, which failed |
| path | `direct_peer` | skipped | target is a directly connected peer |
| path | `disjoint_trees` | failed | different spanning-tree roots |
| path | `no_next_hop` | failed | no next hop toward this target |
| session | `preexisting` | skipped | a session to this endpoint already existed |
| session | `send_error` | failed | could not send: *detail* |
| session | `handshake_timeout` | failed | gave up waiting for the handshake to complete |
| rtt | `no_report` | failed | no receiver report of any kind within the budget |
| rtt | `no_echo` | failed | reports arrived but none carried a usable timestamp echo |
| rtt | `sub_millisecond` | failed | reports arrived but every sample measured under 1 ms (N reports) -- expected on loopback and same-host meshes |
| rtt | `bad_timestamp_echo` | failed | receiver reports carried timestamp echoes that failed arithmetic validation (N reports). The echo was stale, bogus, or the session clock wrapped. Worth investigating. |
| any | `not_reached` | skipped | no row: an earlier stage failed |

A bloom `no_response` means the stage reached no lookup outcome, either
within its own time budget or before the probe's overall deadline ran out.

The session stage fails in one of two ways. `send_error` means the
handshake never started, and `detail` says why: the text
`session not admitted (table full)` when this node already holds
`node.limits.max_sessions` sessions, or the error the node met starting the
handshake. Nothing was created, so nothing is left to clean up.
`handshake_timeout` means the probe's own handshake started and did not
complete within the stage's budget; what it created is cleaned up as the
paragraphs below describe.
`preexisting` is not a failure: another session to the target, established
or with someone else's handshake in flight, was already there, and the probe
used or waited on it without touching it.

**The stage block fills in as the probe runs.** Each stage reports its
verdict at the moment it reaches one, rather than the whole report
arriving at the end, so a slow stage is visible as the stage that is
slow. On a terminal the block is redrawn in place, with a spinner and a
running elapsed on whichever stage is working; piped or redirected, each
row is printed once, when it settles, and the transcript ends up the
same block. A running stage reports only what the daemon has observed —
which requests have gone unanswered so far, whether the handshake is in
flight, how many receiver reports have arrived — and never previews an
outcome it does not have yet. The per-request lines under the discovery
stage carry the configured timeout of each attempt in parentheses, which
is the node's own ladder rather than a measurement.

The elapsed column comes from the daemon's clock throughout: a finished
stage carries its own tick-quantized figure, and the stage still running
carries the report's elapsed less the stages already accounted for.
Nothing in that column is measured client-side.

**Stages that were never attempted get no row.** A failure marks
everything behind it as not reached, and the report says that once, in
the failed row, rather than three more times. Two cases deliberately keep
their rows: a *skipped* stage, because a skip is a result naming why that
stage was unnecessary, and everything after a *failed path* stage,
because the path preview touches nothing and the session can still
succeed where the preview named no next hop.

The path row appears in the stage block only when the stage failed or
was skipped. Below the block, a `path:` section describes the route
whenever the probe got as far as the path stage. Its `ours` and
`theirs` lines list the two coordinates with their depths. The `route`
line renders the tree walk on one line, from this node to the target,
through the least common ancestor, which is emphasised on a terminal;
it reads `none` when the two coordinates have different roots. The
`walk` line counts the hops up and down and the tree distance, and the
`next hop` line names the peer this node would send through and its
class. When no coordinates were available, a single `coords` line
replaces the tree lines and the `next hop` line follows. A
`path mtu` line ends the section when the session observed a path MTU.

`--json` is unaffected and still emits exactly one document, when the
probe ends, so a script parsing the report does not have to skip past
progress output.

**What the probe leaves behind.** A session the probe opened and
established is left in place, and the session idle timeout
(`node.session.idle_timeout_secs`, default 90s) closes it on both
nodes, as it does any session that carries no application data. No
message ends a session at the other node, so removing this node's end
would leave the target holding a session whose every frame, its own
probe's reports included, this node would drop. Until the idle timeout,
`fipsctl show sessions` lists the session, and a second probe of the
same target finds it already up (`session.preexisting`). The report
says so with `cleanup.left_intact_reason` `idle_timeout`.

A session whose handshake did not complete is removed when the probe
ends (`cleanup.session_created_and_torn_down`), unless the target was
opening a session to this node at the same moment: then the probe leaves
the session to the target's handshake, which completes it while the
probe's own gives way, and the report gives `left_intact_reason`
`replaced`. A session that existed before the probe is never touched.
Two residues are deliberate:

- The coordinate-cache and identity-cache entries a lookup produced are
  not evicted. They are TTL-bounded shared read caches, and evicting
  them could strand an unrelated flow mid-route.
- To obtain a round-trip time the probe sends a `CoordsWarmup`, which
  starts MMP reporting on the session in both directions. That
  reporting continues until the idle purge, on a session the probe
  opened and left as on one it found: the same traffic any single data
  packet would cause, and bounded, since MMP reports do not reset the
  idle timer. On a session the probe did not create it is a real change
  to that session. The report names it under `cleanup.warmups_sent`.

Running a probe against a production node is safe: the job carries its
own deadline daemon-side, so it cleans up whether or not the client is
still there.

For a walk-through that starts from a failed stage and works back to
its cause, see
[diagnose-reachability.md](../how-to/diagnose-reachability.md).

### `profile tick <on|off|status>`

> **Reading the output.** Step durations are wall clock measured across `await`
> points, not CPU time: a step that waits on I/O accrues that wait, and other
> tasks may run inside the span. That is the intended measure for head-of-line
> delay, and it means a large step is not necessarily an expensive one.
> `arm_starvation` is measured directly as the entry time minus the deadline
> the interval scheduled that tick for. It is not derived from
> `tick_entry_gap`, which carries no starvation signal on its own: under a
> steady delay every gap is exactly one tick period.

Start, stop and inspect a capture of the rx-loop tick body. **Present
only when both `fipsctl` and the daemon are built with
`--features profiling`**; the feature is off by default, so a stock
package does not carry this subcommand and a stock daemon reports
`profile_tick_*` as an unknown command.

| Subcommand | Control-socket command | Description |
| ---------- | ---------------------- | ----------- |
| `profile tick on` | `profile_tick_on` | Create the capture file and start recording. Fails if a capture is already running (naming the active file) or if the directory cannot be written. |
| `profile tick off` | `profile_tick_off` | Stop the capture. The writer is woken immediately, drains once more and is joined, so the command returns promptly. Succeeds, reporting nothing active, when no capture is running. |
| `profile tick status` | `profile_tick_status` | Report `idle`, `running`, `stopped_by_cap` or `stopped_by_error`, plus the active path, bytes written, flush interval and byte cap. |

`profile tick on` options:

| Flag | Argument | Default | Description |
| ---- | -------- | ------- | ----------- |
| `--dir` | directory path | `/var/log/fips` | Where to write the capture. Created if absent. Use it to profile a non-root `cargo run`. |

Against a daemon running as root, `--dir` must name an absolute path
under `/var/log/fips`, and a path that resolves outside it through a
symlinked parent is refused. The control socket is reachable by the
`fips` group, which the security model treats as strictly weaker than
root, so a group member cannot steer a root directory creation at an
arbitrary path. A daemon that is not running as root crosses no such
boundary and takes `--dir` as given, which is what keeps a non-root
`cargo run` capture working. Confining a root daemon's captures to a
different log root is not currently supported.

One file is written per capture, named `profile-<UTC timestamp>.tsv`,
with `-1`, `-2` and so on appended if a capture in the same second
already claimed the name. The capture file is created private to its
owner and is never written over an existing file.
It opens with a `#`-prefixed header block (node npub, build version,
platform, tick period, flush interval, byte cap, start
time), then a tab-separated column header, then one row per measured
step per flush interval:

```text
ts_unix  kind  domain  name  count  max  total  unit
```

`kind` is `step` for a timed span and `gauge` for a sampled scalar, so
a gauge value never lands under a duration column; `unit` names the
unit of `max` and `total` for that row. Every step present in the build
gets a row every interval, including zero-count rows. Gauges cover
ticks per interval, peer count, the wall gap between successive
tick-arm entries, and the arm-starvation delay, which is measured
against the deadline the tick was scheduled for rather than derived
from the gap.

A capture stops itself on reaching 32 MB, appending a `#` line saying
so; `profile tick status` then reports `stopped_by_cap` until the next
`on` or `off` clears it.

## Exit Codes

| Code | Meaning |
| ---- | ------- |
| `0` | Daemon returned `{"status":"ok",...}`. |
| `1` | An argument value `fipsctl` itself rejects (a `connect` address, an unknown host name), control-socket connection failure, daemon returned `{"status":"error",...}`, or local I/O failure (keygen). The error message is printed to stderr. |
| `2` | A usage error the argument parser catches: an unknown command or option, or a missing or malformed argument. The usage message is printed to stderr. `--help` and `--version` exit `0`. |

When the program reading its output closes the pipe early, as
`fipsctl show status | head -1` may, `fipsctl` prints nothing more and
finishes with the status the command itself earned. A `probe` therefore
still runs to its verdict.

## Environment

| Variable | Description |
| -------- | ----------- |
| `XDG_RUNTIME_DIR` | Used to derive the default control-socket path when `/run/fips` is absent and `fipsctl` is not running as root. |

`fipsctl` does not consume `RUST_LOG`; logging is for the daemon.

## Files

| Path | Purpose |
| ---- | ------- |
| `/etc/fips/hosts` | Maps hostnames to npubs for the `connect`, `disconnect`, and `--peer` arguments. See [configuration.md](configuration.md). |
| Control socket (default) | Same resolution as the daemon. As root: always `/run/fips/control.sock`, or `/var/run/fips/control.sock` on macOS/FreeBSD when `/run/fips` is absent, never the XDG or `/tmp` fallbacks. Otherwise: `/run/fips/control.sock` if present; then `/var/run/fips/control.sock` on macOS/FreeBSD if present; then `$XDG_RUNTIME_DIR/fips/control.sock`; finally `/tmp/fips-control.sock` (Unix). A privileged macOS daemon bootstraps the private `/var/run/fips` directory. Windows uses TCP `localhost:21210`. |
| IPv6 adapter status socket | Beside the control socket, given with `-s` or by default, named by the rule in [control-socket.md](control-socket.md#where-it-is): `control-ipv6tun.sock` beside `control.sock`, and on Windows the control port plus 2. A symlink given with `-s` is followed to the real control socket first. `show status` asks it only when the daemon's reply leaves out `tun_state`, `tun_name` or `effective_ipv6_mtu`, and takes those keys from it; with no adapter answering they show `disabled`, `-` and `0`. |

If you get `Permission denied` connecting to the socket on Linux,
add your user to the `fips` group (`sudo usermod -aG fips $USER`)
and log out and back in. On a host with no `fips` group only root and
the daemon's own user can connect: create the group first (`sudo groupadd
--system fips`) and restart the daemon.

Before sending a request, `fipsctl` checks which account is serving the
socket, including a path given with `-s`. It talks only to a server running
as root, as the user running `fipsctl`, or as the `fips` account; any other
server is refused with an error naming the path and its uid, and nothing is
sent. Control characters in the daemon's reply strings are printed as
U+FFFD (the replacement character), so a reply cannot drive the terminal.

## See also

- [`fips`](cli-fips.md) — the daemon.
- [`fipstop`](cli-fipstop.md) — live-status TUI.
- [control-socket.md](control-socket.md) — wire protocol.
- [configuration.md](configuration.md) — YAML reference.
