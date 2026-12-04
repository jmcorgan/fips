# Control Socket Protocol

The FIPS daemon and `fips-gateway` each expose a local control socket
that accepts line-delimited JSON requests and returns line-delimited
JSON responses. `fipsctl` and `fipstop` are clients of this protocol;
operators can also drive it directly with any tool that can speak
length-bounded JSON over a stream socket.

## Connection

### Unix

A Unix domain socket. A process running as root, daemon or client, always
uses the private runtime directory: `/run/fips/control.sock`, or
`/var/run/fips/control.sock` on macOS and FreeBSD when `/run/fips` is absent.
The daemon creates the directory at bind if it is missing. Root never falls
back to `$XDG_RUNTIME_DIR` or `/tmp`, where another account could bind the
socket first.

For any other process the default path is resolved in this order:

1. `/run/fips/control.sock` (or `/run/fips/gateway.sock` for the
   gateway), if `/run/fips` exists. This is what the `fips.service`
   systemd unit creates.
2. On macOS and FreeBSD, `/var/run/fips/control.sock` if its private
   directory exists. A privileged macOS daemon selects this path before the
   directory exists and creates it at bind time, so the packaged LaunchDaemon
   recreates its runtime state after every boot. The FreeBSD rc.d service
   creates the directory before starting FIPS.
3. `$XDG_RUNTIME_DIR/fips/control.sock` otherwise.
4. `/tmp/fips-control.sock` if none of the above is available.

The daemon sets the socket to group `fips`, mode `0770`. It sets a private
parent directory to group `fips`, mode `0750`, both when it creates that
directory and when a service manager pre-creates a canonical runtime directory
(`/run/fips`, `/var/run/fips`, or `$XDG_RUNTIME_DIR/fips`). Existing shared or
custom parents remain unchanged, so fallback locations such as `/tmp` retain
their system ownership and mode. Members of the `fips` group can connect
without root.

The path can be overridden at the daemon side via
`node.control.socket_path` in the YAML config, and at the client side
via `fipsctl -s PATH` or `fipstop -s PATH`.

`fipsctl` and `fipstop` read the peer credentials of the connected socket
(`SO_PEERCRED` on Linux, `getpeereid` on macOS and FreeBSD) before sending
anything, and talk only to a server running as root, as the client's own
user, or as the `fips` account. A server running as any other account is
refused, whatever its groups: a member of group `fips` can bind a socket in a
group-writable directory, so group membership is not enough. The check
applies to an explicit `-s` path too. `fipsctl` also replaces control
characters in every string of the reply with U+FFFD before printing it.

A client in a user namespace that does not map the daemon's uid, such as a
rootless container reaching the host's socket through a bind mount, is told
the overflow uid (usually 65534) in place of the daemon's, and refuses the
daemon. Run the client outside the namespace.

### Windows

A TCP listener bound to `127.0.0.1`. The daemon's port is `21210` by
default; the gateway's is `21211`. Only loopback connections are
accepted. Override via `node.control.socket_path` (which takes a port
number string on Windows).

Windows TCP does not provide filesystem-level ACLs — any local user
can connect. See the security note in
[configuration.md](configuration.md#control-socket-nodecontrol).

## Request Format

One JSON object per line, terminated by `\n`. Maximum request size is
4096 bytes; longer requests are dropped with `request too large`.

A request must be a JSON object naming `command` once and `params` at most
once. `params`, when present and not `null`, must be a JSON object, and no
object inside it may name a member twice. Anything else, such as a top-level
array, a `params` array, a repeated `command` or `params`, or a member given
twice inside `params`, is refused with `invalid request: <reason>` before the
command is looked at. Any other top-level member is ignored, even when
repeated.

```json
{"command": "<name>", "params": {<object>}}
```

| Field | Type | Required | Description |
| ----- | ---- | -------- | ----------- |
| `command` | string | yes | Command name. See [Daemon command catalog](#daemon-command-catalog) and [Gateway command catalog](#gateway-command-catalog). |
| `params` | object | only for commands that take parameters | Parameter object. Unknown fields are ignored; missing required fields produce an error response. |

Unknown top-level fields in the request are silently ignored.

## Response Format

One JSON object per line.

```json
{"status": "ok", "data": {<object>}}
{"status": "error", "message": "<reason>"}
```

| Field | Type | When present |
| ----- | ---- | ------------ |
| `status` | string | always; one of `"ok"` or `"error"`. |
| `data` | object | on `ok` responses. |
| `message` | string | on `error` responses. |

The daemon closes the connection after the response, except for
`subscribe`, which streams events after it; see
[Subscribing to changes](#subscribing-to-changes-subscribe).

### I/O timeouts

The daemon enforces a 5-second timeout for both the request read and
the response write. A request that does not arrive within the read
timeout is answered with a `read timeout` error response and the
connection is then closed; a response that cannot be written within the
write timeout is dropped and the connection closed with no response.

### Common error messages

| Message | Cause |
| ------- | ----- |
| `empty request` | Connection closed before a newline was received. |
| `invalid request: <serde error>` | Malformed JSON or missing `command`. |
| `read error: request too large` | Request exceeded 4096 bytes. |
| `read timeout` / `read error: ...` | Slow client or transport failure. |
| `unknown command: <name>` | Command not registered with this daemon. |
| `missing params for <name>` | Command requires `params` but none were provided. |
| `missing '<field>' parameter` | Required parameter missing. |
| `invalid peer npub: <e>` | `probe_start` could not decode the bech32 npub. |
| `cannot probe this node` | `probe_start` was given this daemon's own npub. |
| `unknown probe id: <n>` | `probe_poll` / `probe_cancel` named a job that does not exist, or one already collected by a previous poll. |
| `too many probes in flight` | The probe registry is at its concurrency cap. |
| `unknown topic: <name> (topics: ...)` | `subscribe` named a topic it does not stream; the message lists the ones it does. |
| `unknown field for <topic>: <field> (fields: ...)` | `subscribe` selected a field its topic does not have; the message lists the ones it does. |
| `too many subscribers (at most 16)` | `subscribe` while 16 streams are already open on this socket. |
| `query timeout` | Internal handler did not respond within 5 seconds. |
| `node shutting down` | Daemon is exiting. |
| `gateway not yet initialized` | (Gateway socket only) snapshot has not been published yet. |

## Daemon Command Catalog

Read-only queries are dispatched in `crates/fips/src/control/queries.rs`;
mutating commands are dispatched in `crates/fips/src/control/commands.rs`. The
table below lists every command currently registered.

### Read-only queries

| Command | Params | `data` shape (top-level keys) |
| ------- | ------ | ----------------------------- |
| `show_status` | none | `version`, `npub`, `node_addr`, `ipv6_addr`, `state`, `is_leaf_only`, `is_root` (bool: this node is the spanning-tree root), `root` (hex node-addr of the current tree root), `persistent` (bool: `node.identity.persistent` as configured; until v0.6.0 the daemon reported `true` on every start), `peer_count`, `session_count`, `link_count`, `transport_count`, `connection_count`, `transport_peer_counts` (object mapping transport-type name to its connected-peer count; configured transports appear with `0`), `control_socket`, `pid`, `exe_path`, `uptime_secs`, `estimated_mesh_size`, `forwarding`, `sparklines`. The TUN keys `tun_state`, `tun_name` and `effective_ipv6_mtu` are answered by the IPv6 adapter's status socket; see [IPv6 adapter command catalog](#ipv6-adapter-command-catalog). |
| `show_acl` | — | `allow_file`, `deny_file`, `enforcement_active`, `effective_mode`, `default_decision`, `allow_all`, `deny_all`, `allow_file_entries`, `deny_file_entries`, `allow_entries`, `deny_entries`. |
| `show_peers` | — | `peers[]` — per-peer object: `node_addr`, `npub`, `display_name`, `ipv6_addr`, `connectivity`, `link_id`, `direction`, `transport_addr`, `transport_type`, `is_parent`, `is_child`, `tree_depth`, `effective_depth` (`tree_depth + link_cost` — the metric `evaluate_parent` ranks on; `null` when the peer has no coords, or is unmeasured while another peer has an SRTT sample, per the cold-start gate), `stats`, `replay_suppressed` (frames refused as replays since the last session reset, on either receive path), `replay_suppressed_total` (the same since the peer was promoted; no session reset clears it, and a connection that replaces the peer starts a new total), `paths[]` (each path of the link: `transport_id`, `transport`, `transport_type`, `addr`, `state`, `active`, `remote_active`, `role`, `pinned`, `last_rtt_ms`, `min_rtt_ms`, `rtt_samples`, `etx`, `score`), `noise`, `current_k_bit`, `mmp`, plus optional `our_session_index` and `their_session_index` (this end's and the peer's index for the current session, eight hex digits, absent while no session is held; each end lists the other's as the peer's), `nostr_traversal`, `rekey_in_progress`, `rekey_draining`. |
| `show_links` | — | `links[]` — `link_id`, `transport_id`, `remote_addr`, `direction`, `state`, `created_at_ms`, `stats`. |
| `show_tree` | — | `my_node_addr`, `root`, `root_npub` (bech32 npub of the current tree root), `is_root`, `depth`, `my_coords[]`, `parent`, `parent_display_name`, `declaration_sequence`, `declaration_signed`, `peer_tree_count`, `peers[]`, `stats`. Each peer: `node_addr`, `display_name`, and, once its coordinates are known, `depth`, `root`, `coords[]` and `distance_to_us` (tree hops from this node; `null` when the peer is under another root, where no tree distance exists). |
| `show_sessions` | — | `sessions[]` — `remote_addr`, `identity` (`proven` once a handshake has authenticated the peer's key, `unproven` before that), `npub` (present only when `identity` is `proven`), `display_name`, `state` (`established`, `initiating`, `awaiting_msg3`, `unknown`), `is_initiator`, `last_activity_ms`, `stats`, optional `mmp`, `current_k_bit`, `is_draining`. |
| `show_bloom` | — | `own_node_addr`, `is_leaf_only`, `sequence`, `leaf_dependent_count`, `leaf_dependents[]`, `peer_filters[]` (each row carries `tree_role`: `parent`, `child` or `none`), `uptree_fill_ratio` (fill ratio of the last filter actually sent to the tree parent), `uptree_estimated_count` (cardinality estimate of that uptree filter — this node's whole subtree under split-horizon, not the mesh; both are `null` for a root node or before the first announce), `stats`. |
| `show_mmp` | — | `peers[]` (link-layer per peer), `sessions[]` (session-layer per session). Each entry includes loss/RTT/ETX/goodput, smoothed values, trends, and `unsent_frames`: frames (link layer) or messages (session layer) the node used a counter for but never sent, because the send failed or the frame was dropped before it. The peer sees those counters as gaps; the loss rate and ETX do not count them as loss, except a counter recorded only after the report covering it was taken, or one past the node's caps on records held; those are still read as loss. |
| `show_cache` | — | `count`, `max_entries`, `fill_ratio`, `default_ttl_ms`, `expired`, `avg_age_ms`, `entries[]` — per-destination coords, depth, age, last-used, optional `path_mtu`. |
| `show_connections` | — | `connections[]` — pending handshakes: `link_id`, `direction`, `handshake_state`, `started_at_ms`, `idle_ms`, `resend_count`, optional `expected_peer`. |
| `show_transports` | — | `transports[]` — `transport_id`, `type`, `state`, `mtu`, `name`, `local_addr`, optional `tor_mode`, `onion_address`, `tor_monitoring`, `stats`, and `interface` for interface-bound transports. `interface` carries `name` (the configured netdev), `presence` (`absent` / `binding` / `present`), `carrier` (whether the link has `IFF_RUNNING`; presence is `IFF_UP`, so a bound interface with no carrier is normal, and only a link of more than one path acts on it), `policy` (`required` / `optional`), `since_secs` (how long the current presence phase has been held), `binds` (successful binds since the transport was created — `1` after a clean start, more means it has rebound) and `failed_attempts` (failed binds since the last success). Absent entirely for transports that are not bound to a named interface, rather than reported as a permanently-`present` interface named `""`. Note that `state` describes the *transport* (`up` once started) and `interface.presence` describes the *socket*: an `up` transport whose interface is `absent` is started and waiting, which is a normal state and not a failure. |
| `show_routing` | — | `coord_cache_entries`, `identity_cache_entries`, `pending_lookups[]`, `pending_tun_destinations`, `pending_tun_packets`, `pending_native_destinations` and `pending_native_datagrams` (outbound native API datagrams held for a destination whose session is not yet up: the destinations with any held, and the datagrams held across them; not counted in `show_native_flows`' `queued`), `recent_requests`, `retries[]`, `forwarding`, `discovery` (request/response sub-counters; includes `req_deduplicated` — requests suppressed as recent duplicates — and `req_dedup_cache_full` — requests admitted because the dedup cache was full), `error_signals`, `congestion`. |
| `show_identity_cache` | — | `entries[]`, `count`, `max_entries`. Each entry: `node_addr`, `npub`, `display_name`, `ipv6_addr`, `last_seen_ms`, `age_ms`. |
| `show_native_flows` | — | `flows[]`, `listeners[]`, `stats` (the `native` counter family). Each flow: `flow_id`, `peer` (the peer's npub, which is its address; always present, because the flow carries the key its client named or its session authenticated), `peer_addr` (the 16-byte node address in hex — a truncated hash of the same key, kept because it is what `show_sessions` and `show_routing` key on), `local_port`, `remote_port`, `state` (`established` / `pending_accept`), `queued` (datagrams the node is holding for the flow), `age_ms` (time since the flow reached its current state: opened for a flow this node opened, accepted for one taken off a listener, announced for one still pending — accepting a pending flow restarts the clock). Each listener: `local_port`, `backlog`. |
| `show_stats_list` | — | `metrics[]` (each with `name`, `unit`, `scope`), `fast_ring_seconds`, `slow_ring_minutes`, `peer_retention_seconds`. |
| `show_metrics` | — | Flat snapshot of every counter family: `forwarding`, `discovery` (a deprecated alias of `lookup`), `lookup`, `tree`, `bloom`, `congestion`, `errors`, `native` and `dataplane` from the metrics registry, read live, and `handshake`, `session`, `mmp` (`decode_error`, `unknown_peer`) and `transport` (`inbound_cap_exceeded`, `payload_len_mismatch`), which the main loop keeps and publishes each tick, so they are as of the last tick. Each value is that family's counter snapshot object. Counter-only — gauges/histograms that need the live node are excluded. Served off the main loop. Silent-rejection sites classify their reason as a typed `RejectReason` and increment the matching per-family counter exposed here — see [Rejection reasons](#rejection-reasons). |
| `show_stats_history` | `metric` (req), `peer` (req for per-peer metrics), `window` (`<N>s` / `<N>m` / `<N>h`, default `10m`), `granularity` (`1s` / `1m`, default `1s`) | A single `Series`: `metric`, `unit`, `granularity_seconds`, `values[]`. |
| `show_stats_all_history` | `peer` (optional npub), `window`, `granularity` | `granularity_seconds`, `window_seconds`, `peer`, `series[]` (one per metric). |
| `show_stats_peers` | — | `peers[]`, `count`. Each entry: `npub`, `node_addr`, `display_name`, `is_active`, `first_seen_secs_ago`, `last_contact_secs_ago`. |
| `show_stats_history_all_peers` | `metric` (req per-peer name), `window`, `granularity` | `metric`, `unit`, `granularity_seconds`, `window_seconds`, `peers[]` (each with `node_addr`, `display_name`, `is_active`, `values[]`). |

The schema of each query response is pinned by snapshot tests in
`crates/fips/src/control/snapshots/`; intentional schema changes regenerate those
fixtures.

### Rejection reasons

Silent-rejection paths across the node classify why a message was
dropped via a typed `RejectReason` rather than only logging it, so the
*what* of a rejection is visible in the counter snapshots above. The
top-level reason set has nine families, mirroring the protocol-layer /
subsystem split of the metrics:

- **Tree** — spanning-tree `TreeAnnounce` processing rejections.
- **Bloom** — bloom-filter `FilterAnnounce` processing rejections.
- **Discovery** — discovery request / response processing rejections.
- **Handshake** — Noise handshake state-machine rejections.
- **Session** — FSP session state-machine rejections.
- **Mmp** — MMP link-layer rejections.
- **Forwarding** — forwarding-path rejections (no-route, TTL, MTU).
- **Transport** — transport-layer rejections (admission caps, framing).
- **Dataplane** — encrypted frames dropped on the receive path before they
  are authenticated (an unknown or orphaned session index, or a full decrypt
  worker queue).

Each rejection increments the corresponding counter in its family's
stats, surfaced through `show_metrics` (the `tree`, `bloom`,
`discovery`, `forwarding`, `dataplane`, `handshake`, `session`, `mmp`
and `transport` families carry their own counters; the `errors` family
carries the routing-signal ones).
The full per-family variant list lives in `crates/fips/src/node/reject.rs`; it is
not reproduced here to avoid duplicating the source.

### Mutating commands

| Command | Required params | Behaviour |
| ------- | --------------- | --------- |
| `connect` | `npub` (bech32), `address` (transport endpoint), `transport` (`udp`, `tcp`, `tor`, `nym`, `ethernet`) | Asks the node to dial the peer over the named transport. The named transport must be configured and running. Returns the API result on success or an error string on failure. |
| `disconnect` | `npub` (bech32) | Asks the node to drop the link to the named peer. |
| `path_show` | `npub` (bech32) | A peer's paths at this instant: a read, served here because it needs the path machines. `data`: `peer`, `enabled`, `capable`, `link_cost`, `link_cost_held`, `pin` (`null`, or `transport_id`, `transport`, `addr` and `in_force`), and `paths[]`, each a `show_peers` path with `path_id`, `acked`, `heard_ms_ago`, `unanswered`, `mtu`, `rx_frames`, `rx_bytes` and `auth_failures`. |
| `path_pin` | `npub` (bech32), `transport` (instance name or numeric id); optional `address` | Pins the link to the transport, or with `address` to one path on it. `data`: `pinned`. Refused with multipath disabled. How long a pin lasts is in [`fipsctl path`](cli-fipsctl.md#path-what). |
| `path_unpin` | `npub` (bech32) | Clears the pin. `data`: `pinned`, `null`. Refused with multipath disabled. |
| `probe_start` | `npub` (bech32) | Admits a diagnostic probe job and returns immediately. `data`: `probe_id`, `npub`, `node_addr`, `display_name`, `budget_ms`. |
| `probe_poll` | `probe_id` (integer) | Reports a probe's progress. `data`: `state` (`running` / `done`) and `report`. A terminal job is removed on the poll that observes it, so the report is delivered once. |
| `probe_cancel` | `probe_id` (integer) | Runs the probe's terminal actions immediately, without the teardown grace tick. |

`connect` on a peer the node is **already connected to** never tears the
link down. What it does depends on whether the link is live:

- If the node has heard from the peer within the heartbeat interval, the link
  is live and nothing is dialled, on this address or any other. The response
  carries `refreshed: false` and `detail: "peer live, not dialled"`. This is a
  successful response, not an error, so a script that re-announces a live peer
  does not fail.
- If the peer has gone quiet for longer than the heartbeat interval, the
  address is dialled alongside the existing link, and the response carries
  `refreshed: true`. This is the failover path.

With multipath enabled (`node.path.enabled`), a peer that has shown it
implements multipath is live until nothing has been heard from it on any of
its paths for `node.link_dead_timeout_secs`, and the address of a `connect`
to a live peer is held as a path candidate instead of being dialled: the
link probes it, and uses it as a path once it answers. The response carries
`refreshed: false` and `detail: "peer live, address held as a path
candidate"`, or `detail: "peer live, not dialled"` when the address is
already one of the link's paths. To move such a link to an address on a
transport its path already answers on, disconnect and then connect. For a
peer not known to implement multipath the address is also held as a
candidate, which starts the probes that find out, and the response is the
one above.

A `connect` that starts an ordinary dial to a peer the node does not yet hold
reports `refreshed: false` and no `detail`.

`connect` is ephemeral either way: the peer is not written to the config file
and gets no auto-reconnect, so an attempt that fails leaves no residue.

`connect` and `disconnect` run on the daemon's main task and may block
briefly while the node mutates its state. The probe triplet does not:
each call returns in well under a millisecond, and the stages run on
the daemon's tick. That split exists because a probe needs a mesh
lookup, a Noise XK handshake and at least one remote MMP tick, which no
single control round-trip could survive inside the 5-second I/O
timeout.

A probe that runs and finds a problem is **not** an error response: the
status is `ok` and the failure is in the report's per-stage verdicts.
Error responses are reserved for malformed or inadmissible requests.

The report carries one block per stage — `bloom`, `discovery`, `path`,
`session`, `rtt` — plus `target`, `cleanup` and the overall verdict.
The two lookup stages are separate because they fail for unrelated
reasons: `bloom` says whether any peer's filter claimed the address and
a request therefore went out, and `discovery` says whether anything
answered. `discovery.attempts` is the request in flight, or the last
one tried, and `discovery.attempt_timeouts_secs` is this node's
configured ladder, published so a client can say how long each attempt
was given rather than guessing.

#### Profiler toggle (`--features profiling` builds only)

| Command | Params | Behaviour |
| ------- | ------ | --------- |
| `profile_tick_on` | `dir` (optional directory path; default `/var/log/fips`) | Creates the capture file, publishes its path, and starts the writer thread. `data`: `state`, `path`, `interval_secs`, `byte_cap`. Errors if a capture is already running (naming the active file) or the directory is unwritable. |
| `profile_tick_off` | — | Stops the capture, drains once more, joins the writer. `data`: `state`, `stopped`, `stopped_by_cap`, `stopped_by_error`, `path`, `bytes`. |
| `profile_tick_status` | — | `data`: `state` (`idle` / `running` / `stopped_by_cap` / `stopped_by_error`), `path`, `bytes`, `byte_cap`, `interval_secs`. |

Unlike `connect` and `disconnect`, these three are served in the
control accept task rather than on the daemon's main task. All of their
state is process statics and none of them needs `&mut Node`, so
routing them through the main loop would only make the toggle queue
behind the tick body it exists to measure. They are absent from a
default build, where the daemon answers them as unknown commands.

### Subscribing to changes (`subscribe`)

`subscribe` is the one command that does not close the connection after
its response. It keeps the connection open and streams the node's state
as it changes, so a client showing status, peers or links stays current
without polling. Only the daemon's control socket serves it, not the
gateway's or the IPv6 adapter's.

#### Request

```json
{"command": "subscribe", "params": {"topics": ["status", "peers"], "interval_ms": 1000, "heartbeat_ms": 15000}}
```

| Param | Required | Default | Bounds | Meaning |
| ----- | -------- | ------- | ------ | ------- |
| `topics` | yes | — | each topic once | What to stream, in the order the updates are sent: topic names, or field selections (below). |
| `interval_ms` | no | `1000` | `250` to `60000` | The shortest spacing between two batches of updates. |
| `heartbeat_ms` | no | `15000` | `1000` to `300000`, and not below `interval_ms` | The longest silence before a heartbeat. |

Each topic is a read-only query without parameters, named without its
`show_` prefix. The last column lists its volatile fields, explained
under [What counts as a change](#what-counts-as-a-change). `[]` stands
for every row of a list. `mmp.*` in `peers` and `sessions` stands for
`srtt_ms`, `loss_rate`, `etx`, `goodput_bps`, `delivery_ratio_forward`,
`delivery_ratio_reverse`, `smoothed_loss`, `smoothed_etx` and the quality
index (`lqi` or `sqi`), but not `mode` or `path_mtu`.

| Topic | Query | Volatile fields |
| ----- | ----- | --------------- |
| `status` | `show_status` | `uptime_secs`, `forwarding`, `sparklines` |
| `peers` | `show_peers` | `peers[]`: `last_seen_ms`, `effective_depth`, `stats`, `replay_suppressed`, `replay_suppressed_total`, `consecutive_decrypt_failures`, `nostr_traversal.last_observed_skew_ms`, `noise`, `mmp.*`; `peers[].paths[]`: `last_rtt_ms`, `min_rtt_ms`, `rtt_samples`, `etx`, `score` |
| `links` | `show_links` | `links[].stats` |
| `sessions` | `show_sessions` | `sessions[]`: `last_activity_ms`, `stats`, `coords_warmup_remaining`, `mmp.*` |
| `connections` | `show_connections` | `connections[].idle_ms` |
| `transports` | `show_transports` | `transports[]`: `stats`, `interface.since_secs` |
| `mmp` | `show_mmp` | `peers[].link_layer` and `sessions[].session_layer`: every measurement, counter and trend, but not `spin_bit_role` or `path_mtu` |
| `tree` | `show_tree` | `stats` |
| `bloom` | `show_bloom` | `stats` |
| `cache` | `show_cache` | `avg_age_ms`, `entries[].age_ms`, `entries[].last_used_ms` |
| `routing` | `show_routing` | `recent_requests`, `pending_lookups[].age_ms`, `forwarding`, `discovery`, `lookup`, `error_signals`, `congestion` |
| `identity_cache` | `show_identity_cache` | `entries[]`: `last_seen_ms`, `age_ms` |
| `acl` | `show_acl` | none |
| `metrics` | `show_metrics` | all of it: every family is counters |
| `stats_peers` | `show_stats_peers` | `peers[]`: `first_seen_secs_ago`, `last_contact_secs_ago` |
| `native_flows` | `show_native_flows` | `flows[].age_ms`, `stats` |

#### Selecting fields

A member of `topics` may instead select fields of its topic:

```json
{"command": "subscribe", "params": {"topics": [
  "links",
  {"topic": "status", "fields": ["state", "peer_count"]},
  {"topic": "peers", "fields": ["peers[].npub", "peers[].connectivity"]}
]}}
```

A field is a top-level key of the topic's `data`, or `list[].key` for a
key of every row of a list of objects (`peers[].npub`). Nothing deeper is
selectable.

- **Checked.** The top-level keys and lists are fixed per topic. A field
  the topic does not have is refused before the stream starts.
- **Not checked.** The keys of a row, since a row carries some keys only
  when they are set. One no row has selects nothing.
- `"fields": null` is the whole topic, as its plain name is. A list named
  whole and by `list[].key` is sent whole.

With fields selected, each update for the topic carries only those keys
(and of a list, each row with only the keys named). A change in any of
them is sent, volatile or not: a client that wants a counter's every
change selects it.

A request the daemon refuses is answered with one error response and the
connection closes, as for any other command. That covers a missing or
empty `topics`, an unknown or repeated topic, an unknown, repeated or
malformed field, a bound not met, a 17th stream while 16 are open, and a
node that is shutting down.

#### Stream

An accepted request is answered with one `ok` response naming what was
granted, each topic as it was named, and then events, one JSON object per
line:

```json
{"status":"ok","data":{"topics":["links",{"topic":"status","fields":["state","peer_count"]}],"interval_ms":1000,"heartbeat_ms":15000}}
{"event":"update","seq":1,"topic":"links","data":{"links":[…]}}
{"event":"update","seq":2,"topic":"status","data":{"peer_count":2,"state":"running"}}
{"event":"update","seq":3,"topic":"status","data":{"peer_count":3,"state":"running"}}
{"event":"heartbeat","seq":4}
{"event":"end","seq":5,"reason":"node shutting down"}
```

| Field | Event | Meaning |
| ----- | ----- | ------- |
| `event` | all | `update`, `heartbeat` or `end`. |
| `seq` | all | 1 on the first event, one more on each event after it. |
| `topic` | `update` | The topic the update is for. |
| `data` | `update` | The topic's state: the `data` its query answers, or the fields selected of it. |
| `reason` | `end` | Why the stream ended. |

- **First updates.** The stream opens with one `update` per topic, in the
  order the topics were named.
- **Updates.** When the daemon publishes its snapshots (once a second)
  and something a topic shows has changed, the topics are rendered again.
  A topic is sent if it changed since it was last sent (below). After a batch of updates, the next
  render waits until `interval_ms` has passed. Several changes in that
  time arrive as one update carrying the latest state; the states between
  are not sent.
- **Heartbeat.** When nothing has been sent for `heartbeat_ms`, the stream
  sends a `heartbeat`. A client that hears nothing for longer than that is
  reading a dead stream.
- **End.** When the node's receive loop stops, the stream sends `end` and
  closes. A stream is also ended, with nothing sent, when the client stops
  reading (below).

The client may shut its sending side after the request, as for any other
command; that does not end the stream. Closing the connection does, at
the next event the daemon tries to send, at the latest after
`heartbeat_ms`.

#### What counts as a change

Some fields change on their own: uptime, ages, traffic counters, rates
and round trip measurements. These are a topic's volatile fields (the
table above).

- **No fields selected.** The topic is compared without its volatile
  fields, so a change in them alone sends nothing. A `status` stream of a
  node whose state holds still sends only heartbeats. An update that is
  sent carries the whole `data`, volatile fields included, as they are by
  then.
- **Fields selected.** Exactly the selected fields are compared.

`metrics` is all counters, so with no fields selected it sends its first
update and then only heartbeats. Select the families to follow.

#### Freshness

The topics are rendered from the snapshots the daemon publishes once a
second, as the queries are, never on the daemon's main loop. The daemon
keeps four snapshots: stats (`status`, `acl`, `stats_peers`, `metrics`),
entities (`peers`, `links`, `sessions`, `connections`, `transports`,
`mmp`), routing (`tree`, `bloom`, `cache`, `routing`, `identity_cache`)
and native (`native_flows`).

- **Wake on change.** At each publish the daemon compares every snapshot
  with the one it replaces, leaving out the fields that change on their
  own, and wakes only the streams whose topics read a snapshot that
  changed. Each then renders in its own task. On a node whose visible
  state holds still, no stream renders or wakes; the heartbeat is the only
  thing a stream sends.
- **Selected volatile fields.** A stream that selected a volatile field,
  or a field holding one (`peers` whole, say), wakes at every publish
  instead, since counters and ages move without any snapshot changing.
  Such a field is read once a second.
- **Timing.** A topic's state is as of the last tick. An update reaches
  the client right after the tick that published the change, unless the
  stream sent a batch within the last `interval_ms`.

The live counters (`metrics`, the counters in `transports`, and the
forwarding counters in `status` and `routing`) are read at each render,
and are all volatile.

#### Slow clients and limits

The daemon keeps no queue of events per client. It sends one event at a
time and renders the next only once the last was taken, so a client that
reads slowly receives fewer, more current updates rather than a backlog.
An event the client does not take within 5 seconds ends the stream. A
stalled client therefore holds one event and the last state sent per
topic, and holds back only its own stream.

One control socket serves at most 16 streams at once; one-shot commands
are not counted against that.

## Gateway Command Catalog

`fips-gateway` exposes a separate control socket with its own command
set. Dispatch lives in `crates/fips/src/gateway/control.rs`.

| Command | Params | `data` shape |
| ------- | ------ | ------------ |
| `show_gateway` | — | `pool_total`, `pool_allocated`, `pool_active`, `pool_draining`, `pool_free`, `pool_evicted` (mappings replaced at the ceiling since start), `pool_releasing` (addresses removed and waiting until no answer or conntrack entry can name them, including addresses held after a restart), `pool_refused` (new names refused at the ceiling, by exhaustion or while a pool state write is pending, since start), `nat_mappings`, `dns_listen`, `uptime_secs`, `pool_cidr`, `lan_interface`, `dns_upstream`, `dns_ttl`, `pool_grace_period`. |
| `show_mappings` | — | `mappings[]` — `virtual_ip`, `mesh_addr` (the mapped node's mesh address, which identifies it; until v0.6.0 a `node_addr` field also appeared, holding only the 15 bytes the mesh address carries with a zero last byte), `dns_name`, `state` (`Allocated`, `Active`, `Draining`), `sessions`, `age_secs`, `last_ref_secs`, `used` (whether a reply from the mesh address has been seen). |

Until the first snapshot has been published (very early in startup),
both commands return `gateway not yet initialized`.

## IPv6 Adapter Status Socket

The IPv6 adapter, which runs the TUN and the `.fips` DNS responder,
answers for its own status on a socket of its own beside the daemon's
control socket. It speaks the same protocol as the control socket: one
request line, one response line, the same 4096-byte request limit,
5-second timeouts and error messages.

### Where it is

The socket has no configuration key: its path is derived from the
control socket's. On Unix it is a sibling of the control socket, named
from the control socket's file name with `-ipv6tun` inserted before the
extension. For the default control socket paths:

| Control socket | IPv6 adapter status socket |
| -------------- | -------------------------- |
| `/run/fips/control.sock` | `/run/fips/control-ipv6tun.sock` |
| `/var/run/fips/control.sock` | `/var/run/fips/control-ipv6tun.sock` |
| `$XDG_RUNTIME_DIR/fips/control.sock` | `$XDG_RUNTIME_DIR/fips/control-ipv6tun.sock` |
| `/tmp/fips-control.sock` | `/tmp/fips-control-ipv6tun.sock` |

A control socket at `node.ctl` gives `node-ipv6tun.ctl`, and one with no
extension, `node`, gives `node-ipv6tun`. Because the extension is kept,
two daemons whose control sockets differ never derive the same adapter
socket. On Windows the socket is a TCP listener on `127.0.0.1` at the
control port plus 2, `21212` by default; `21211`, one above the default
control port, is the gateway's placeholder.

As at the control socket's path, the daemon removes whatever it finds at
the adapter's path that does not accept a connection before it binds, so
no other file should be kept there.

The daemon binds the socket only while `node.control.enabled` is true,
when it binds the control socket, with the same mode (`0770`) and group
(`fips`), and logs `IPv6 adapter status socket listening`. The
adapter's path is 8 bytes longer than the control socket's, so a control
socket path within 8 bytes of the Unix socket path limit (107 bytes on
Linux) binds while the adapter's cannot: the daemon logs a warning and
runs without the adapter's socket, and `fipsctl` and `fipstop` then show
`disabled`, `-` and `0` for the TUN keys. A client given a symlink to the
control socket follows it to the real socket before deriving the
adapter's path (`fips::config::ipv6tun_client`), so it reaches the
adapter beside the real socket.

On Windows any local user can connect to `21212`, as to the control
port. Two daemons on one Windows host need control ports that are not 2
apart, or one daemon's adapter port is the other's control port.

### IPv6 adapter command catalog

| Command | Params | `data` shape |
| ------- | ------ | ------------ |
| `show_status` | none | `tun_state` (`disabled`, `configured`, `active` or `failed`), `tun_name` (the TUN device's name, or `-` while none is up and for a TUN the embedder owns), `effective_ipv6_mtu` (the node-wide IPv6 MTU, from the limit the node last published to the adapter), `host_drops` (packets toward the host dropped because the host stopped reading, since the current TUN or embedder channel came up). |
| `show_listening_sockets` | none | `fips0_addr`, `firewall_active` (bool: the `inet fips` table is loaded), `sockets[]`. Each entry: `proto` (`tcp` / `udp`), `local_addr` (`::` or the node's fd00::/8 address), `port`, `pid` (nullable), `process` (nullable), `wildcard_bind` (bool: `local_addr == ::`), `filter` (`accept` / `drop` / `unknown` / `no_firewall`). Linux-only; returns an empty `sockets[]` on other platforms. |

Any other command is answered `unknown command: <name>`. The daemon's
control socket answers neither: its `show_status` leaves out the TUN keys,
and it answers `show_listening_sockets` as an unknown command. `fipsctl`
and `fipstop` ask both sockets and merge the adapter's TUN keys into the
daemon's `show_status`; with no adapter answering they show `disabled`,
`-` and `0`. Other keys of the adapter's reply, such as `host_drops`, are
not merged.

Where a transport's MTU is below 110 bytes, too small for any IPv6
packet, the adapter's `effective_ipv6_mtu` reads 33. The daemon's control
socket used to report the transport MTU less 77 there (0 to 32), and
`fipsctl` and `fipstop` now show 33.

## Driving the Socket Directly

```sh
# Linux / macOS
echo '{"command":"show_status"}' | sudo nc -U /run/fips/control.sock

# The IPv6 adapter's TUN keys and the listening panel, from its own socket
echo '{"command":"show_status"}' | sudo nc -U /run/fips/control-ipv6tun.sock
echo '{"command":"show_listening_sockets"}' | sudo nc -U /run/fips/control-ipv6tun.sock

# Windows (PowerShell with a TCP-capable tool of your choice)
```

The newline at the end of the request is required: the daemon reads
one line per connection. The connection is closed after the single
response is written.

## See also

- [`fipsctl`](cli-fipsctl.md) — full-featured client.
- [`fipstop`](cli-fipstop.md) — read-only TUI.
- [configuration.md](configuration.md) — `node.control.*` keys.
