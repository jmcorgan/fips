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

On a host with no `fips` group, or where the daemon may not give the socket
to it, the socket's mode is `0700` instead: only the daemon's own user and
root can connect. The packages create the group, except on OpenWrt; a source
build and `cargo install` do not. To let other users connect, create it
(`sudo groupadd --system fips` on Linux), add them to it and restart the
daemon.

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
290816 bytes on the daemon's control socket, which leaves room for a
`bloom_find` of 4,096 npubs, and 4096 bytes on the gateway's and on the IPv6
adapter's status socket. A longer request is refused with the error
`read error: request too large`.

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
| `read error: request too large` | Request exceeded the socket's size limit (see [Request Format](#request-format)). |
| `read timeout` / `read error: ...` | Slow client or transport failure. |
| `unknown command: <name>` | Command not registered with this daemon. |
| `missing params for <name>` | Command requires `params` but none were provided. |
| `missing '<field>' parameter` | Required parameter missing. |
| `invalid peer npub: <e>` | `probe_start` could not decode the bech32 npub. |
| `cannot probe this node` | `probe_start` was given this daemon's own npub. |
| `unknown probe id: <n>` | `probe_poll` / `probe_cancel` named a job that does not exist, or one already collected by a previous poll. |
| `too many probes in flight` | The probe registry is at its concurrency cap. |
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
| `show_status` | none | `version`, `npub`, `node_addr`, `ipv6_addr`, `state` (see [Node state](#node-state)), `is_leaf_only`, `is_root` (bool: this node is the spanning-tree root), `root` (hex node-addr of the current tree root), `persistent` (bool: `node.identity.persistent` as configured; until v0.6.0 the daemon reported `true` on every start), `peer_count`, `session_count`, `link_count`, `transport_count`, `connection_count`, `transport_peer_counts` (object mapping transport-type name to its connected-peer count; configured transports appear with `0`), `control_socket`, `pid`, `exe_path`, `uptime_secs`, `estimated_mesh_size`, `forwarding`, `sparklines`, `published_at_ms` (Unix ms at which the main loop last published the state this reply reports). `state`, the counts, `estimated_mesh_size`, `root`, `is_root`, `transport_peer_counts` and `sparklines` are as of `published_at_ms`; `uptime_secs`, `pid` and `forwarding` (read live from the metrics registry) are read when the reply is built. `published_at_ms` moves on every once-a-second tick, so a value that stops moving while the socket still answers means the main loop has stalled; once the drain ends the socket is gone (see [Node state](#node-state)). Until the first tick it is the time the node was built; the first tick comes as the main loop starts, so a reply taken right after start-up can carry a value older than the clock by up to the start-up time. The TUN keys `tun_state`, `tun_name` and `effective_ipv6_mtu` are answered by the IPv6 adapter's status socket; see [IPv6 adapter command catalog](#ipv6-adapter-command-catalog). |
| `show_acl` | — | `allow_file`, `deny_file`, `enforcement_active`, `effective_mode`, `default_decision`, `allow_all`, `deny_all`, `allow_file_entries`, `deny_file_entries`, `allow_entries`, `deny_entries`, and `barred[]`: the peers barred after a redial loop, each with `npub` (`null` when the node no longer holds its key), `node_addr`, `display_name`, `remaining_secs` and `trips` (the bars counted within 24 h of the last one's end, this one included). `enforcement_active` does not mean that unlisted peers are refused; see [Peer ACL state](#peer-acl-state). |
| `show_peers` | — | `peers[]` — per-peer object: `node_addr`, `npub`, `display_name`, `ipv6_addr`, `connectivity` (`connected` or `stale`; see [Peer connectivity](#peer-connectivity)), `link_id`, `authenticated_at_ms` (when the peer was promoted, Unix ms), `last_seen_ms` (when its last authenticated frame arrived, Unix ms), `has_tree_position`, `has_bloom_filter`, `filter_sequence` (the sequence of the last filter accepted from the peer, `0` before any), `direction`, `transport_addr`, `transport_type`, `is_parent`, `is_child`, `tree_depth`, `effective_depth` (`tree_depth + link_cost` — the metric `evaluate_parent` ranks on; `null` when the peer has no coords, or is unmeasured while another peer has an SRTT sample, per the cold-start gate), `stats`, `replay_suppressed` (frames refused as replays since the last session reset, on either receive path), `replay_suppressed_total` (the same since the peer was promoted; no session reset clears it, and a connection that replaces the peer starts a new total), `paths[]` (each path of the link: `transport_id`, `transport`, `transport_type`, `addr`, `state`, `active`, `remote_active`, `role`, `pinned`, `last_rtt_ms`, `min_rtt_ms`, `rtt_samples`, `etx`, `score`; see [Paths](#paths)), `consecutive_decrypt_failures` (frames in a row that failed to authenticate on the active path), `noise`, `current_k_bit`, `mmp`, plus optional `our_session_index` and `their_session_index` (this end's and the peer's index for the current session, eight hex digits, absent while no session is held; each end lists the other's as the peer's), `nostr_traversal` (see [Nostr traversal state](#nostr-traversal-state)), `rekey_in_progress`, `rekey_draining`. |
| `show_links` | — | `links[]` — `link_id`, `transport_id`, `remote_addr`, `direction`, `state`, `created_at_ms`, `stats`. |
| `show_tree` | — | `my_node_addr`, `root`, `root_npub` (bech32 npub of the current tree root), `is_root`, `depth`, `my_coords[]`, `parent`, `parent_display_name`, `declaration_sequence`, `declaration_signed`, `peer_tree_count`, `peers[]`, `stats` (see [Tree counters](#tree-counters)). Each peer: `node_addr`, `display_name`, and, once its coordinates are known, `depth`, `root`, `coords[]` and `distance_to_us` (tree hops from this node; `null` when the peer is under another root, where no tree distance exists). |
| `show_sessions` | — | `sessions[]` — `remote_addr`, `identity` (`proven` once a handshake has authenticated the peer's key, `unproven` before that), `npub` (present only when `identity` is `proven`), `display_name`, `state` (`established`, `initiating`, `awaiting_msg3`, `unknown`), `is_initiator`, `last_activity_ms`, `stats`, optional `mmp`, `current_k_bit`, `is_draining`. |
| `show_bloom` | — | `own_node_addr`, `is_leaf_only`, `sequence`, `leaf_dependent_count`, `leaf_dependents[]`, `peer_filters[]` (each row carries `tree_role`: `parent`, `child` or `none`; and `returns`, what is concluded about a tree child whose filter gives this node's own back: `doubted`, `looped` or `elsewhere`, else `null` ([how it works](../design/fips-bloom-filters.md#child-echo-guard))), `uptree_fill_ratio` (fill ratio of the last filter actually sent to the tree parent), `uptree_estimated_count` (cardinality estimate of that uptree filter — this node's whole subtree under split-horizon, not the mesh; both are `null` for a root node or before the first announce), `stats` (see [Bloom counters](#bloom-counters)). |
| `show_mmp` | — | `peers[]` (link-layer per peer), `sessions[]` (session-layer per session). Each entry includes loss/RTT/ETX/goodput, smoothed values, trends, and `unsent_frames`: frames (link layer) or messages (session layer) the node used a counter for but never sent, because the send failed or the frame was dropped before it. The peer sees those counters as gaps; the loss rate and ETX do not count them as loss, except a counter recorded only after the report covering it was taken, or one past the node's caps on records held; those are still read as loss. |
| `show_cache` | — | `count`, `max_entries`, `fill_ratio`, `default_ttl_ms`, `expired`, `avg_age_ms`, `entries[]` — per-destination coords, depth, age, last-used, optional `path_mtu`. |
| `show_connections` | — | `connections[]` — pending handshakes: `link_id`, `direction`, `handshake_state`, `started_at_ms`, `idle_ms`, `resend_count`, optional `expected_peer`. |
| `show_transports` | — | `transports[]` — `transport_id`, `type`, `state`, `mtu`, `name`, `local_addr`, optional `tor_mode`, `onion_address`, `tor_monitoring`, `stats`, and `interface` for Ethernet transports. `interface` carries `name` (the configured netdev), `presence` (`absent` / `binding` / `present`), `carrier` (whether the link has `IFF_RUNNING`; presence is `IFF_UP`, so a bound interface with no carrier is normal, and only a link of more than one path acts on it), `policy` (`required` / `optional`), `since_secs` (seconds since the interface was last bound or unbound, or since the transport last started: a move between `absent` and `binding` does not restart it), `binds` (successful binds since the transport was created — `1` after a clean start, more means it has rebound) and `failed_attempts` (failed binds since the last success). Absent entirely for every other transport, rather than reported as a permanently-`present` interface named `""`; a UDP instance with `interface` set carries none either. Note that `state` describes the *transport* (`up` once started) and `interface.presence` describes the *socket*: an `up` transport whose interface is `absent` is started and waiting, which is a normal state and not a failure. |
| `show_routing` | — | `coord_cache_entries`, `identity_cache_entries`, `pending_lookups[]`, `pending_tun_destinations`, `pending_tun_packets`, `pending_native_destinations` and `pending_native_datagrams` (outbound native API datagrams held for a destination whose session is not yet up: the destinations with any held, and the datagrams held across them; not counted in `show_native_flows`' `queued`), `recent_requests`, `retries[]`, `forwarding`, `lookup` (request/response sub-counters, described in [metrics.md](metrics.md#lookup); includes `req_deduplicated` — lookups not started because one for the same destination was already pending — and `req_dedup_cache_full`, which is always zero, since a full duplicate-detection cache evicts its oldest entry and counts `req_dedup_evicted`), `discovery` (the same object, a deprecated alias of `lookup`), `error_signals`, `congestion`. |
| `show_identity_cache` | — | `entries[]`, `count`, `max_entries`. Each entry: `node_addr`, `npub`, `display_name`, `ipv6_addr`, `last_seen_ms`, `age_ms`. |
| `show_native_flows` | — | `flows[]`, `listeners[]`, `stats` (the `native` counter family). Each flow: `flow_id`, `peer` (the peer's npub, which is its address; always present, because the flow carries the key its client named or its session authenticated), `peer_addr` (the 16-byte node address in hex — a truncated hash of the same key, kept because it is what `show_sessions` and `show_routing` key on), `local_port`, `remote_port`, `state` (`established` / `pending_accept`), `queued` (datagrams the node is holding for the flow), `age_ms` (time since the flow reached its current state: opened for a flow this node opened, accepted for one taken off a listener, announced for one still pending — accepting a pending flow restarts the clock). Each listener: `local_port`, `backlog`. |
| `show_stats_list` | — | `metrics[]` (each with `name`, `unit`, `scope`), `fast_ring_seconds`, `slow_ring_minutes`, `peer_retention_seconds`. |
| `show_metrics` | — | Flat snapshot of every counter family: `forwarding`, `discovery` (a deprecated alias of `lookup`), `lookup`, `tree`, `bloom`, `congestion`, `errors`, `native` and `dataplane` from the metrics registry, read live, and `handshake`, `session`, `mmp` (`decode_error`, `unknown_peer`) and `transport` (`inbound_cap_exceeded`, `payload_len_mismatch`), which the main loop keeps and publishes each tick, so they are as of the last tick; `show_status`'s `published_at_ms` says when that tick was. Each value is that family's counter snapshot object. Counter-only — gauges/histograms that need the live node are excluded. Served off the main loop. Silent-rejection sites classify their reason as a typed `RejectReason` and increment the matching per-family counter exposed here — see [Rejection reasons](#rejection-reasons). |
| `show_stats_history` | `metric` (req), `peer` (req for per-peer metrics), `window` (`<N>s` / `<N>m` / `<N>h`, default `10m`), `granularity` (`1s` / `1m`, default `1s`) | A single `Series`: `metric`, `unit`, `granularity_seconds`, `values[]`. |
| `show_stats_all_history` | `peer` (optional npub), `window`, `granularity` | `granularity_seconds`, `window_seconds`, `peer`, `series[]` (one per metric). |
| `show_stats_peers` | — | `peers[]`, `count`. Each entry: `npub`, `node_addr`, `display_name`, `is_active`, `first_seen_secs_ago`, `last_contact_secs_ago`. |
| `show_stats_history_all_peers` | `metric` (req per-peer name), `window`, `granularity` | `metric`, `unit`, `granularity_seconds`, `window_seconds`, `peers[]` (each with `node_addr`, `display_name`, `is_active`, `values[]`). |

The schema of each query response is pinned by snapshot tests in
`crates/fips/src/control/snapshots/`; intentional schema changes regenerate those
fixtures.

### Field reference

The values below are what the read-only queries, `bloom_find` and the path
commands report, and how to read them.

#### Node state

The node binds its control socket only once start-up has finished, so
`show_status` `state` is one of the values below. When the drain ends, the
commands its main loop serves are answered with the error
`node shutting down`. The read-only queries served off the main loop,
`show_status` among them, go on answering until the drain ends, with
the state last published: normally `draining`, or the state from before
the drain when the drain ended before the node's next once-a-second
update. When the drain ends, the receive loop removes the control socket
and the IPv6 adapter's status socket before it returns, so `fipsctl` finds
no socket in the last moments of a shutdown. `show_status`'s
`published_at_ms` says when that state was published. It stops advancing
once the drain ends, as the sockets go, so a frozen value from a socket
that still answers means a stalled main loop.

| `state` | Meaning |
| ------- | ------- |
| `running` | Everything configured came up, and no interface the node waits on is missing. |
| `degraded` | The node is serving, through at least one transport, but something configured is missing now. The causes are in the table below. |
| `faulted` | Every transport that came up has since stopped listening, so no new session can come in. The node still sends. A session over a TCP, Tor or Bluetooth connection goes on, and so does one with a UDP peer that the node has a connected socket for, which it opens on Linux and macOS. On any other, over Ethernet or over UDP elsewhere, the node hears nothing more, and it drops the peer after `node.link_dead_timeout_secs`. It does everything it did as `running`; only what it reports changes. It lasts until the daemon restarts. |
| `draining` | A graceful stop has sent Disconnect to every peer and is waiting, at most `node.drain_timeout_secs`, for the links to clear. |

A start in which no transport comes up never reaches the socket. The node
logs `Node start failed: no operational transports came up` at warn and
stops what did start, and the daemon logs `Failed to start node` at error
and exits with status 1.

`degraded` is a level, not a latch: health is worked out again at every
change, so a missing interface that comes back returns the node to
`running`. Anything that failed or ended, rather than went missing, keeps
the node `degraded` until it restarts, and so does a transport that stopped
listening; when no other transport is left, the state is `faulted` instead. A
transport whose interface is missing has not stopped listening, so a node
whose only transport waits for its interface is `degraded`. A node that comes up degraded logs
this line at warn, with `degraded_children` and `absent_interfaces` naming
what is missing (one line in the log, wrapped here):

```text
Node started DEGRADED: one or more configured optional children failed to
start, or a configured interface is absent
```

A change after start is not logged as a change of state; the line for its
cause is what names it. The causes:

| Cause | Lasts | Log lines that name it |
| ----- | ----- | ---------------------- |
| A configured transport failed to start while another came up. | until restart | warn `Transport failed to start`, with `transport_type`, the instance `name` and `error` |
| A transport's listening task ended while the node ran. This is a fault in the daemon. A transport that only dials (Nym, TCP with no `bind_addr`, Tor outside `directory` mode, Bluetooth with `accept_connections: false`) has no such task. | until restart | warn `Transport stopped listening: its task ended`, once for each transport, with `transport_id`, `transport_type` and the instance `name`. `show_transports` goes on showing it `up`, since it still sends; which of its sessions go on is as for `faulted` above. The state is `faulted` when it was the only transport up, or the last, and `degraded` otherwise. |
| A crypto worker pool (Unix) started with fewer workers than configured, or lost a worker while running. | until restart | warn `Crypto worker pool started with fewer workers than configured`, or warn `Crypto worker thread exited`, with `pool` (`encrypt` or `decrypt`), `live` and `configured` |
| Nostr rendezvous (`node.rendezvous.nostr.enabled`) failed to start, or ended while running. | until restart | warn `Failed to start Nostr overlay discovery`. An end while running is found by a check every 2 seconds, and the node logs no line of its own for it. |
| LAN rendezvous (`node.rendezvous.lan.enabled`) failed to start, as it does when no UDP transport is up, or ended while running. | until restart | debug `LAN mDNS discovery not started`, so at the default log level only the start-up summary above names it. An end while running is logged as for Nostr. |
| The TUN (`tun.enabled`) failed to open, or a TUN thread ended. | until restart | warn `Failed to initialize TUN, continuing without it`; error `TUN read error` before a reader thread ends on a read error (none for the error a deleted interface gives); a writer thread that ends logs nothing, and error `TUN write error` is one packet not written, with the thread going on and the node not degraded by it; error `Supervised child panicked; reporting its exit` for a thread that panicked |
| The DNS responder (`dns.enabled`) failed to start, or its task ended. | until restart | warn `Failed to start DNS responder`, warn `Invalid dns.bind_addr; DNS responder not started`, or warn `DNS responder not started: the node has not attached the IPv6 adapter`; error `Supervised child panicked; reporting its exit` for a task that panicked |
| An Ethernet interface with `optional: false`, the default, is missing at start or goes away, is present and will not bind, or keeps losing each binding as soon as it is made. | until it binds again, and for the last case until a binding lasts | info `Ethernet interface absent; waiting for it to appear` at start; warn `Ethernet interface detached` while running; error `Ethernet interface is present but will not bind; retrying` at the first failed bind of a run of them; warn `Ethernet binding keeps dying immediately after binding; backing off and holding health until one lasts`; error `Ethernet interface still missing past the bring-up window; node is degraded until it returns` once after 10 seconds, whether the interface is missing or will not bind. It clears with info `Ethernet interface recovered` or `Ethernet interface stable again`. An `optional: true` interface never degrades the node. |
| A UDP instance with `interface` set has no socket, because the interface is missing at start or goes away, or came back and will not bind. | until it binds again | info `UDP interface absent; waiting for it to appear` at start; warn `UDP interface detached`, with `reason`, while running; error `UDP interface is present but will not bind; retrying` at the first failed bind of a run of them. A bind that fails at start on an interface that is there fails the transport instead, as in the first row. It clears with info `UDP interface bound`. A UDP instance has no `optional` setting, so its absence always degrades the node. |

`show_transports` shows the Ethernet cases as `interface.presence`. It shows
no presence for a UDP instance, so a node degraded only by a missing UDP
interface is found from these log lines.

#### Peer ACL state

`show_acl` reports the peer ACL in force. To find out whether the node is
closed to peers its files do not name, read `default_decision`.

| Key | Meaning |
| --- | ------- |
| `default_decision` | What happens to a peer named in neither file: `allow` or `deny`. It is `deny` only when `peers.deny` holds `ALL` and `peers.allow` does not. |
| `enforcement_active` | Whether either file has at least one valid entry, `ALL` included. `true` does not mean that unlisted peers are refused, or that any peer is: it is `true` with only a `peers.allow`, which refuses nobody. |
| `effective_mode` | Which kinds of entry the two files hold together. The values, and what each means for a peer named in neither file, are in [Check which unknown nodes can link to you](../how-to/diagnose-reachability.md#check-which-unknown-nodes-can-link-to-you). |

How the files are evaluated is in [security.md](security.md#peer-acl).

#### Peer connectivity

`show_peers` `connectivity` is `stale` when nothing authenticated has been
heard from the peer for longer than `node.heartbeat_interval_secs` (taken as
at least 1 second), counted from `last_seen_ms` to the node's current Unix
time. Otherwise it is `connected`. It is computed from those two times rather
than stored, so a peer moves between the two with no event and no log line.

#### Paths

Each entry of `show_peers` `paths[]`, and of `path_show` `paths[]`, is one
path of the peer's link: a local transport and the peer's address on it.

| Key | Meaning |
| --- | ------- |
| `transport_id` | The local transport's numeric id. Ids are given out as the node creates its transports, so they can differ after a restart; see [`fipsctl path`](cli-fipsctl.md#path-what). |
| `transport` | The transport's instance name, or `null` for an unnamed instance. |
| `transport_type` | `udp`, `tcp`, `ethernet`, `tor`, `nym` or `ble`. |
| `addr` | The peer's address on that transport. |
| `state` | `probing`, `live`, `suspect` or `dead`; below. |
| `active` | Whether this node sends on the path. One path of a link is active at a time. |
| `remote_active` | Whether the peer said, in its latest probe or answer on the path, that it sends on it. |
| `role` | The transport's `role` setting: `preferred`, `normal`, `backup` or `never`; below. |
| `pinned` | Whether the operator's pin names the path, whether or not the pin is in force. |
| `last_rtt_ms`, `min_rtt_ms` | The latest round trip, and the least in the measuring window. `null` before the first. |
| `rtt_samples` | Round-trip samples in the window. |
| `etx` | The smoothed expected transmission count. |
| `score` | The path's score, lower being better; `null` until it has a round trip. |

`path_show` adds `path_id` (this node's identifier for the path), `acked`
(proven, by binding or by an answered probe), `heard_ms_ago` (the age of the
latest authenticated frame on it, `null` before one), `unanswered`
(consecutive probes not answered since its state last changed), `mtu` (the
largest probe and answer that both got through, `null` before one),
`rx_frames` and `rx_bytes` (the authenticated frames and bytes counted to
it, modulo 2^32) and `auth_failures` (frames on it that failed to
authenticate since its last authentic one).

Path `state`:

| `state` | Meaning |
| ------- | ------- |
| `probing` | Created, or brought back from Dead by the peer's probe, its carrier's return or its rediscovery, and not yet proven in this node's direction by an answered probe since. |
| `live` | Proven in this node's direction, and able to carry the link. |
| `suspect` | Was Live; its recent probes have gone unanswered, its transport lost carrier, or, on a link of more than one path, a send on it failed because the address was unreachable or the path's connection had gone. |
| `dead` | Given up on. It is still held, and still counts toward the path limits, until it is discarded to make room or its grace ends. |

Path `role`:

| `role` | Meaning |
| ------ | ------- |
| `preferred` | Carries the link whenever it is Live and scores within the switch margin of the best path. |
| `normal` | The default. Ranked by score. |
| `backup` | Carries the link only while no `normal` or `preferred` path is Live, or while a pin names it. |
| `never` | No new path is made on it; a path held on it from before ranks last. |

A change of active path is logged at info as `Path switched`, with `peer`,
`from` (the old path's address, or `none`), `to`, `transport_id` (the new
path's transport) and `why`:

| `why` | Meaning |
| ----- | ------- |
| `mandatory` | The active path became Suspect or Dead, and another path was better placed to carry the link. The link moves at once, with no dwell. |
| `handover` | The active path was discarded, because its interface went away or its transport was removed, and another path took its place. With no active path left to leave, the line reads `from=none`. |
| `discretionary` | The active path is Live and another Live path is better. One whose role puts it in a higher tier, as a `normal` path is over a `backup` one, moves the link at once. Otherwise it must stay better for the whole switch dwell: able to carry a FilterAnnounce where the active path cannot, `preferred` where it is not, on a faster known medium, or better scored by the switch margin, or by any amount when it is the path a `mandatory` switch left. |
| `pinned` | The operator's pin names a Live path other than the active one. The link moves at once. |

[configuration.md](configuration.md#multipath-nodepath) has the margin, the
dwell and `role`, and
[fips-multi-path-switchover.md](../design/fips-multi-path-switchover.md) the
design.

#### Nostr traversal state

`show_peers` `nostr_traversal` is this node's record of NAT traversals to the
peer through Nostr rendezvous. Every row carries it, with zeros and `null`s
when Nostr rendezvous is off or the node holds no record for the peer. The
node keeps records for at most
`node.rendezvous.nostr.failure_state_max_entries` peers, and past that drops
the one whose last failure is oldest, which clears its streak and cooldown.

| Key | Meaning |
| --- | ------- |
| `consecutive_failures` | Traversal failures in a row since the last success. A success, as initiator or responder, sets it to 0. So can the advert fetch the node makes at each retry of the peer and when the streak reaches `node.rendezvous.nostr.failure_streak_threshold`: when it finds a newer advert from the peer, when it finds none from the peer at all and drops the cached one, and, unless a cooldown is running, when no relay answers it. A protocol mismatch sets it to at least that threshold. |
| `cooldown_until_ms` | When the current cooldown ends, Unix ms, or `null`. Each failure once the streak has reached the threshold sets it `node.rendezvous.nostr.extended_cooldown_secs` ahead, and a protocol mismatch sets it `protocol_mismatch_cooldown_secs` ahead. A further mismatch while that mismatch cooldown is still running does not extend it: the value stays at the later of its current setting and that cooldown's end. |
| `in_cooldown` | Whether `cooldown_until_ms` is set. The node does not clear it when the time passes, only when `consecutive_failures` is set to 0 as above, so compare `cooldown_until_ms` with the current time to tell whether the cooldown is still running. |
| `last_observed_skew_ms` | The peer's clock less this node's, in ms, estimated from the peer's last answer to an offer; positive when the peer's clock is ahead. `null` before one. It is kept across a success. |

#### Tree counters

`show_tree` `stats` counts spanning-tree announces since the node started:

| Counter | Counts |
| ------- | ------ |
| `received` | TreeAnnounces received. |
| `decode_error` | Received announces that did not decode. |
| `unknown_peer` | Announces from a node that is not an active peer. |
| `addr_mismatch` | Announces whose declaration names another node than the sender. |
| `sig_failed` | Announces whose declaration signature did not verify. |
| `ancestry_invalid` | Announces whose ancestry is not well formed. |
| `stale` | Announces no fresher than the one held for that peer. |
| `accepted` | Announces stored. |
| `loop_detected` | Times the parent's ancestry was found to contain this node, a loop, and the node became root for want of another parent. When that ancestry ends at this node itself and no peer names a smaller root, becoming root counts in `parent_switches` instead. |
| `ancestry_changed` | Times the parent stayed the same and the path through it to the root changed. |
| `parent_switches` | Times this node changed its parent, or made itself root, other than by a loop drop that `loop_detected` counts or by a parent loss. |
| `parent_losses` | Times the parent was removed as a peer. |
| `flap_dampened` | Times flap dampening started holding back discretionary parent changes. |
| `sent` | Announces sent. |
| `rate_limited` | Announces held back by the per-peer send limit and sent later. |
| `send_failed` | Announces the link refused to send; each is retried later. |
| `outbound_sign_failed` | Times this node could not sign its own declaration. |

#### Bloom counters

`show_bloom` `stats` counts FilterAnnounces since the node started. A
refused announce leaves the peer's stored filter and sequence as they were.

| Counter | Counts |
| ------- | ------ |
| `received` | FilterAnnounces received. |
| `decode_error` | Announces that did not decode, other than for their size class. |
| `non_v1` | Announces refused for a size class or a hash count other than version 1's. |
| `invalid` | Always 0. The check it counted can no longer fail; the key is kept so a series read across versions does not break. |
| `unknown_peer` | Announces from a node that is not an active peer. |
| `stale` | Announces whose sequence is not above the one held for the peer. |
| `fill_exceeded` | Announces whose false-positive rate is above `node.bloom.max_inbound_fpr`. |
| `child_role_rejected` | Always 0. The announces it counted are stored now and counted in `child_returns`; the key is kept so a series read across versions does not break. |
| `child_returns` | Announces from a tree child that return the filter this node last sent it, or one sent a few sends before. While a child's filters are returns, a later one that still claims this node's side of the tree counts too, even if it holds less of what was sent. They are stored, and counted in `accepted` too. |
| `child_pauses` | Pauses in merging what comes from tree children with a loop below them. |
| `accepted` | Announces stored. |
| `sent` | Announces sent. |
| `debounce_suppressed` | Send attempts the per-peer debounce turned away; a pending update goes on a later tick. |
| `send_failed` | Sends the link refused; each is retried on a later tick. |

#### Filter membership

`bloom_find` tests a list of node addresses against every filter the node
holds of its peers and the one it last sent to each. It changes nothing. A
request and its answer, wrapped and shortened here:

```json
{"command": "bloom_find", "params": {"addresses": [
  "00112233445566778899aabbccddeeff", "ffeeddccbbaa99887766554433221100"]}}
```

```json
{
  "own_node_addr": "5f0c...",
  "addresses": ["00112233445566778899aabbccddeeff", "ffeeddccbbaa99887766554433221100"],
  "peer_filters": [
    {
      "peer": "9a41...", "display_name": "hydra",
      "tree_role": "child", "returns": "doubted", "merged": "kept",
      "received": {"set_bits": 1210, "num_bits": 8192, "hash_count": 5, "holds": [0, 1]},
      "kept": {"set_bits": 45, "num_bits": 8192, "hash_count": 5, "holds": [1]},
      "sent": {"set_bits": 1175, "num_bits": 8192, "hash_count": 5, "holds": [0]}
    }
  ]
}
```

`addresses` repeats what was asked as hex node addresses, in the request's
order. Every `holds` lists positions in it, from 0. `peer_filters` has one row
for each peer, in the order of their addresses. Every key is always present;
`null` stands for a filter the node does not have.

| Key | Meaning |
| --- | ------- |
| `peer`, `display_name`, `tree_role`, `returns` | As in `show_bloom`. |
| `received` | The latest filter accepted from the peer, as it came. This is the one lookups are matched against, whatever is merged. |
| `kept` | For a child whose latest filter gives this node's own back (`returns` is not `null`): its last filter that did not, whether or not it is merged. `null` also when the child had sent none before, when the node has dropped it as too old, or when the node found the latest filter to be a return only some time after it came, as for a child that left and came back. So `null` does not show that the child never sent an honest filter. |
| `sent` | The last filter this node sent the peer. What a node sends differs for each peer, since it leaves out what it merges of that peer, so these are this node's own outgoing filters, one for each peer. The node also remembers up to three earlier ones for each, which are not reported. The peer may not hold it: it can still be on its way, or the peer may have refused it. |
| `merged` | What of the peer goes into the filters this node sends to others now: `received`, `kept`, `address` (the peer's own address alone, in a pause or at the limit), or `null` for nothing, as for a peer outside the tree. See [how children that return a filter are treated](../design/fips-bloom-filters.md#child-echo-guard). |
| `set_bits`, `num_bits`, `hash_count` | The filter's set bits, its size in bits, and its number of hash functions. |

An address missing from `holds` was never put into that filter. One that is
listed **can be a false positive**: the filter then claims it only because
other addresses set the same bits. The chance of that for one address is
about

```text
(set_bits / num_bits) ^ hash_count
```

so of `n` addresses that are not in the filter, about `n` times that many are
listed all the same. At 1,210 of 8,192 bits it is 0.00007, or about one
address in 14,000; at 4,096 bits, half of them, it is 0.03, or about 128 of
4,096 addresses. To tell whether a count means anything, compare it with that
number, or ask about as many random addresses in the same request and compare
with how many of those are listed. Filters merged from one another share their
false positives, so an address listed for several of them is no surer than one
listed for the first.

The main loop handles no packets while it works on the answer. Give hex node
addresses in a long list, as `fipsctl` does whatever it is given: decoding an
npub takes several times as long as testing it in every filter of a dozen
peers, and for 4,096 npubs it takes some tens of milliseconds on a desktop
processor, more on a small one.
The time also grows with the number of peers and with how full the filters
are: at a hundred peers, 4,096 addresses take some tens of milliseconds even in
hex. Ask a busy node with many peers in several smaller lists.

| Message | Cause |
| ------- | ----- |
| `missing params for bloom_find` | No `params`. |
| `missing 'addresses' parameter` | No `addresses`, or one that is not a list. |
| `too many addresses: <n>, at most 4096 in one request` | Split the list over several requests. |
| `addresses[<i>]: <reason>` | The entry at position `i`, from 0, is not a string, is an npub that does not decode, or is neither an npub nor 32 hex digits. Nothing is answered for the others. |

#### Times and ages

A key that names a moment, such as `authenticated_at_ms`, `last_seen_ms`,
`created_at_ms`, `started_at_ms`, `last_activity_ms`, `last_used_ms`,
`initiated_ms`, `retry_after_ms` or `cooldown_until_ms`, is a Unix time in
milliseconds.

`show_cache`, `show_routing` and `show_native_flows` measure their entries
on the node's monotonic clock. Each `age_ms` there is a monotonic age, and
each time shown beside it is the current Unix time less that age, so a step
of the system clock (an NTP correction, a manual set, a resume from suspend)
moves the times they show and not their ages. `path_show` `heard_ms_ago` is
monotonic too. Every other age or idle time, such as `show_identity_cache`
`age_ms`, `show_connections` `idle_ms` and the reading behind
`connectivity`, is the difference of two Unix times and moves with a step.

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

A peer whose redials keep replacing its peering is barred, by either of
two rules. By the split-session rule, on the third replacement in a row
while none of its end-to-end traffic could be read, the node refuses the
next. By the alternating-transport rule, on the fifth replacement in a row
that moved the peer onto a transport its link was not on, each within 10
minutes of the last, the node refuses the sixth, whatever the peer's
end-to-end traffic shows; a replacement on a transport the link was
already on, or a redial adopted onto the held link, starts that count
again. Either way the node disconnects the peer and refuses the peer's
msg1s, the msg2s answering this node's dials to it, and this node's own
dials to it (`AccessDenied`) for 30 minutes, doubling for each bar within
24 h of the last up to 8 hours. The trip is logged at warn (`Redial loop
detected: disconnected the peer and refusing its connections`), whose
`rule` field names the rule that tripped (`split-session` or
`alternating-transports`), and counted in `handshake.redial_loops` and in
`handshake.split_loops` or `handshake.alternating_loops`. The debug line
for a replacement (`Redial proven by the peer's frame, replacing the
peering`) carries `alternating`, the length of the alternating count after
it. Each refusal is counted in `handshake.barred` (the Handshake family's
`Barred` reason). `show_acl` lists the barred peers and `unbar` clears a
bar; neither says which rule raised it. Bars are held in memory only, so
a restart of the daemon clears them.

### Mutating commands

| Command | Required params | Behaviour |
| ------- | --------------- | --------- |
| `connect` | `npub` (bech32), `address` (transport endpoint), `transport` (`udp`, `tcp`, `tor`, `nym`, `ethernet`, or `udp/<instance>`) | Asks the node to dial the peer over the named transport. A bare type is dialled on a running transport of that type; `udp/<instance>` only on the UDP instance configured under that name, running with a socket of the address's family (a dual-stack `[::]` socket also takes an IPv4 address), and with a numeric `ip:port` address. Only `udp` takes an instance. When the type is not `udp`, or the named instance cannot carry the address, the address is not dialled and no other instance is used in its place: the command fails, or succeeds without dialling, with `detail` `peer live, not dialled` for a peer whose link is live and with `refreshed` `false` and no `detail`, as a new dial reports, while a dial to the peer is already in flight. The rule and the error text are in [`fipsctl connect`](cli-fipsctl.md#connect-peer-address-transport). Returns the API result on success or an error string on failure. |
| `disconnect` | `npub` (bech32) | Asks the node to drop the link to the named peer. |
| `unbar` | `npub` (bech32) | Clears the peer's redial-loop bar: its msg1s are answered and the node dials it again, a configured peer at once. The count of its bars is kept, so a loop within 24 h escalates. `data`: `npub`, `unbarred` (`true`). Fails with `peer not barred: <npub>` when no bar runs. |
| `bloom_find` | `addresses` (list of node addresses, each an npub or 32 hex digits, at most 4,096) | Which of the Bloom filters this node holds contain each address: a read, served here because the published state carries the filters' sizes and counts and not the filters. `data`: `own_node_addr`, `addresses[]` and `peer_filters[]`; see [Filter membership](#filter-membership). |
| `path_show` | `npub` (bech32) | A peer's paths at this instant: a read, served here because it needs the path machines. `data`: `peer`, `enabled`, `capable`, `link_cost`, `link_cost_held`, `pin` (`null`, or `transport_id`, `transport`, `addr` and `in_force`), and `paths[]`, each a `show_peers` path with `path_id`, `acked`, `heard_ms_ago`, `unanswered`, `mtu`, `rx_frames`, `rx_bytes` and `auth_failures`. |
| `path_pin` | `npub` (bech32), `transport` (instance name or numeric id); optional `address` | Pins the link to the transport, or with `address` to one path on it. `data`: `pinned`, the pin as the node holds it after the request, read the same way as `path_show`'s `pin`: `transport_id`, `transport` (the instance name, `null` for an unnamed instance), `addr` (`null` for a pin of the whole transport) and `in_force` (`true` while a Live, acknowledged path the pin names is held; `false` while the pin is kept but suspended). `pinned` is `null` only for a link that has no path machine yet, or one whose last path the node has just given up and is about to close. A pin that is not in force is still a success. Refused with multipath disabled. How long a pin lasts is in [`fipsctl path`](cli-fipsctl.md#path-what). |
| `path_unpin` | `npub` (bech32) | Clears the pin. `data`: `pinned`, `null`. Refused with multipath disabled. |
| `probe_start` | `npub` (bech32) | Admits a diagnostic probe job and returns immediately. `data`: `probe_id`, `npub`, `node_addr`, `display_name`, `budget_ms`. |
| `probe_poll` | `probe_id` (integer) | Reports a probe's progress. `data`: `state` (`running` / `done`) and `report`. A terminal job is removed on the poll that observes it, so the report is delivered once. |
| `probe_cancel` | `probe_id` (integer) | Runs the probe's terminal actions immediately, without the teardown grace tick. |

The three path commands check their parameters in this order, and refuse
with these messages:

| Message | Cause |
| ------- | ----- |
| `missing 'npub' parameter` | No `npub`, or one that is not a string. |
| `missing 'transport' parameter` | `path_pin` with no `transport`, or one that is not a string. Checked before the npub is decoded. |
| `invalid npub '<npub>': <reason>` | The npub does not decode. |
| `peer not found: <npub>` | The node holds no active peer with that key. |
| `multipath is disabled on this node` | `path_pin` or `path_unpin` on a link running with multipath off (`node.path.enabled: false`). `path_show` still answers, with `enabled: false`. |
| `transport name '<name>' is shared by transports <id> (<type>), ...; give one by id` | `path_pin` named an instance name that more than one transport carries: names are per transport type, so a UDP and an Ethernet instance can share one. A name that is itself the id of one of them selects that one. |
| `transport not found: <name>` | `path_pin` named neither a running transport's instance name nor its numeric id. |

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
request line, one response line, a 4096-byte request limit,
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
(`fips`), or mode `0700` without that group, and logs `IPv6 adapter
status socket listening`. The adapter's path is 8 bytes longer than the
control socket's, so a control socket path within 8 bytes of the Unix
socket path limit (107 bytes on Linux) binds while the adapter's cannot:
the daemon logs a warning and runs without the adapter's socket, and
`fipsctl` and `fipstop` then show `disabled`, `-` and `0` for the TUN
keys. A client given a symlink to the control socket follows it to the
real socket before deriving the adapter's path
(`fips::config::ipv6tun_client`), so it reaches the adapter beside the
real socket.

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
