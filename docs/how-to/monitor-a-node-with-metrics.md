# Monitor a Node with Metrics

This guide sets up unattended monitoring of a node: what to poll, how
to turn the daemon's counters into rates, and which readings deserve
an alert. Every counter is described in
[../reference/metrics.md](../reference/metrics.md); this page only
picks from it.

The daemon answers queries on its local control socket. It pushes
nothing and has no HTTP endpoint, so a collector on the same host
polls it, with `fipsctl` or by
[writing to the socket itself](../reference/control-socket.md#driving-the-socket-directly).
To look at a node by hand, use
[`fipstop`](../reference/cli-fipstop.md) instead.

## Before you start

- Run the collector as root, or as a member of the `fips` group
  (`sudo usermod -aG fips <user>`, then log in again or restart the
  collector's service).
- The examples use `jq`, which FIPS does not install.

## Step 1: Poll the node's health

```sh
fipsctl show status | jq '{version, state, tun_state, peer_count,
  uptime_secs, lag_ms: (now * 1000 - .published_at_ms | floor)}'
```

```json
{
  "version": "0.6.0 (rev 1a2b3c4d5e)",
  "state": "running",
  "tun_state": "active",
  "peer_count": 3,
  "uptime_secs": 86412,
  "lag_ms": 431
}
```

These readings say whether the node works at all, so alert on them
first:

<!-- markdownlint-disable MD013 -->
| Reading | What it means | Next step |
| ------- | ------------- | --------- |
| `fipsctl` exits `1` | The daemon is stopped or still starting, or you may not use the socket. The error is on stderr | The service manager's status, then [the log](manage-daemon-logs.md) |
| `state` is `degraded` | Something configured is missing or has failed | [Find out why a node is degraded or faulted](diagnose-reachability.md#find-out-why-a-node-is-degraded-or-faulted) |
| `state` is `faulted` | Every transport has stopped listening, so no new session can come in | The same section: keep the log, then restart the daemon |
| `tun_state` is not `active`, on a node with `tun.enabled: true` | The node has no IPv6 adapter | [troubleshoot-tun.md](troubleshoot-tun.md) |
| `peer_count` is below what the node should have | Links are down | [diagnose-reachability.md](diagnose-reachability.md) |
| `lag_ms` keeps growing | The daemon's main loop has stalled. It publishes once a second, so up to about 1000 is normal | Keep the log, then restart the daemon |
| `uptime_secs` is lower than last time | The daemon restarted | The log from before the restart |
<!-- markdownlint-enable MD013 -->

## Step 2: Collect the counters

`fipsctl stats metrics` prints every counter family as one JSON object.
Most collectors want one name and value per line:

```sh
fipsctl stats metrics | jq -r 'del(.discovery) | to_entries[]
  | .key as $family | .value | to_entries[]
  | "\($family).\(.key) \(.value)"'
```

```text
bloom.accepted 41
bloom.child_returns 0
bloom.debounce_suppressed 0
```

`discovery` is left out because it repeats `lookup` under its old name.

Each transport keeps counters of its own, which are not in that
output:

```sh
fipsctl show transports | jq -r '.transports[]
  | "\(.type).\(.name // .transport_id)" as $id
  | .stats | to_entries[] | "transport.\($id).\(.key) \(.value)"'
```

Two of them, `pool_inbound` and `pool_outbound` on TCP and Tor, are the
number of connections open now. Store them as gauges and leave them out
of the rates in Step 3.

Name your transport instances if you have several of one type. An
unnamed one is known only by its `transport_id`, which can change at a
restart.

Polling every 15 to 60 seconds is enough. The queries are answered
without waiting for the main loop, so polling does not slow the node
down.

## Step 3: Turn counters into rates

Counters only rise, and start again from zero when the daemon starts.
Alert on the change between two polls, never on the total, and drop
the interval in which `uptime_secs` fell. Most time-series databases
do both for you.

To see by hand what is moving now, print what changed in a minute:

```sh
fipsctl stats metrics > before.json; sleep 60
fipsctl stats metrics > after.json
jq -n --slurpfile a before.json --slurpfile b after.json '
  $a[0] as $a | ($b[0] | del(.discovery)) as $b
  | reduce ($b | paths(numbers)) as $p ({};
      (($b | getpath($p)) - ($a | getpath($p) // 0)) as $d
      | if $d == 0 then . else .[$p | join(".")] = $d end)'
```

```json
{
  "forwarding.delivered_bytes": 48210,
  "forwarding.delivered_packets": 212,
  "tree.stale": 3
}
```

## Step 4: Choose what to alert on

Alert when one of these keeps rising for several minutes. A single
step, or a short burst when a peer comes or goes, is rarely a fault.

<!-- markdownlint-disable MD013 -->
| Counter | Points at | Next step |
| ------- | --------- | --------- |
| A transport's `kernel_drops`; `congestion.kernel_drop_events` counts the onsets | Socket buffers too small, or a node that cannot read fast enough | [tune-udp-buffers.md](tune-udp-buffers.md) |
| `dataplane.decrypt_queue_full` | A node short of CPU for its traffic | Give it more CPU, or fewer peers |
| `dataplane.unknown_index` | A peer sending on a link session this node does not hold | [Check both ends hold the same link session](diagnose-reachability.md#check-both-ends-hold-the-same-link-session) |
| `forwarding.drop_send_error_packets` | A failing link toward a next hop | `fipsctl show peers`, and the transport's `send_errors` |
| `forwarding.drop_mtu_exceeded_packets`, `errors.mtu_exceeded`, a UDP transport's `recv_truncated` | A link too narrow for what is sent to it | [diagnose-mtu-issues.md](diagnose-mtu-issues.md) |
| `tree.send_failed`, `bloom.send_failed` | A link that refuses this node's announcements, often for its MTU | [diagnose-mtu-issues.md](diagnose-mtu-issues.md#announcements-refused-as-too-large) |
| `tree.parent_switches`, `tree.parent_losses`, `tree.flap_dampened` | An unstable link to the tree parent | `fipsctl show tree` for the parent, then that peer's loss and round trip |
| `lookup.resp_timed_out`, compared with `lookup.req_initiated` | Destinations that cannot be found | [diagnose-reachability.md](diagnose-reachability.md) |
| `handshake.max_peers` | The node is at `node.limits.max_peers` | Raise the limit, and [the file-descriptor limit](tune-file-descriptors.md) with it |
| `session.table_full`, `session.half_open_full` | The session table, or its share for unfinished setups, is full | [Session not admitted](diagnose-reachability.md#session-not-admitted) |
| `handshake.redial_loops` | A peer was barred for looping | `fipsctl acl show` names it |
| A `native.drop_*` counter, if programs here use the native API | A client that is not reading, or a limit reached | [The drop causes](../reference/native-api.md#the-drop-causes-and-what-they-mean) |
<!-- markdownlint-enable MD013 -->

Set each threshold from the node's own history: a relay with a hundred
peers has a higher background than a laptop with one.

Leave these out of alerts. They rise on a healthy node:

- `tree.stale`, from regular re-announcements
- `lookup.req_own_loopback` and `lookup.resp_unsolicited`, from how
  lookups are flooded
- `errors.broken_link_mismatch` and `errors.broken_reporter_mismatch`,
  from paths that differ in the two directions
- `session.pending_replaced`, about once an hour per session

## Step 5: Look back without a collector

The daemon keeps a short history in memory: one sample a second for an
hour, and one a minute for a day. It is lost at a restart.

```sh
fipsctl stats list
fipsctl stats history peer_count --window 1h --plot
fipsctl stats history loss_rate --peer <peer> --window 24h --granularity 1m
```

`<peer>` is an npub or a name from the hosts file. `stats list` names
every series and says whether it belongs to the node or to a peer.

## See also

- [../reference/metrics.md](../reference/metrics.md): every counter,
  and what a sustained rate of it means
- [../reference/transports.md](../reference/transports.md):
  per-transport counters
- [../reference/control-socket.md](../reference/control-socket.md):
  the other queries, and their fields
- [manage-daemon-logs.md](manage-daemon-logs.md): the log lines behind
  the counters
