# Diagnose Reachability

"Can this node reach that one, by what route, and if not, why not?" is
a question about a path, and most of `fipsctl show` answers questions
about links. `fipsctl show peers` lists the nodes this one has a direct,
authenticated link to. A destination reached through a relay or any
other forwarding node never appears there, and the peer row of the relay
that carries its traffic says nothing about where that traffic went.
This guide starts from the path-shaped question and works back to the
link that explains the answer.

For the probe's full output and its JSON report, see
[`fipsctl probe`](../reference/cli-fipsctl.md#probe-target) in the
reference.

## Start with `fipsctl probe`

```sh
fipsctl probe <npub-or-hostname>
```

Replace `<npub-or-hostname>` with the target's npub or a name from the
hosts file. The probe runs five stages in order and reports a verdict for each, so
the first stage that fails tells you where to look:

| Stage that fails | What it means | Where to look next |
| ---------------- | ------------- | ------------------ |
| **bloom** | No LookupRequest went out. Read the reason: the mesh may not know the address, or this node may have held the request back. | See the reasons below. On a miss, see [Check that you have the right npub](#check-that-you-have-the-right-npub), then [Check the target's own link](#check-the-targets-own-link). |
| **discovery** | A peer's filter claims the address, but no LookupResponse came back. | The target, or a node between you, is not answering. A filter can claim an address nobody holds any more, so check the npub as for a bloom miss. Run the probe from the forwarding node (for example the relay) to split the path. |
| **path** | No next hop could be selected, or the two nodes are in different spanning trees. | Different trees means a partition, unless the session stage below succeeds: the comparison uses cached coordinates for the target, which can predate a root change. Otherwise this stage is a local computation that contacts nothing, and a session can still succeed; read the session stage before acting on it. |
| **session** | The route was found but the end-to-end Noise handshake did not complete. | Handshake traffic is lost in one direction or both, or the target no longer holds the key. A rerolled identity rarely shows up here; see below. |
| **rtt** | The session is up but no round-trip time was measured. | Read the reason: most of them are not loss. |

A failed stage prints a short explanation after its verdict, and
`--json` carries the same finding as the stage's `reason`. The ones
that change what you do next:

| Stage | `reason` | The CLI prints | What to do |
| ----- | -------- | -------------- | ---------- |
| bloom | `bloom_miss` | no peer filter holds this address | The mesh has not heard of the target: it is down, partitioned, or no longer the node you think it is. |
| bloom | `bloom_miss`, for a target in this node's `peers` list | no peer filter holds this address | This node may have stopped dialling it. See [Check that a configured peer is still dialled](#check-that-a-configured-peer-is-still-dialled). |
| bloom | `backoff_suppressed` | held down by lookup backoff | This node's own lookup backoff is holding the request back after a recent failure. Wait and probe again. |
| bloom | `no_tree_peers` | claimed, but no tree peer to ask | This node has nobody to ask. Check its own links with `fipsctl show peers`. |
| path | `disjoint_trees` | different spanning-tree roots | The two nodes are in separate spanning trees: a partition, unless the session stage succeeds, in which case the trees were reconverging. |
| path | `no_next_hop` | no next hop toward this target | Local preview only; read the session stage. |
| session | `send_error` | could not send: session not admitted (table full) | This node refused to open the session itself. See [Session not admitted](#session-not-admitted). |
| session | `handshake_timeout` | gave up waiting for the handshake to complete | Traffic is lost in one direction or both, or the coordinates are cached for an identity the target no longer holds (below). |
| rtt | `no_report` | no receiver report of any kind within the budget | Loss or congestion on the path. Retry (a retry within the session idle timeout reuses the session the first probe left, so its session stage reports it preexisting); see [diagnose-mtu-issues.md](diagnose-mtu-issues.md) if bulk traffic also stalls. When the target is a direct peer whose link holds more than one path, see [diagnose-path-switching.md](diagnose-path-switching.md). |
| rtt | `sub_millisecond` | reports arrived but every sample measured under 1 ms | Not loss: expected on loopback and same-host meshes. |
| rtt | `no_echo` | reports arrived but none carried a usable timestamp echo | Not loss: the session works, the measurement did not. |
| rtt | `bad_timestamp_echo` | receiver reports carried timestamp echoes that failed arithmetic validation | An anomaly worth investigating. |

A node that came back under a new npub usually fails at bloom or
discovery, not at session: a LookupResponse is signed by the target,
so no node can answer for an npub whose key it does not hold. The
handshake is reached with a rerolled identity only when this node
still has coordinates cached for the old address.

The probe exits 0 only when the overall verdict is `ok`; `partial`
(for example, a session came up but no round-trip time was measured),
`failed` and `cancelled` exit 1. A failed path stage on its own does
not fail the verdict. The exit status makes the probe usable in a
script or a health check.

When the probe succeeds, the stage block leaves out the path row
(it keeps it, marked skipped, when the target is a direct peer), and
the route appears in the `path:` section below the block. Its `route`
line shows the tree walk from this node, through the least common
ancestor, to the target, and its `next hop` line names the peer this
node would send through. That is the "via" a peer listing does not
show. It is a computed route rather than a traceroute: only the first
hop is contacted, and the real path can be shorter than the tree
distance when a crosslink cuts through.

## Peers versus sessions

Two listings answer different questions:

- `fipsctl show peers` lists **links**: nodes this one talks to
  directly. A laptop that dials a single relay has one peer, the relay,
  however many nodes it reaches through it.
- `fipsctl show sessions` lists **end-to-end sessions**: the
  destinations this node is exchanging traffic with, wherever they are.

```sh
fipsctl show sessions | jq '.sessions[] | {display_name, npub, state, stats}'
```

A destination you can ping but that is missing from `show peers` is
reached through a forwarding node, which is the expected shape when
nodes dial a relay. Look for it in `show sessions` instead.

## Session not admitted

A probe whose session stage fails with `send_error` and the detail
`session not admitted (table full)` sent no handshake: this node's own
session table refused the new session. The table holds at most
`node.limits.max_sessions` sessions (1024 by default; `0` means no
limit). That limit applies to every new session, outbound and inbound,
so while the table is full, traffic to or from a node this one holds no
session with fails as well.

Session setups received from other nodes have a second limit: until the
sender is authenticated, they may take at most half of the table. It
never refuses a session this node opens itself, so it does not cause
this probe failure, but while it binds, a node this one holds no session
with may be unable to open one to it. Two counters tell the limits
apart:

```sh
fipsctl stats metrics |
  jq '.session | {table_full, half_open_full, setup_rate_limited}'
fipsctl show sessions | jq '.sessions | length'
```

- `table_full` rising means the table is full. If this node really
  talks to that many destinations, as a gateway can, raise
  `node.limits.max_sessions`; each session holds a little over 6.6 KB.
  A session that carries no traffic is closed after
  `node.session.idle_timeout_secs` (90 s by default).
- `half_open_full` rising means other nodes are opening sessions and
  never completing them, as a flood of session setups does. This node's
  own new sessions still open while the table has room.
  `setup_rate_limited` counts the setups the per-neighbour limit refused
  before they reached the table.

The counters are described in the
[metrics reference](../reference/metrics.md#session).

## Check that you have the right npub

A node with `node.identity.persistent: false`, the default, generates
a new identity on every start. It logs no warning when it does, only an
`info` line, `Using ephemeral identity (new keypair each start)`. Each
restart gives it a new npub, a new mesh address and a new `.fips` name
target. To the rest of the mesh it is a different node: hosts entries
and ACL entries that name the old npub stop matching, names resolve to
an address nobody answers on, and the node's handshakes reach its peers
from a key they have never seen.

On the node itself, check whether its identity survives a restart, and
compare the npub it runs as with the one the rest of the mesh expects:

```sh
fipsctl show status | jq '{npub, persistent}'
```

`persistent: false` means every restart rerolls the npub. Set
`node.identity.persistent: true` to keep the identity from the next start on;
see [persistent-identity.md](persistent-identity.md). An ephemeral node never
writes its private key, so an identity it has already lost cannot be recovered
and the other nodes have to be told the new npub. (`persistent` reflects the
config, not the outcome: a node set to `persistent: true` that cannot write its
key file runs ephemeral anyway and says so in a warning that its npub "will
change on every start".)

One case can be recovered. From v0.6.0 a node that has a `fips.key`
and is started ephemeral does not start: the error names the key file
and `node.identity.persistent`, and the key is left in place. Releases
before v0.6.0 started it ephemeral, logged that an identity key file
"was found in ephemeral mode and moved aside", and left
`fips.key.unused` beside the config. Either way, set
`node.identity.persistent: true` (and move a `fips.key.unused` back to
`fips.key`) to get the old identity back.

A persistent node that generates a new identity at start, because it
found no `fips.key`, names the npub it had before as `previous_npub`:

```sh
journalctl -u fips | grep previous_npub
```

Where the daemon does not log to the journal, search its log instead:
`/usr/local/var/log/fips/fips.log` on macOS, `/var/log/fips.log` on
FreeBSD and pfSense, `logread -e fips` on OpenWrt, and
`C:\ProgramData\fips\fips.log` on Windows.

- `Node identity changed`, at warn, means a key set aside by an earlier
  ephemeral start (`fips.key.unused`) is still beside the new one. The
  line names it as `aside` and its npub as `previous_npub`, and says how
  to return to it.
- `Generated a new identity`, at info, means `fips.pub` named a
  different npub. That is expected the first time a node that ran
  ephemeral is switched to `persistent: true`. If the node already ran
  with `persistent: true`, its old key is lost, and the other nodes have
  to be told the new npub in place of `previous_npub`.

On every other node, the npub to check is the one in the hosts file
(`/etc/fips/hosts`, `/usr/local/etc/fips/hosts` on macOS and FreeBSD, or
`C:\ProgramData\fips\hosts` on Windows)
and in `peers.allow`. `fipsctl address <name>` prints the mesh address a
hostname resolves to, so it is quick to compare with the address the
node really has.

## Check the target's own link

A destination is reachable only while it has a link into the mesh. When
the target dials a relay, its link to the relay is the one that has to
be up, and the relay's ACL decides whether it may be. The probe from
your node cannot see that link; check it on the relay:

```sh
# on the relay
fipsctl show peers | jq -r '.peers[] | "\(.display_name) \(.npub) \(.connectivity)"'
fipsctl acl show
journalctl -u fips | grep 'Rejected peer by ACL'
```

`Rejected peer by ACL` with the target's npub means the relay is
refusing the target's link, so the target is unreachable through it
however reachable its IP address is. Add the npub to the relay's
`peers.allow`.

The peer ACL only governs links. It decides which nodes may link
directly to this one, not which destinations this node can reach
through others or which nodes can reach it through a relay.

## Check that a configured peer is still dialled

A peer in this node's `peers` list that is missing from
`fipsctl show peers` is either waiting for its next dial or no longer
dialled at all. The peers waiting are in the retry schedule:

```sh
fipsctl show routing |
  jq '.retries[] | {display_name, retry_count, retry_after_ms, auto_reconnect}'
fipsctl show connections |
  jq '.connections[] | {expected_peer, direction, handshake_state}'
```

A peer listed under `retries` is still dialled: `retry_count` is the
dial rounds that have failed, `retry_after_ms` the Unix time in
milliseconds before which it is not dialled again (`0`, or a time already
past, when it is due now; while a dial is under way, the time that dial's
handshake window closes, `node.rate_limit.handshake_timeout_secs` after
it began), and `auto_reconnect: false` that its retries are limited.
One listed under `connections` with an `expected_peer` is being dialled
now. A configured peer in neither list was never dialled if its
`connect_policy` is `on_demand` or `manual`, which are reserved and not
acted on; only `auto_connect`, the default, is dialled from the `peers`
entry. An `auto_connect` peer in neither list has been given up, which
happens in four cases:

| Peer's settings | What happened | Result |
| --------------- | ------------- | ------ |
| `auto_reconnect: false` | It never connected: its dial at start-up failed, and so did each retry | Retried for `node.retry.max_retries` rounds (5 by default), then given up |
| `auto_reconnect: false` | It was connected and lost its link: the link was removed as dead, or the peer sent a disconnect, as it does when it is stopped or restarted | Not dialled again |
| any | It was disconnected with `fipsctl disconnect` | Not dialled again |
| any, with `node.retry.max_retries: 0` | Its dial at start-up failed | Not dialled again, except that a `via_nostr` peer is dialled once when the advert its start-up dial asked for arrives. A peer with `auto_reconnect: true` that was connected and loses its link is still redialled, unless it was disconnected with `fipsctl disconnect` |

A given-up peer is no longer dialled from its `peers` entry. A link to it
can still come up when the peer dials this node, or when this node
discovers it again, for example on the LAN. No log line marks the moment
a peer is given up. A round dials up to four of the peer's addresses at
once and fails only when every dial in it has failed, so a peer with
several addresses gets the same number of rounds, and the same backoff
between them, as a peer with one.

To dial a given-up peer again, restart the daemon or run
`fipsctl connect <npub> <address> <transport>`. To keep retrying a peer
without limit, leave `auto_reconnect` at its default, `true`. v0.5.3 and
earlier redialled an `auto_reconnect: false` peer that never connected
for as long as the node ran; see
[the upgrade guide](upgrade-a-node-to-v0.6.md#peers-with-auto_reconnect-false-are-given-up)
and [Retry / Backoff](../reference/configuration.md#retry--backoff-noderetry).

A peer barred after a redial loop is not dialled, and its own dials are
refused, until the bar ends, even while it is listed under `retries`.
The node logs `Redial loop detected` at warn when it bars a peer.
`fipsctl acl show` lists the barred peers with the time each bar has
left, and `fipsctl acl unbar <peer>` ends a bar, after which a
configured peer with `auto_reconnect` on is dialled at once.
[Rejection reasons](../reference/control-socket.md#rejection-reasons)
says when a peer is barred and how long a bar lasts.

## Check both ends hold the same link session

A link carries one session, and both ends must hold the same one. Each
end lists its own index for that session and the peer's, and the two
ends' listings cross over: this node's `our_session_index` is the
peer's `their_session_index`, and the other way round. Run on each end:

```sh
fipsctl show peers | jq '.peers[] | {display_name, our_session_index,
  their_session_index, rekey_in_progress, rekey_draining}'
```

While a rekey is under way (`rekey_in_progress` or `rekey_draining`
`true` on either end), the indices can disagree for a few seconds and
nothing is wrong; compare again once neither is set. Indices that still
do not cross over mean the two ends hold different sessions. Each end's
frames then name a session the other does not hold, so they are dropped
before they are authenticated and counted in `dataplane.unknown_index`
(`fipsctl stats metrics | jq .dataplane`). Each end's `last_seen_ms` for
the other stops moving, its `connectivity` turns `stale`, and the peer
is removed at the link-dead timeout (`node.link_dead_timeout_secs`, 30 s
by default). A peer in this node's `peers` list with
`auto_reconnect: true` is then dialled again, and the new link starts
with a new session. A peer that is not in the list, one that dialled in,
comes back only when it dials this node again. If this keeps happening,
[read-handshake-and-rekey-logs.md](read-handshake-and-rekey-logs.md)
shows how to find where the two ends parted.

## Check a transport that is up but hears nothing

A transport that `fipsctl show transports` reports as `up` has started.
For an Ethernet transport that says nothing about its interface, which
can be missing or unplugged while the transport stays `up`:

```sh
fipsctl show transports |
  jq '.transports[] | select(.interface) | {name, state, interface, stats}'
```

| `interface` | Meaning | What to do |
| ----------- | ------- | ---------- |
| `presence: absent`, `failed_attempts: 0` | The named interface does not exist or is down. The transport has no socket and waits for it. | Check the name against `ip link` (`ifconfig` on macOS) and bring the interface up. Under `policy: required` the node is degraded meanwhile. |
| `presence: absent`, `failed_attempts` above 0 | If `ip link` (`ifconfig` on macOS) shows the interface with `UP` among its flags, it is there but will not bind. If it does not, the interface went away or was set down after binds had failed, and the row above applies. The transport retries a failing bind, waiting 1 s at first and up to 30 s between tries; `failed_attempts` counts the failures since the last successful bind. Under `policy: required` the node is degraded meanwhile. | The log line `Ethernet interface is present but will not bind; retrying`, logged at the first failure, gives the `error`. The bind needs `CAP_NET_RAW` or root on Linux, and access to `/dev/bpf*` on macOS. A bind that fails this way while the daemon starts stops the transport from starting instead. |
| `presence: binding` | A bind is in progress. It lasts only as long as one attempt, so it is rarely seen. | Read the state again. |
| `presence: present`, `carrier: false` | Bound, but nothing is plugged in or the link is down. A bridge with no ports up looks like this. | Check the cable, the switch port or the radio link. |
| `presence: present`, `carrier: true` | Bound and linked. | If `stats.frames_recv` and `stats.beacons_recv` do not move, no FIPS node on that segment is sending; check the far end. |

`since_secs` is the seconds since the interface was last bound or
unbound, or since the transport last started: a move between `absent`
and `binding` does not restart it. `binds` is the successful binds since
the transport was created: `1` after a clean start, more when the
interface has gone away and come back. A `binds` that keeps rising is an
interface that keeps dropping out. fipstop's Transports tab shows the
same presence and carrier.

A UDP instance with `interface` set shows no `interface` block, so its
state is in the log: `UDP interface absent; waiting for it to appear`
at start, `UDP interface detached` when it goes away, and
`UDP interface bound` when it is back. A UDP instance that is bound but
whose `stats.packets_recv` does not move is not reaching anything;
check the firewall and the peer's address.

## Find out why a node is degraded or faulted

```sh
fipsctl show status | jq -r .state
```

`degraded` means the node is serving, through at least one transport,
while something configured is missing: a transport, crypto worker,
rendezvous service, the TUN or the DNS responder that failed to start
or stopped, or a required interface that is absent. `show status` does
not say which; the log does. A node that comes up degraded logs
`Node started DEGRADED`, at warn, with `degraded_children` and
`absent_interfaces` naming what is missing. A cause that arises later
is named only by its own line, so search for both:

```sh
journalctl -u fips -b | grep -E \
  -e 'DEGRADED|[Ff]ailed to (start|initialize TUN)|TUN read error|panicked' \
  -e 'DNS responder not started|Crypto worker|binding keeps dying' \
  -e 'Transport stopped listening' \
  -e 'interface (absent|detached|is present but|still missing)' \
  -e 'interface (recovered|stable again|bound)'
```

`faulted` means every transport that came up has since stopped
listening, so no new session can come in. Sessions over TCP, Tor and
Bluetooth go on, and so do those with UDP peers on Linux and macOS once
the node has a connected socket for the peer. Any others, as over
Ethernet, fall silent, and the node drops those peers after
`node.link_dead_timeout_secs`. The log has
`Transport stopped listening: its task ended`, at warn, for each
transport. This is a fault in the daemon: keep the log, and restart the
daemon to clear it.

Where the daemon does not log to the journal, search its log file, or
`logread -e fips` on OpenWrt; the
[packages reference](../reference/packages.md#installed-files) lists
where each platform's daemon logs. For a TUN that failed or stopped, go
on to [troubleshoot-tun.md](troubleshoot-tun.md).

Health is worked out again at every change. A missing interface that
comes back returns the node to `running`, logging
`Ethernet interface recovered`, `Ethernet interface stable again` or
`UDP interface bound`. Anything that failed or stopped keeps it
`degraded` until the daemon restarts. An Ethernet interface with
`optional: true` never degrades the node, and a UDP instance with
`interface` set always does while it has no socket. LAN rendezvous that
did not start logs only at debug, so at the default level only the
`Node started DEGRADED` line names it. The full list of causes and their
log lines is in the
[Node state](../reference/control-socket.md#node-state) reference.

## Check which unknown nodes can link to you

`fipsctl acl show` reports the ACL in force:

| `effective_mode` | Peers named in neither file |
| ---------------- | --------------------------- |
| `default_open` | allowed (no ACL entries loaded) |
| `allow_all` | allowed: `ALL` in `peers.allow` admits every peer, including any listed in `peers.deny` |
| `allowlist` | allowed: an allowlist on its own does not deny anyone |
| `denylist` | allowed |
| `allow_then_deny` | allowed |
| `deny_all`, `allow_then_deny_all` | denied |

`default_decision` gives the same answer in one word. The files follow
TCP Wrappers ordering, so a node with no ACL files, or only a
`peers.allow`, accepts a link from any npub that completes a handshake.
To accept only the nodes you name, list them in `peers.allow` and put
`ALL` in `peers.deny`. The evaluation order and the file format are in
[security.md](../reference/security.md#peer-acl).

Accepting a link from an npub this node does not recognise logs no npub
at the default `info` level. `Peer promoted to
active` is logged only for links this node dialled; an accepted
inbound link logs `Connection promoted to active peer` at `debug`. List
the inbound links and compare them with the npubs you expect:

```sh
fipsctl show peers | jq -r '.peers[] | select(.direction=="inbound") | "\(.display_name) \(.npub)"'
```

## Check name resolution separately

When `fipsctl probe <npub>` succeeds but `ssh host.fips` hangs, the mesh
is fine and the problem is the system resolver. The daemon's DNS
responder listens on `[::1]:5354` by default.

- **macOS**: `/etc/resolver/fips` must read `nameserver ::1` and
  `port 5354`. The v0.3.0 macOS package shipped
  `nameserver 127.0.0.1`, where nothing listens, and a resolver file
  written by hand from old instructions has the same problem. It has
  been observed not to fail fast: mDNSResponder swallows the timeout, so
  `.fips` names quietly fail to resolve while a query sent straight to
  the daemon works. Reinstall the package or correct the file, then run
  `sudo killall -HUP mDNSResponder`.
- **Linux with systemd-resolved**: `resolvectl query host.fips` should
  answer through the `.fips` routing that `fips-dns` sets up. That
  alone does not prove applications use it: when `/etc/resolv.conf`
  lists nameservers directly instead of pointing at the
  systemd-resolved stub, `resolvectl` answers and everything else
  bypasses the routing
  ([#151](https://github.com/jmcorgan/fips/issues/151)). Check that
  `getent ahosts host.fips` also answers; if it does not, make
  `/etc/resolv.conf` point at the stub (normally a symlink to
  `/run/systemd/resolve/stub-resolv.conf`).

`dig @::1 -p 5354 AAAA host.fips` asks the daemon directly. If that
answers and the system lookup does not, the problem is the resolver
configuration and not the mesh.

Letter case does not matter in a `.fips` name, including the npub of an
`npub1….fips` name, so a resolver that randomizes the case of the names
it asks for still gets an answer. v0.5.3 and earlier answered NXDOMAIN
for an npub name in mixed case.
