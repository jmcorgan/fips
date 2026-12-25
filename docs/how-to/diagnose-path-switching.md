# Diagnose Path Switching

A link that holds more than one path to a peer sends on one of them,
moves to another when that one fails, and moves back when a better one
is proven, all with no new handshake. This guide answers the questions
that come up when it does not behave as expected: which path carries
the link and why, why an address never becomes a path, why a pin does
nothing, why `show peers` still names an old address, what the
`peer kept` warning means, and why a link stays on Wi-Fi while a cable
is plugged in.

Setting multipath up is covered in
[configure-multipath.md](configure-multipath.md). The `path show`
fields and the `Path switched` reasons are listed in full in
[control-socket.md](../reference/control-socket.md#paths); the other
path log lines at info and debug are listed here.

## Read `fipsctl path show`

```sh
fipsctl path show <peer>
```

Replace `<peer>` with the peer's npub or a name from the hosts file.
The command reads the link at the instant you run it. On a laptop with
a cable and Wi-Fi to a server on the same LAN, a healthy link reads
like this (the npub is shortened):

```json
{
  "capable": true,
  "enabled": true,
  "link_cost": 1.01,
  "link_cost_held": false,
  "paths": [
    {
      "acked": true,
      "active": true,
      "addr": "192.168.1.20:2121",
      "auth_failures": 0,
      "etx": 1.0,
      "heard_ms_ago": 41,
      "last_rtt_ms": 1,
      "min_rtt_ms": 1,
      "mtu": null,
      "path_id": 1008045910,
      "pinned": false,
      "remote_active": true,
      "role": "preferred",
      "rtt_samples": 32,
      "rx_bytes": 48211873,
      "rx_frames": 39104,
      "score": 1.01,
      "state": "live",
      "transport": "wired",
      "transport_id": 1,
      "transport_type": "udp",
      "unanswered": 0
    },
    {
      "acked": true,
      "active": false,
      "addr": "192.168.1.20:2121",
      "auth_failures": 0,
      "etx": 1.0,
      "heard_ms_ago": 612,
      "last_rtt_ms": 4,
      "min_rtt_ms": 3,
      "mtu": 1321,
      "path_id": 750895654,
      "pinned": false,
      "remote_active": false,
      "role": "normal",
      "rtt_samples": 9,
      "rx_bytes": 1890,
      "rx_frames": 70,
      "score": 1.03,
      "state": "live",
      "transport": "wifi",
      "transport_id": 2,
      "transport_type": "udp",
      "unanswered": 0
    }
  ],
  "peer": "npub1...",
  "pin": null
}
```

What to read first:

| Field | What it tells you |
| ----- | ----------------- |
| `enabled` | Whether multipath is on at this node. `false` means every link is on one path. |
| `capable` | Whether the peer has sent a path message. `false` means it runs v0.5.x, has multipath off, or has not been probed or not answered yet; the link then has one path. |
| `active` | The path this node sends on. One path at a time. |
| `remote_active` | The path the peer last said it sends on. The two ends choose separately, so `active` and `remote_active` can sit on different paths. |
| `state` | `probing` (not yet proven), `live`, `suspect` (recent probes unanswered, carrier lost, or a send failed because the address was unreachable or the path's connection had gone) or `dead` (given up on, still listed). |
| `acked` | Whether this node has proved the path, by the handshake or by an answered probe. Only an acked path carries the link. |
| `unanswered` | Probes in a row with no answer since the path's state last changed. Three on a Live path make it Suspect, ten more make it Dead, and eight on a Probing path make it Dead. |
| `heard_ms_ago` | How long since an authenticated frame arrived on the path. A standby is probed about once a second, so a few hundred milliseconds is normal there. |
| `score`, `min_rtt_ms`, `rtt_samples` | The ranking: lower is better. A path is ranked on its score only once it has `node.path.min_samples` (2) round trips. |
| `role`, `pinned` | The transport's `role` and whether the pin names the path. |
| `mtu` | The largest padded probe answered on the path, in bytes of the path message. `null` until one has been, which is usual for the link's original path. |
| `link_cost`, `link_cost_held` | The cost the spanning tree sees for this peer. After a switch it is held at its old value for the switch dwell and two receiver reports, so one switch does not move the tree. |

For a quick look across a link, or across every peer:

```sh
fipsctl path show <peer> | jq -r '.paths[]
  | "\(.transport) \(.addr) \(.state) active=\(.active) score=\(.score)"'
fipsctl show peers | jq -r '.peers[] | .display_name as $n | .paths[]
  | "\($n) \(.transport) \(.addr) \(.state) active=\(.active)"'
```

`fipstop` shows the same paths as child rows of each peer in its Peers
tab; see [cli-fipstop.md](../reference/cli-fipstop.md#paths-peers-tab).

## Turn on the path log lines

A switch, the peer's first path message, and a pin or unpin are logged
at info, the default level. The rest of the path machine logs at debug
under `fips::node::handlers::path`, and a path's move to a new address
at debug under `fips::node::settle::exec::paths`:

```sh
sudo systemctl edit fips
# Add:
# [Service]
# Environment=RUST_LOG=info,fips::node::handlers::path=debug,fips::node::settle::exec::paths=debug
sudo systemctl restart fips
sudo journalctl -u fips -f | grep -E 'handlers::path|exec::paths'
```

| Line | Level | Meaning |
| ---- | ----- | ------- |
| `Path switched` | info | The link moved to another path. |
| `Peer implements multipath` | info | The peer's first path message arrived; `capable` is now `true`. |
| `Path pinned by operator`, `Path unpinned by operator` | info | A `fipsctl path pin` or `unpin`, with the pin as the node now holds it. |
| `Path state changed` | debug | A path was created, or changed state; `why` says what caused it. |
| `Path message sent`, `Path message received` | debug | One path message, with `msg_type` 82 (probe), 83 (answer) or 84 (close) and its length. |
| `Path input refused` | debug | The node declined to act on a candidate or a path message; `why` says what refused it: `Rule(...)`, a path rule, listed under [A candidate that never becomes a path](#a-candidate-that-never-becomes-a-path); `Short`, a probe shorter than the smallest a node answers; `Unmatched`, an answer that matches no probe this node has outstanding, as after its path was discarded; `Unknown`, a close naming a path this node does not hold; `Table`, a candidate dropped because the link already holds eight with none that may be replaced; `Full`, a path not made because the path limits are full with no Dead path to discard. |
| `Path moved to a new address` | debug | The peer's probe or answer on a path came from a new address on the path's transport, and the path moved there; with `from`, `to` and `transport_id`. |
| `Peer did not answer capability probes; link held not capable` | debug | The first three capability probes, spread over 30 seconds, went unanswered. Probing goes on at longer gaps. |
| `Path proven size changed` | debug | A path proved it carries a different size. |
| `Removing peer: <why>` | debug | The link's active path was discarded with no original or acked path left to take its place, so the node removes the peer. `<why>` is `its interface went away`, `its transport was removed` or `no original or acked path left`. |
| `Path message not sent` | debug | A path message could not be sent; `error` says why. `not connected` on a TCP, Tor, Nym or Bluetooth path means its connection had gone. |
| `Path message dropped: it does not decode` | debug | A path message from the peer was malformed and was ignored. |
| `Path connection not started` | debug | A connection for a path on a connection-oriented transport, such as TCP, could not be opened; `error` says why. |
| `Closed a connection that opened for a path no longer held` | debug | The link gave up the path while its connection was opening, so the connection was closed. |
| `Closed a released path's connection` | debug | A path was discarded and its connection closed. |
| `Kept a released path's connection, which a link now uses` | debug | A path was discarded, but its connection stays open because a link uses it. |

## Read a switch

A switch looks like this (one line in the log, wrapped here):

```text
2026-12-06T18:18:33.971777Z  INFO fips::node::settle::exec::paths:
  Path switched peer=server from=192.168.1.20:2121
  to=192.168.1.20:2121 transport_id=transport:2 why="mandatory"
```

`from` and `to` are the peer's addresses on the old and new paths, and
`transport_id` the new path's transport, so a move between two local
transports to the same peer address shows the same address twice. Match
the id against `path show` or `fipsctl show transports`. `why` is one
of:

| `why` | The link moved because |
| ----- | ---------------------- |
| `mandatory` | The active path became Suspect or Dead. It moves at once. |
| `handover` | The active path was discarded: its interface went away or its transport was removed. It always reads `from=none`, since the active path is already gone. |
| `discretionary` | Another Live path ranked higher: a higher `role` tier at once, otherwise only after it stayed better for the switch dwell (2 s). |
| `pinned` | A pin named a Live path other than the active one. |

The `Path state changed` line before a switch says why the path left
`live`:

```text
2026-12-06T18:18:33.971356Z DEBUG fips::node::handlers::path:
  Path state changed peer=server transport_id=transport:1
  remote_addr=192.168.1.20:2121 path_id=1008045910 from=Some(Live)
  next=Some(Suspect) why=Timeout timeout_ms=400
```

`from` and `next` are the old and new states, `None` where the path did
not exist before or no longer exists after. A change caused by
unanswered probes adds `timeout_ms`, the wait those probes were given.
Its `why`:

| `why` | Cause |
| ----- | ----- |
| `Candidate` | A candidate address was admitted as a new Probing path. |
| `Probed` | The peer's probe created the path, or brought it back from Dead. |
| `Answered` | One of this node's probes on the path was answered. |
| `Closed` | The peer closed the path. |
| `Timeout` | Three probes in a row went unanswered on a Live path. |
| `Retired` | Ten probes in a row went unanswered on a Suspect path. |
| `Exhausted` | Eight probes in a row went unanswered on a Probing path. |
| `Carrier` | The path's transport lost carrier. A loss is read on a link of more than one path, on a transport that reads carrier: only Ethernet does, not a UDP instance bound to an interface. |
| `Unreachable` | A send on the path failed because the address was unreachable. |
| `Dropped` | A send on the path found its connection gone, on a transport that uses connections: TCP, Tor, Nym or Bluetooth. The node opens another if the address is configured, advertised, discovered or given with `fipsctl connect`, and otherwise waits for the peer to. |
| `Returned` | The path's transport regained carrier. |
| `Found` | A source reported the path's address again, or local discovery found the peer again on its transport. |
| `Grace` | The path had been Dead for 600 seconds, and was never acked or another path is Live; it is discarded. |
| `Evicted` | The path was discarded to make room for a new one. |
| `Removed` | The path's transport was removed, or its interface went away. |
| `AuthLimit` | Twenty frames in a row failed to authenticate on the path while another path was usable. |
| `Connect` | Connections to the path's address failed to open, on a connection-oriented transport such as TCP: eight in a row on a Probing path, or ten on a Suspect one whose connection had gone. An unanswered probe among them counts too. |
| `Renewed` | The link started again after a new handshake; its old paths end and the new link's first path begins. |

## A candidate that never becomes a path

An address from the configuration, a Nostr advert, local discovery or
`fipsctl connect` is a candidate. It becomes a path only once the peer
is known to implement multipath, the rules allow it, and a probe on it
is answered. A candidate a rule refuses logs `Path input refused` with
`why=Rule(...)` only once the peer is capable; while `capable` is
`false` it is held, and nothing is logged until the peer is capable.
Find the case that matches:

| What you see | Cause | What to do |
| ------------ | ----- | ---------- |
| `capable: false`, one path, `Path message sent` lines with `msg_type=82 len=27` on the original path | The peer has no multipath (v0.5.x, or `node.path.enabled: false`), or has not answered yet. Capability probes go out three times in the first 30 seconds, then at gaps from 30 seconds doubling to 10 minutes. | Upgrade the peer or turn multipath on there. Nothing else is wrong: the link works on one path. |
| `capable: false` and no `Path message sent` lines | The node holds no candidate it is allowed to probe. A candidate a rule refuses logs nothing while `capable` is `false`. | Check the rules in the `Rule(...)` rows below against the configuration directly: the transport's `role`, `mix_kinds` and the address's kind, the anonymity class, and the peer ACL. Then check that the address is in the configuration as a numeric `host:port`: a host name or `nat` is not used as a path. |
| Addresses meant for two UDP instances, but every path is on one of them | They were written as bare `udp`, which resolves to the lowest-id UDP instance of the address's family. Two different addresses give two paths on that one instance; the same address twice gives one path. | Write each as `udp/<instance>`. |
| `Path input refused` with `why=Rule(Class)` | The address is of another anonymity class than the link (Tor, Nym or clear). | None: a link never mixes classes. |
| `why=Rule(Kind)` | `node.path.mix_kinds: false` here, and the address is of the other kind. | Set `mix_kinds: true`, or `kind` on the transport if its kind is read wrongly (a VPN on RFC 1918 space reads local). |
| `why=Rule(Role)` | The address is on a transport with `role: never`. | Change the role. |
| `why=Rule(Dial)` | The peer ACL denies the peer. | Fix the ACL. |
| `why=Table` or `why=Full` | The link already holds eight candidates, or its path limits (eight per link, four per transport) are full with nothing that may be discarded. | Remove addresses the peer no longer has. |
| The path appears as `probing` and goes `dead` with `why=Exhausted` | Eight probes went unanswered. The address is wrong or blocked, or the peer refuses the path: it logs `Path input refused` with `why=Rule(Accept)` when its transport would refuse this node's handshake (`accept_connections: false`, the default on Ethernet, `outbound_only: true` or its ACL) and it holds no path at this node's address of its own, or `why=Rule(Kind)` when it has `mix_kinds: false`. | Check the port and firewall at both ends, and read the peer's log. |
| A path that was dead is gone after a while and is not tried again | A Dead path that is not active is discarded after 600 seconds when another path is Live or it was never acked, and its address is then held back until a source reports it afresh. A configured address is not reported again while the configuration is unchanged. | Once the path has been discarded, run `fipsctl connect <peer> <address> <transport>`, which always reports it afresh. These release the address with no command: carrier returning on its Ethernet transport, however many paths the link has left; its interface coming back; local discovery finding the peer again on the transport; and a frame from the peer at that address. With mDNS the peer is found again when its advert comes back after it was withdrawn or expired, at most once a minute for one address. Carrier is read on this node's own interface, so a cable pulled on the far side of a switch changes nothing here. |

## A pin that is not in force

`fipsctl path pin` warns on stderr when the pin it set is not in force
(one line, wrapped here):

```text
warning: the pin to transport wifi (id 2) is set but not in force: nothing
it names is live to the peer, so paths are chosen as if unpinned until one is
```

The pin is kept and the exit status is 0. It applies once a path it
names is Live and acked. Check, with `fipsctl path show <peer>`:

- that `pin.transport_id` is the transport you meant. Ids are given out
  as the node creates its transports and can change across a restart,
  so a pin by an id read before one can name another transport. Pin by
  instance name where the name is unique.
- that a path on that transport, or at that address, is listed and
  `live`. An address the link does not hold yet needs adding first,
  with `fipsctl connect`, and a path still `probing` is not yet proven.
- that `capable` is `true`. A link to a peer without multipath has only
  its original path to pin.

A pin also ends without your unpinning it when its transport is removed
or the peering is replaced by a new handshake, such as a peer restart;
`pin` then reads `null`. The rules are under
[`fipsctl path`](../reference/cli-fipsctl.md#path-what).

## `transport_addr` still shows the old address

`fipsctl show peers` gives each peer one `transport_addr`: the address
of the active path, where this node sends now. On a link of one path it
follows the peer at once when an authenticated frame other than a path
message arrives from a new address on the same transport, as after the
peer's NAT rebinds.

On a link of more than one path, only the peer's own path messages move
a path. The peer probes each of its paths, by default every 200 ms on the
path either end has selected, whether or not it is carrying data, and
every second on its other Live paths. A probe or answer from the peer
that authenticates and arrives on the path's transport from a new
address moves that path there, so the active path's address, and
`transport_addr` with it, follow within one probe interval. With the
path log lines on, the move reads `Path moved to a new address`. An
ordinary frame from a new address moves nothing; the address becomes a
candidate instead. The rule keeps a frame an attacker redirects from
moving the link.

`transport_addr` keeps the old address only when the move is refused:

- Another path of the link already holds the new address on that
  transport. The probe counts to the path it names, whose address does
  not change.
- Path policy refuses the path at the new address, as when
  `node.path.mix_kinds` is `false` here and the new address is of the
  other kind. A probe so refused logs `Path input refused` with
  `why=Rule(Kind)`; an answer is still counted, and logs nothing. The
  link's original path is exempt and always moves.

The link then leaves the old address only when another path outranks
the active one, or the old address stops answering and its path goes
`suspect` and then `dead`. A dead path stays listed in `path show`
until it is discarded.

`transport_type` and `direction` in the same row describe the link as it
was set up, and do not change when the link moves to a path on another
transport. Read the transport of the path in use from `paths[]`, where
`active` is `true`.

## "Excessive decryption failures, peer kept"

```text
2026-12-06T18:18:41.204511Z  WARN fips::node::dataplane::encrypted:
  Excessive decryption failures, peer kept peer=server
  consecutive_failures=20 ...
```

Twenty frames in a row that named this link failed to authenticate on
one of its proven paths. The node keeps the peer: a frame that does not
authenticate identifies its link only by an index sent in clear, so
anyone who has seen that index can send such frames. A session that is
really broken ends at `node.link_dead_timeout_secs`, which only
authenticated frames hold off. The warning is logged once per run of
failures.

When another path of the link is Live, or Suspect and acked, the path
with the failures is marked Dead instead (`Path state changed` with
`why=AuthLimit`) and the link moves off it if it was active; no warning
is logged. Failures on an address that is neither the link's original
path nor a path this node has proved count against nothing.
`path show` gives each path's count as `auth_failures`.

## Why a link stays on Wi-Fi under load

A link on Wi-Fi with a cable also Live can stay on Wi-Fi while traffic
is heavy. Check `fipsctl path show <peer>` for the cable path's `state`
and `score`, then these causes in order:

1. **Both paths are UDP or TCP and the cable is not `preferred`.** The
   node does not know the medium of a UDP or TCP path, so it ranks them
   on score alone, and a move on score needs the other path better by
   the switch margin (1.3) for the dwell (2 s). On a LAN a cable and
   Wi-Fi usually score within the margin of each other, and the link
   stays where it is. Set `role: preferred` on the cable's transport; see
   [configure-multipath.md](configure-multipath.md#rank-the-transports-with-role).
2. **Load does not move the link off a path that is faster at its
   best.** The score uses the least round trip of the last 32 samples,
   about 6 seconds on the active path, so the link's own traffic queued
   on Wi-Fi raises its score within seconds while an idle cable keeps
   its own. A move on score off the active path waits while the active
   path was the faster of the two at its best over the last 60 seconds,
   unless the other path also beats, by the margin, the score the active
   path had at that best. Without that rule the traffic would follow the
   link to the cable, the cable's score would rise, and the link would
   move back, reordering frames each time. A load that lasts the whole
   60 seconds can still move the link, once per 60 seconds.
3. **The cable is not Live.** On an Ethernet transport, carrier
   returning brings the cable's path back to `probing` at once.
   Otherwise a Dead path is probed again from once a second, doubling
   to every 30 seconds; the path that carried the link when it went
   silent is probed every second for its first 30 seconds. Either way
   it must answer before it can carry the link. A path discarded after
   600 seconds Dead comes back with the carrier too, as a new path. If
   this node's own interface kept its carrier, as when the cable was
   pulled beyond a switch, it needs a fresh report instead (above).

A pin, a higher `role` tier, `role: preferred`, and an active path
that cannot carry the node's 1,071-byte `FilterAnnounce` where another
path can, all move a link regardless of load. When the link left the
cable because the cable failed, the return needs no margin: once the
cable is Live again, any better score for the dwell takes the link
back.

## See also

- [configure-multipath.md](configure-multipath.md): roles, kinds, pins
  and `fipsctl connect`
- [control-socket.md](../reference/control-socket.md#paths): every
  `path show` field and the `Path switched` reasons
- [fips-multi-path-switchover.md](../design/fips-multi-path-switchover.md):
  the design
- [diagnose-reachability.md](diagnose-reachability.md): when the peer
  is not reachable at all
