# Configure Multipath

A FIPS link to a peer can hold several paths at once: a path is one of
this node's transports and the peer's address on it. One path carries
the link's traffic at a time, and the node moves the link between paths
with no new handshake when the one in use fails or a better one is
proven. Multipath is on by default (`node.path.enabled: true`). This
guide covers giving a node a second path, ranking its transports,
keeping a peering to one kind of network, pinning a link for a test,
adding a path by hand, turning multipath off, and what a peer running
v0.5.x sees.

Every setting is in
[Multipath](../reference/configuration.md#multipath-nodepath) in the
configuration reference, and the reasons for the design are in
[fips-multi-path-switchover.md](../design/fips-multi-path-switchover.md).
When a link does not switch the way you expect, see
[diagnose-path-switching.md](diagnose-path-switching.md).

## Before you start

- **Both ends need multipath.** A peer running v0.5.x, or one with
  `node.path.enabled: false`, keeps every link to it on one path; see
  [What a v0.5.x peer sees](#what-a-v05x-peer-sees).
- **A second path needs a second address or a second transport.** The
  node learns where else a linked peer may be reached from the peer's
  addresses in the configuration, the peer's Nostr advert, local
  discovery (an Ethernet or Bluetooth beacon, or mDNS), an address the
  peer was heard from, and `fipsctl connect`. A UDP or TCP address
  written as a host name, and `nat`, are not used for paths.
- **Limits.** A link holds at most eight paths, at most four on one
  transport.
- **Restart after editing.** The daemon reads these settings at start.

## Give a node a second path to a peer

The usual case is a machine with a cable and Wi-Fi, and a peer on the
same LAN. Give the node one UDP instance per interface, bound to it,
and list the peer's address once for each instance. Instances bound to
interfaces are covered in
[bind-transports-to-interfaces.md](bind-transports-to-interfaces.md).

```yaml
transports:
  udp:
    wired:
      bind_addr: "0.0.0.0:2121"
      interface: eth0
      role: preferred
    wifi:
      bind_addr: "0.0.0.0:2122"
      interface: wlan0

peers:
  - npub: "npub1..."
    alias: "server"
    addresses:
      - transport: udp/wired
        addr: "192.168.1.20:2121"
      - transport: udp/wifi
        addr: "192.168.1.20:2121"
```

Qualify each address with its instance as `udp/<instance>`. A bare
`udp` resolves to the lowest-id UDP instance of the address's family,
every time, so with two named instances it puts both addresses on the
same one, and the node then holds one path where you meant two. Give
each instance a port of its own. `priority` on an address orders the
dial and plays no part in which path carries the link.

After a restart, list the link's paths:

```sh
fipsctl path show <peer> | jq '{enabled, capable}'
fipsctl path show <peer> | jq -r '.paths[]
  | "\(.transport) \(.addr) \(.state) active=\(.active) role=\(.role)"'
```

Replace `<peer>` with the peer's npub or a name from the hosts file.
`capable: true` means the peer has sent a path message. A healthy pair
of paths reads like this:

```text
wired 192.168.1.20:2121 live active=true role=preferred
wifi 192.168.1.20:2121 live active=false role=normal
```

The node logs `Peer implements multipath` at info once the peer sends
a path message. The peer chooses its own active path, so the two ends
can send on different paths. Each field of `path show` is described in
[control-socket.md](../reference/control-socket.md#paths).

## Rank the transports with `role`

`role` is set per transport instance and applies to every path on it,
to every peer:

| `role` | Use it for | What it does |
| ------ | ---------- | ------------ |
| `preferred` | The cable, or whichever path you want in use while it works | Carries the link whenever it is Live and scores within the switch margin (`node.path.switch.margin`, 1.3) of the best path. |
| `normal` | Everything else; the default | Ranked by score. |
| `backup` | A metered or slow link kept for failover, such as LTE | Carries the link only while no `normal` or `preferred` path is Live, or while a pin names it. |
| `never` | An interface that must not carry a peering it did not begin on | No new path is made on it. A path held on it from before ranks last. |

```yaml
transports:
  udp:
    wired:
      bind_addr: "0.0.0.0:2121"
      interface: eth0
      role: preferred
    lte:
      bind_addr: "0.0.0.0:2123"
      interface: wwan0
      role: backup
```

The node ranks a link's Live paths in this order: an operator's pin,
then the tier of the role (`preferred` and `normal` together above
`backup`, and `backup` above `never`), then whether the path can carry
the node's 1,071-byte `FilterAnnounce`, then `preferred`, then the
faster known medium, and last the score. A move on score needs the
other path to be better by the margin for the switch dwell
(`node.path.switch.dwell_secs`, 2 s).

**Set `role: preferred` on the cable when both paths are UDP or TCP.**
The node knows the medium only of an Ethernet transport (wired or
wireless, read from the interface it binds) and of Bluetooth. UDP and
TCP paths are ranked by score alone, and on a LAN a cable and Wi-Fi
usually score within the margin of each other, so without a role the
link stays on whichever path it came up on.

`never` stops a transport from gaining paths, but not from carrying a
link that was made on it: a peer dialled or accepted on that transport
still links over it.

## Keep a LAN peering off the Internet with `mix_kinds`

Every path has a kind, local or Internet. Ethernet and Bluetooth paths
are local, Tor and Nym paths are Internet, and a UDP or TCP path takes
the kind of the peer's address: loopback, link-local, RFC 1918 and ULA
addresses are local, and every other address, `100.64.0.0/10` included,
is Internet.

By default a link may hold paths of both kinds, so a link that came up
on the LAN can move onto the peer's Internet address when you leave, as
a laptop leaving home does, with no new handshake, if that address
answered while you were at home. The peering is then visible to parties
on the Internet path. Many home routers do not route their own public
address back inside (NAT loopback); then the Internet path is never
proven, and when you leave, the link ends at the link-dead timeout and
the peer is redialed. To keep a link to the kind of network it began on:

```yaml
node:
  path:
    mix_kinds: false
```

`false` at either end applies to the pair: a node with it neither
probes nor admits a path of the other kind. The cost is roaming: a
link that began on the LAN ends when you leave it, after
`node.link_dead_timeout_secs` (30 s by default) of silence, and the
peering comes back only through a new handshake, when the node dials
another of the peer's addresses.

## Mark a VPN as Internet with `kind`

A VPN or private WAN on RFC 1918 space reads as local. Where that
matters, set `kind` on the transport that carries it:

```yaml
transports:
  udp:
    vpn:
      bind_addr: "0.0.0.0:2124"
      interface: wg0
      kind: internet
```

`kind` changes nothing unless `mix_kinds` is `false` on the same node;
it is the kind that rule compares. Each end judges a path's kind by its
own transport's `kind`, or else by the other end's address, and never
reads the other end's `kind`, so set it on the VPN transport at each end
that runs `mix_kinds: false`. Only UDP and TCP take `kind`; the other
transports have the kind their medium fixes, and a configuration that
sets it on one of them does not load.

## The anonymity rule

A link's paths all run over one anonymity class: clear (UDP, TCP,
Ethernet, Bluetooth), Tor, or Nym. A link made over Tor gains no path
over UDP or Nym, and a link made over UDP gains no path over Tor or
Nym, whatever `role` and `mix_kinds` say. A peer you reach both over Tor and
in the clear therefore stays on the class its link was made on, and
moves to the other only through a new link after this one ends.

Two further rules follow the peer ACL and the transports' own settings.
The node does not probe a path on a transport where it would not dial
the peer, and it does not make a path from the peer's probe on a
transport where it would refuse the peer's handshake, such as one with
`accept_connections: false` or `outbound_only: true`. A peer the ACL
denies gets no new path on any transport.

An Ethernet transport has `accept_connections: false` unless it is set.
A peer whose Ethernet transport is left that way makes no path there
from this node's probe: the path comes up only if the peer also holds
this node's Ethernet address as a candidate and probes it itself. Set
`accept_connections: true` on the Ethernet transports to let either end
start the path.

## Pin a link for a test

A pin keeps the link on one transport, or on one path, until you lift
it:

```sh
fipsctl path pin <peer> wifi
fipsctl path pin <peer> wifi 192.168.1.20:2121
fipsctl path unpin <peer>
```

The transport is the instance name as configured, or the numeric id
`path show` prints. Prefer the name: ids are given out as the node
creates its transports and can change across a restart. With an
address, the pin names that path; give the address as `path show`
prints it. `path pin` prints the pin as the node holds it:

```json
{
  "pinned": {
    "addr": null,
    "in_force": true,
    "transport": "wifi",
    "transport_id": 2
  }
}
```

A pin in force moves the link at once, logged as `Path switched` with
`why="pinned"`. A pin that names nothing Live to the peer is kept but
not in force, and `fipsctl` warns on stderr; paths are then chosen as
if it were not there until something it names is Live. A pin also ends
when its transport is removed or the peering is replaced by a new
handshake, such as a peer restart; the full list is in
[`fipsctl path`](../reference/cli-fipsctl.md#path-what).

## Add a path by hand with `fipsctl connect`

`fipsctl connect` to a peer whose link is live does not dial it. With
multipath on, the address is held as a path candidate: the link probes
it and uses it as a path once the peer answers.

Say the peer also has the address 192.168.1.21 on its own Wi-Fi:

```sh
fipsctl connect <peer> 192.168.1.21:2121 udp/wifi
```

For a peer that has shown it implements multipath, the reply says so:

```json
{
  "address": "192.168.1.21:2121",
  "detail": "peer live, address held as a path candidate",
  "npub": "npub1...",
  "refreshed": false,
  "transport": "udp/wifi"
}
```

`detail` reads `peer live, not dialled` instead when the address is
already one of the link's paths, and for a peer not yet known to
implement multipath, whose candidate starts the capability probes. The
transport takes the same `udp/<instance>` form as a configured address
(see [`fipsctl connect`](../reference/cli-fipsctl.md#connect-peer-address-transport)).
Run `fipsctl path show <peer>` to watch the new path go from `probing`
to `live`.

A candidate added this way is not saved. It goes with the link when the
link is replaced, as after the peer restarts, whereas the configured
addresses are offered to the new link again. Put an address you want
kept in the configuration. To move a link to another address on a
transport its path already answers on, disconnect and then connect; see
[control-socket.md](../reference/control-socket.md#mutating-commands).

## Turn multipath off

```yaml
node:
  path:
    enabled: false
```

After a restart:

- Every link stays on one path. A failure is found by the heartbeat
  and `node.link_dead_timeout_secs`, and the peer comes back through a
  new handshake, as on v0.5.x.
- The node sends no path message and discards those it receives
  unanswered, so its peers treat it as a node without multipath.
- `role` and `kind` are not read.
- `fipsctl path pin` and `path unpin` fail with
  `error: multipath is disabled on this node`; `path show` still
  answers, with `"enabled": false`.
- `fipsctl connect` to a live peer dials nothing and replies with
  `detail: "peer live, not dialled"`.

Turning it off at one end is enough to keep every link between the
two on one path.

## What a v0.5.x peer sees

A v0.5.x node has no multipath. A v0.6.0 node keeps its link to it on
one path and dials none of its other addresses while that link is
live. While it holds a second address for the peer, from any of the
sources above, it sends small capability probes over the link's path
to learn whether the peer can use one. The older node discards each as
an unknown link message type.

This was tested at the v0.6.0 release's source content, in Docker, in
three runs against v0.5.3 and three against v0.5.4, one of each three an
hour long. Each pair was also joined on a second network that the v0.6.0
node had a UDP transport bound to. All six runs passed, and no link was
lost except where a test killed the older node on purpose. Of the
multipath traffic, the older node saw:

- **Only capability probes.** Each was a 27-byte link message (type
  `0x52`) inside the encrypted link, on the link's original path, and
  the older node logged each at debug as `Unknown link message type`
  with `msg_type=82`. The v0.6.0 node sent no other path message to it.
- **Nothing on the second network.** No FIPS frame crossed either
  node's second interface, and the v0.6.0 node did not dial the
  second address. `fipsctl path show` on the v0.6.0 node listed one
  path for the peer, with `capable: false`.
- **A bounded number of probes.** Six in the first five minutes and
  twelve in the first hour, at gaps of 10, 10, 30, 60, 120, 240 and
  480 s, then every 600 s: 756 bytes of UDP payload in the hour. With
  no second address held, none was sent.
- **The same after a restart.** In the four shorter runs the older node
  was killed and started again. The v0.6.0 node removed it at link-dead,
  and the new link came up on the first network. An address given with
  `fipsctl connect` went with the old link, so the new link sent no
  probes; an address in the configuration was probed on the new link.

The older node's handling of the other two path messages (`0x53` and
`0x54`) was not exercised, since the v0.6.0 node never sent them to
it.

## See also

- [diagnose-path-switching.md](diagnose-path-switching.md): reading
  `path show` and the switch log lines
- [configuration.md](../reference/configuration.md#multipath-nodepath):
  `node.path.*`, `role` and `kind`
- [cli-fipsctl.md](../reference/cli-fipsctl.md#path-what): `fipsctl path`
- [fips-multi-path-switchover.md](../design/fips-multi-path-switchover.md):
  the design
- [upgrade-a-node-to-v0.6.md](upgrade-a-node-to-v0.6.md): what else
  changes for a node moving from v0.5.x
