# Roam Between Networks

A node that can reach a peer over more than one network keeps one
link to that peer and moves the link's traffic between the networks,
with no new handshake. This is multipath, new in FIPS 0.6.0 and on by
default.

In this tutorial you join two machines by a cable and by a shared
Wi-Fi network. You pull the cable and watch the traffic move to Wi-Fi
in about a second, on the same session, and you plug it back in and
watch the traffic return. Then you pull out the USB Ethernet adapter
the cable was plugged into, and watch the node follow the interface
as it goes and comes back, and notice that the network changed.

## What you'll build

```text
 ┌──────────────────────────┐  cable, 10.0.0.0/24  ┌──────────────────────────┐
 │ node A (laptop)          │ ──────────────────── │ node B                   │
 │ enx0250b6000001 10.0.0.1 │  UDP "wired"         │ eth0            10.0.0.2 │
 │ wlan0       192.168.1.23 │                      │ wlan0       192.168.1.40 │
 └──────────────────────────┘                      └──────────────────────────┘
              │                                                 │
              └─────────── Wi-Fi network, UDP "wifi" ───────────┘
```

Each node runs two UDP transport instances, one bound to its wired
interface and one bound to its Wi-Fi interface. After the worked
example:

- One link joins A and B, and it holds two paths: one over the cable
  and one over Wi-Fi.
- The cable carries the link's traffic while it works. The Wi-Fi path
  is kept proven by small probes and carries nothing else.
- When the cable is pulled, the traffic moves to Wi-Fi within about a
  second, and back once the cable returns. The link, its Noise session
  and every session riding it stay up throughout.
- When the adapter itself is pulled, both transports on it let go of
  the interface and bind it again when it comes back, and the node
  logs that the path to its peer moved.

The whole exercise takes about half an hour with the hardware ready.

## Prerequisites

Two Linux machines, called **node A** and **node B** here:

- Node A has a USB Ethernet adapter (an ordinary USB network adapter)
  and Wi-Fi. Any wired interface will do for Steps 1 to 6; Step 7
  needs one you can unplug.
- Node B has a wired interface and Wi-Fi.
- A cable between the two wired interfaces, either direct (modern NICs
  handle the crossover) or through a small switch with nothing else on
  it.
- Both machines on the same Wi-Fi network, with client (station)
  isolation **off** on the access point. With it on, the access point
  drops traffic from one client to another and the Wi-Fi path never
  forms.

On both nodes:

- FIPS 0.6.0 or later, installed and running as the packaged service,
  per [getting-started](../getting-started.md). A node older than
  0.6.0 has no multipath: its link to the other node stays on one
  path, and `fipsctl path show` reads `"capable": false`.
- A persistent identity from
  [persistent-identity](persistent-identity.md), and the other node's
  npub (`sudo fipsctl show status` prints it as `npub`).
- UDP port 2121 open in the host firewall on both the wired and the
  Wi-Fi interface.

This tutorial is Linux only. Binding a UDP transport to an interface
works in both directions on Linux; macOS binds only the sending side,
and other platforms refuse it. See
[bind-transports-to-interfaces](../how-to/bind-transports-to-interfaces.md)
for the details.

The worked example uses these names and addresses. Substitute your
own wherever they appear.

| | Wired | Wi-Fi |
| --- | --- | --- |
| node A | `enx0250b6000001`, `10.0.0.1` | `wlan0`, `192.168.1.23` |
| node B | `eth0`, `10.0.0.2` | `wlan0`, `192.168.1.40` |

## Step 1: Give the cable addresses

The cable is a network of its own, so it needs IP addresses on a
subnet that does not overlap the Wi-Fi network. List the interfaces on
each node to find the names:

```sh
ip -br link
```

On Debian and Ubuntu a USB adapter usually appears as `enx` followed
by its MAC address; other distributions name it by the USB port it is
in, such as `enp0s20f0u1`. Then give each end of the cable an
address. With NetworkManager, make a connection profile, which also
puts the address back by itself when the adapter is unplugged and
plugged in again (Step 7):

```sh
# node A
sudo nmcli connection add type ethernet ifname enx0250b6000001 \
    con-name fips-cable ipv4.method manual ipv4.addresses 10.0.0.1/24
sudo nmcli connection up fips-cable

# node B
sudo nmcli connection add type ethernet ifname eth0 \
    con-name fips-cable ipv4.method manual ipv4.addresses 10.0.0.2/24
sudo nmcli connection up fips-cable
```

Without NetworkManager, add the address and bring the link up by
hand:

```sh
# node A
sudo ip addr add 10.0.0.1/24 dev enx0250b6000001
sudo ip link set dev enx0250b6000001 up

# node B
sudo ip addr add 10.0.0.2/24 dev eth0
sudo ip link set dev eth0 up
```

An address added by hand is gone once the adapter is unplugged, and a
replugged adapter comes back with its link down, so in Step 7 you run
node A's two commands again.

Check the cable from node A before FIPS is involved:

```sh
ping -c 3 10.0.0.2
```

## Step 2: Bind one UDP instance to each interface

Edit `/etc/fips/fips.yaml` on **both** nodes. Keep a copy of it first,
so that you can put it back when you finish:

```sh
sudo cp /etc/fips/fips.yaml /etc/fips/fips.yaml.before-roam
```

Replace the `udp:` block under `transports:` with two named
instances, and give the other node a peer entry with an address for
each. If you kept an `ethernet:` block from
[ground-up-mesh](ground-up-mesh.md), remove it or comment it out for
now: it would add a third path over the cable and change what Steps 3
to 6 show. Step 7 adds an Ethernet transport back. On node A:

```yaml
transports:
  udp:
    wired:
      bind_addr: "0.0.0.0:2121"
      interface: "enx0250b6000001"
      role: preferred
    wifi:
      bind_addr: "0.0.0.0:2121"
      interface: "wlan0"

peers:
  - npub: "npub1bbb…"          # node B
    alias: "node-b"
    addresses:
      - transport: udp/wired
        addr: "10.0.0.2:2121"
      - transport: udp/wifi
        addr: "192.168.1.40:2121"
```

On node B, the same with its own interface names and node A's
addresses:

```yaml
transports:
  udp:
    wired:
      bind_addr: "0.0.0.0:2121"
      interface: "eth0"
      role: preferred
    wifi:
      bind_addr: "0.0.0.0:2121"
      interface: "wlan0"

peers:
  - npub: "npub1aaa…"          # node A
    alias: "node-a"
    addresses:
      - transport: udp/wired
        addr: "10.0.0.1:2121"
      - transport: udp/wifi
        addr: "192.168.1.23:2121"
```

What each part does:

- **`interface`** binds the instance's socket to that interface, so
  it sends and receives only there and is one path. The two instances
  can share port 2121 because each is bound to its own interface.
- **`role: preferred`** puts the cable first. A UDP path does not know
  whether it runs over a cable or a radio, so the link ranks UDP paths
  by score, and on a LAN a cable and Wi-Fi often score within the
  switch margin of each other. A `preferred` path carries the link
  whenever it is live and scores within that margin of the best path.
- **`udp/wired`** and **`udp/wifi`** say which instance each address
  belongs to. A bare `udp` would match either.

Nothing turns multipath on: `node.path.enabled` is `true` by default.
The settings are described in
[configuration.md § Multipath](../reference/configuration.md#multipath-nodepath)
and [§ UDP](../reference/configuration.md#udp-transportsudp).

Leave the internet peers from the earlier tutorials out of this
exercise. Comment out their entries under `peers:`, and if you set
`policy: open` in [open-discovery](open-discovery.md), set
`node.rendezvous.nostr.policy` back to `configured_only`, its default.
With two UDP instances, an address that names no
instance is dialled on whichever instance the node created first, and
a peer found through Nostr, by `via_nostr: true` or by open discovery,
always has such an address. Which instance came first can change from
one restart to the next, and when it is `wired` the dial goes out the
cable and does not reach the internet.

Replacing the `udp:` block also drops any `advertise_on_nostr`,
`public` or `external_addr` you set in
[advertise-your-node](advertise-your-node.md), so the node publishes
no UDP endpoint on Nostr during the exercise. When you finish, put the
copy back and restart:

```sh
sudo cp /etc/fips/fips.yaml.before-roam /etc/fips/fips.yaml
sudo systemctl restart fips
```

Then take away the cable addresses from Step 1. A NetworkManager
profile is saved and comes up again by itself, so delete it on each
node:

```sh
sudo nmcli connection delete fips-cable
```

If you added the addresses by hand, remove them:

```sh
# node A
sudo ip addr del 10.0.0.1/24 dev enx0250b6000001

# node B
sudo ip addr del 10.0.0.2/24 dev eth0
```

## Step 3: Restart and look at the paths

Restart both daemons:

```sh
sudo systemctl restart fips
```

Follow the log on node A:

```sh
sudo journalctl -u fips -f
```

journald puts its own date, host and process in front of each line.
The daemon's part starts with its own timestamp, in UTC, and the
level. Each is one line in the log; this tutorial wraps the longer
ones and indents the rest. Within a second or two you should see:

```text
2026-12-06T18:13:32.339272Z  INFO fips::node::handlers::path:
    Peer implements multipath peer=node-b
```

`peer=node-b` is the `alias` from Step 2. If `/etc/fips/hosts` gives
node B a name, the log and `fipsctl show peers` use that name instead.

A path message from node B has arrived, so node B has multipath and
the link can hold more than one path. From then on each node probes
the other's second address and proves the second path.

Now ask node A for the link's paths (give node B's npub, or a name
for it from `/etc/fips/hosts`):

```sh
sudo fipsctl path show npub1bbb…
```

```json
{
  "capable": true,
  "enabled": true,
  "link_cost": 1.03887,
  "link_cost_held": false,
  "paths": [
    {
      "acked": true,
      "active": true,
      "addr": "10.0.0.2:2121",
      "auth_failures": 0,
      "etx": 1.0,
      "heard_ms_ago": 10,
      "last_rtt_ms": 1,
      "min_rtt_ms": 0,
      "mtu": null,
      "path_id": 1209407675,
      "pinned": false,
      "remote_active": true,
      "role": "preferred",
      "rtt_samples": 32,
      "rx_bytes": 9770,
      "rx_frames": 127,
      "score": 1.00986554,
      "state": "live",
      "transport": "wired",
      "transport_id": 2,
      "transport_type": "udp",
      "unanswered": 0
    },
    {
      "acked": true,
      "active": false,
      "addr": "192.168.1.40:2121",
      "auth_failures": 0,
      "etx": 1.0,
      "heard_ms_ago": 549,
      "last_rtt_ms": 7,
      "min_rtt_ms": 7,
      "mtu": 1321,
      "path_id": 3512265577,
      "pinned": false,
      "remote_active": false,
      "role": "normal",
      "rtt_samples": 12,
      "rx_bytes": 4100,
      "rx_frames": 24,
      "score": 1.07221156,
      "state": "live",
      "transport": "wifi",
      "transport_id": 1,
      "transport_type": "udp",
      "unanswered": 0
    }
  ],
  "peer": "npub1bbb…",
  "pin": null
}
```

Read it from the top:

- `"capable": true`: a path message from node B has arrived, so it
  has multipath.
- Two paths, one per instance, both `"state": "live"`.
- The wired path is `"active": true`: node A sends on it. Its
  `"remote_active": true` says node B sends on it too.
- `"role"` is each instance's setting from Step 2.

Your numbers, path ids and transport ids will differ. A transport id
is given out as the node creates its transports, so the same instance
can get another id after a restart.
[control-socket.md § Paths](../reference/control-socket.md#paths)
explains every field, and
[cli-fipsctl.md](../reference/cli-fipsctl.md#path-what) the command.

The same paths appear, with fewer fields, under `paths` in each peer
of `sudo fipsctl show peers`. In `fipstop`, the Peers tab draws a peer
with more than one path as a small tree with one row per path, the
one node A sends on marked `active`; see
[cli-fipstop.md § Paths](../reference/cli-fipstop.md#paths-peers-tab).

## Step 4: See that one path carries the traffic

Multipath here is switchover, not aggregation: each direction of a
link's traffic is on one path at a time. Watch the per-path receive
counters while you send something. On node A:

```sh
sudo fipsctl path show npub1bbb… | grep -E '"(transport|active|rx_bytes)"'
ping6 -q -c 500 -i 0.01 -s 1200 npub1bbb….fips
sudo fipsctl path show npub1bbb… | grep -E '"(transport|active|rx_bytes)"'
```

Before:

```text
      "active": true,
      "rx_bytes": 77264,
      "transport": "wired",
      "active": false,
      "rx_bytes": 36699,
      "transport": "wifi",
```

After:

```text
      "active": true,
      "rx_bytes": 745016,
      "transport": "wired",
      "active": false,
      "rx_bytes": 37329,
      "transport": "wifi",
```

The 500 echo replies, about 670 KB, came in over the cable. The Wi-Fi
path received 630 bytes in those five seconds: its probes and their
answers, about one each way per second, which keep it proven so that
it is ready the moment it is needed.

## Step 5: Unplug the cable

Keep the log running on node A, and in a second terminal start a
steady ping to node B:

```sh
ping6 -i 0.1 npub1bbb….fips
```

Now pull the cable out of node A's adapter, leaving the adapter
plugged in. Within about a second, node A logs:

```text
2026-12-06T18:13:57.380211Z  INFO fips::node::settle::exec::paths:
    Path switched peer=node-b from=10.0.0.2:2121 to=192.168.1.40:2121
    transport_id=transport:1 why="mandatory"
```

`from` and `to` are node B's addresses on the old and the new path,
and `transport_id` is the new path's transport, the `wifi` instance.
`why="mandatory"` says the active path failed and the link moved at
once, with no dwell. A UDP instance reads no carrier, so it is the
probes that notice: the path either end has selected is probed every
200 ms, whether or not it is carrying data, and three unanswered probes
in a row mark it `suspect`. Node B logs its own `Path switched peer=node-a ...
why="mandatory"` and moves its traffic too.

The ping shows a short gap in its sequence numbers, about a second
of replies, and then carries on over Wi-Fi.

Within about five seconds of the switch, each node also logs a
`Transport medium changed` line, which Step 8 explains. Nothing else
is logged: no handshake, and no peer removed and added again. To see
that the link survived, compare its identifiers before and after the
pull:

```sh
sudo fipsctl show peers | grep -E '"(authenticated_at_ms|display_name|link_id|our_session_index|their_session_index|transport_addr)"'
```

This prints one block per peer. If node A has other peers, read the
block whose `display_name` is node B's. Before:

```text
      "authenticated_at_ms": 1796580812325,
      "display_name": "node-b",
      "link_id": 3,
      "our_session_index": "c5ca0936",
      "their_session_index": "23cad8eb",
      "transport_addr": "10.0.0.2:2121",
```

With the cable out:

```text
      "authenticated_at_ms": 1796580812325,
      "display_name": "node-b",
      "link_id": 3,
      "our_session_index": "c5ca0936",
      "their_session_index": "23cad8eb",
      "transport_addr": "192.168.1.40:2121",
```

The same link, authenticated at the same moment, with the same Noise
session indices. Only `transport_addr`, the address the link now sends
to, has changed. Without multipath, the peering would have stayed on
the dead path until the link-dead timeout (30 seconds by default)
removed it, and then a new handshake would have been needed.

The paths say the same:

```sh
sudo fipsctl path show npub1bbb… | grep -E '"(transport|addr|state|active)"'
```

```text
      "active": false,
      "addr": "10.0.0.2:2121",
      "state": "suspect",
      "transport": "wired",
      "active": true,
      "addr": "192.168.1.40:2121",
      "state": "live",
      "transport": "wifi",
```

About ten seconds later the wired path reads `"state": "dead"`: ten
more probes, a second apart now that it carries nothing, went
unanswered. It is kept and still probed, so its return is noticed,
for up to about ten minutes (Step 6).

## Step 6: Plug it back in

Plug the cable back in. A few seconds later node A logs:

```text
2026-12-06T18:14:06.979570Z  INFO fips::node::settle::exec::paths:
    Path switched peer=node-b from=192.168.1.40:2121 to=10.0.0.2:2121
    transport_id=transport:2 why="discretionary"
```

`why="discretionary"` is a move between two working paths: the wired
path answered its probes again, became `live`, and as the `preferred`
path it takes the link back. A discretionary move waits for the switch
dwell (2 seconds), so a cable that is wiggling does not swing the
link back and forth. The ping loses nothing on the way back. As after
the pull, a `Transport medium changed` line follows within about five
seconds, this time moving back to the cable's address.

How soon the return comes depends on how long the cable was out. A
path that died is probed every second for the first 30 seconds of the
outage, and after that with gaps that double up to 30 seconds, so
after a long outage the return can take up to about half a minute.

That holds for an outage of up to about ten minutes. A dead path is
kept for 600 seconds while another path of the link is live, and then
discarded. If the cable stays out longer than that, the node stops
probing the wired path and holds its address back, so the link stays
on Wi-Fi after the cable returns. Offer the address again on node A,
naming the `wired` instance:

```sh
sudo fipsctl connect npub1bbb… 10.0.0.2:2121 udp/wired
```

The reply's `detail` reads `"peer live, address held as a path
candidate"`. Node A probes the wired path again, and node B takes the
path up from those probes, so there is nothing to run on node B. Once
the path is `live` it takes the link back as above. Restarting `fips`
on both nodes also brings it back, with a new handshake.

`fipsctl path show` again lists the wired path as `"active": true`.

## Step 7: Pull out the adapter

Pulling the cable left the adapter in place. Pulling the adapter
takes the interface itself away. The UDP `wired` instance follows the
interface as it goes and comes back, but `show transports` shows no
presence for it. The Ethernet transport does, so add one on the
adapter to watch it. It also gives the link a third path over the same
cable, as raw Ethernet frames, the way
[ground-up-mesh](ground-up-mesh.md) uses it.

On node A, add under `transports:`, replacing any `ethernet:` block
you commented out in Step 2:

```yaml
  ethernet:
    interface: "enx0250b6000001"
    optional: true
    announce: true
    auto_connect: true
    accept_connections: true
```

On node B, the same with `interface: "eth0"` and without `optional`.
`optional: true` says that the adapter's absence is normal, so its
Ethernet transport does not hold the node's health down while the
adapter is out. Restart both daemons. Node A logs:

```text
2026-12-06T18:19:03.076784Z  INFO fips::transport::ethernet:
    Ethernet transport started interface=enx0250b6000001
    mac=02:50:b6:00:00:01 mtu=1497 if_mtu=1500 medium=Wired rebind=false
```

`medium` is what the node read about the interface when it bound it:
`Wired` for an Ethernet interface backed by hardware, such as a USB
adapter, `Wireless` for Wi-Fi, and `Unknown` for a bridge, a veth or
anything else it cannot tell. Within a beacon interval or two,
`fipsctl path show` lists the third path, on the Ethernet transport,
addressed by node B's MAC:

```text
      "active": true,
      "addr": "10.0.0.2:2121",
      "state": "live",
      "transport": "wired",
      "active": false,
      "addr": "192.168.1.40:2121",
      "state": "live",
      "transport": "wifi",
      "active": false,
      "addr": "7a:e0:75:fd:3b:22",
      "state": "live",
      "transport": null,
```

The Ethernet transport has no instance name here, hence
`"transport": null`. The `preferred` UDP path keeps the link. Now look
at the adapter's presence:

```sh
sudo fipsctl show transports | grep -A 8 '"interface": {'
```

```text
      "interface": {
        "binds": 1,
        "carrier": true,
        "failed_attempts": 0,
        "name": "enx0250b6000001",
        "policy": "optional",
        "presence": "present",
        "since_secs": 29
      },
```

Now pull the adapter out of node A. Node A logs:

```text
2026-12-06T18:19:33.101724Z  INFO fips::node::settle::exec::paths:
    Path switched peer=node-b from=10.0.0.2:2121 to=192.168.1.40:2121
    transport_id=transport:1 why="mandatory"
2026-12-06T18:19:33.102390Z  INFO fips::transport::ethernet:
    Ethernet interface detached (optional) transport_id=transport:3
    interface=enx0250b6000001 reason="interface down"
2026-12-06T18:19:33.116445Z  WARN fips::transport::udp::binder:
    UDP interface detached transport_id=transport:2
    interface=enx0250b6000001 reason="interface gone"
2026-12-06T18:19:33.353327Z  INFO fips::node::handlers::netmon:
    Transport medium changed; rebinding sends and re-pinning peers
    generation=1 change=1/1 peers: 633a2b26... 10.0.0.1 -> 192.168.1.23
    peers=1 moved=1 sockets_rebound=1 heartbeated=1
```

The link moved to Wi-Fi at once, and both transports on the adapter
let go of it. In this run the switch came before either transport
reported the interface gone, so it reads `why="mandatory"`: the path
failed. If your node sees the interface go first, it discards the
wired path instead, and the line reads `from=none` and
`why="handover"`. The last line is the node noticing the network
change; Step 8 reads it. The interface block now says the adapter is
gone:

```text
      "interface": {
        "binds": 1,
        "carrier": false,
        "failed_attempts": 0,
        "name": "enx0250b6000001",
        "policy": "optional",
        "presence": "absent",
        "since_secs": 1
      },
```

The UDP `wired` instance shows no `local_addr` in `show transports`
while it has no socket. And the node as a whole reports itself
degraded:

```sh
sudo fipsctl show status | grep '"state"'
```

```text
  "state": "degraded",
```

That comes from the UDP instance, not the Ethernet transport: naming
an interface in a UDP instance says you expect it, and UDP has no
`optional` setting. The node keeps running, and nothing is restarted
or retried by hand.

Plug the adapter back in. The NetworkManager profile from Step 1 puts
its address back and brings its link up. If you used `ip addr add`,
run node A's two commands from Step 1 again now: until the link is up,
the Ethernet transport counts the adapter as absent. Node A logs:

```text
2026-12-06T18:19:48.136404Z  INFO fips::transport::udp::binder:
    UDP interface bound transport_id=transport:2 interface=enx0250b6000001
    local_addr=Some(0.0.0.0:2121)
2026-12-06T18:19:48.248732Z  INFO fips::transport::ethernet:
    Ethernet transport started interface=enx0250b6000001
    mac=02:50:b6:00:00:01 mtu=1497 if_mtu=1500 medium=Wired rebind=true
2026-12-06T18:19:48.248974Z  INFO fips::transport::ethernet:
    Ethernet interface recovered transport_id=transport:3
    interface=enx0250b6000001
2026-12-06T18:19:58.433173Z  INFO fips::node::settle::exec::paths:
    Path switched peer=node-b from=192.168.1.40:2121 to=10.0.0.2:2121
    transport_id=transport:2 why="discretionary"
2026-12-06T18:20:03.605031Z  INFO fips::node::handlers::netmon:
    Transport medium changed; rebinding sends and re-pinning peers
    generation=2 change=1/1 peers: 633a2b26... 192.168.1.23 -> 10.0.0.1
    peers=1 moved=1 sockets_rebound=1 heartbeated=1
```

The UDP instance binds the interface again and the Ethernet transport
starts on it again (`rebind=true`), the link returns to the cable as
in Step 6, and `show transports` reads `"presence": "present"` with
`"binds": 2`. `show status` is back to `"state": "running"`.

The binding follows the device, not only the name. If a different
adapter comes back under the same name, the Ethernet transport logs
`Interface reappeared with a different MAC; treating as new hardware
and dropping cached neighbors` and binds to it. On Debian and Ubuntu
the `enx` names USB adapters get are made from the MAC, so a different
adapter gets a different name there. Where names come from the USB
port, a different adapter in the same port gets the same name.
[configuration.md § Ethernet](../reference/configuration.md#ethernet-transportsethernet)
describes the binding, and
[cli-fipstop.md § Interface block](../reference/cli-fipstop.md#interface-block)
shows the same presence in `fipstop`'s Transports tab.

## Step 8: Read the network-change line

You have now seen this line a few times:

```text
2026-12-06T18:19:33.353327Z  INFO fips::node::handlers::netmon:
    Transport medium changed; rebinding sends and re-pinning peers
    generation=1 change=1/1 peers: 633a2b26... 10.0.0.1 -> 192.168.1.23
    peers=1 moved=1 sockets_rebound=1 heartbeated=1
```

The node watches, for each peer, which local address the kernel would
send from to reach the address the link sends to. It wakes on routing
events from the kernel and also checks every
`node.netmon.poll_interval_secs` (5 seconds). When the answer changes
for a peer, it logs this line and repairs that peer's send path:

- `generation` counts the changes reported since the node started.
- `change=1/1 peers:` says one peer of the one checked moved, and then
  names up to three moved peers, each by the first eight hex digits of
  its node address, the local address it was reached from before, and
  the one it is reached from now. If more moved, the list ends with
  `, +N more`.
- `peers` and `moved` are the peers the node holds and those that
  moved.
- `sockets_rebound` counts the moved peers whose sending socket it
  dropped, because that socket was fixed to the old local address; a
  new one is opened on a later tick.
- `heartbeated` counts the moved peers it sent a heartbeat to at once,
  so that they learn the new source address without waiting.

Nothing is torn down. In this tutorial's setup the line follows each
switch: once the link sends to node B's Wi-Fi address, node A reaches
it from its own Wi-Fi address, `192.168.1.23`, and the node sees the
peer move. The switch has already moved the traffic, so the line
confirms the move rather than causing it. After the adapter pull it
came within a quarter of a second, because the interface going away
changed the routing table. After the cable pull with an address added
by hand, it can come a little over five seconds after the switch, at
the next periodic check, since it was the switch and not the routing
table that changed where the link sends. If NetworkManager takes the
cable's address down when the carrier goes, as it may after a few
seconds, the routing table changes too and the line can come sooner.

Where the network-change detection does the real work is a link of
one path. Suppose node A had kept a single, unbound UDP transport, and
reached node B at `192.168.1.40` on a home network where the cable and
the Wi-Fi are one LAN. Node A has `192.168.1.10` on the cable and
`192.168.1.23` on Wi-Fi, and the cable's route has the lower metric,
as NetworkManager gives a wired connection by default. When the
adapter is pulled, the kernel sends to node B from the Wi-Fi address
instead, and node A logs:

```text
2026-12-06T18:21:21.742183Z  INFO fips::node::handlers::netmon:
    Transport medium changed; rebinding sends and re-pinning peers
    generation=1 change=1/1 peers: 633a2b26... 192.168.1.10 -> 192.168.1.23
    peers=1 moved=1 sockets_rebound=1 heartbeated=1
```

There is no `Path switched` line, because the link has only the one
path. Node B follows instead: it hears authenticated frames from the
new address, and in its `fipsctl show peers` the `transport_addr` for
node A changes from `"192.168.1.10:2121"` to `"192.168.1.23:2121"`,
again with no handshake. Without the detection, node A would keep
sending from the address it had left until the link-dead timeout tore
the peering down.
[configuration.md § Medium-Change Detection](../reference/configuration.md#medium-change-detection-nodenetmon)
has the settings and what counts as a change.

## What you've learned

- **One link, several paths.** A peer reachable over two networks gets
  one link with a path over each. The link keeps one Noise session
  whichever path carries it.
- **One path at a time.** The active path carries the traffic; the
  others are kept proven by probes and carry nothing else.
- **A failure moves the link at once.** An active path that stops
  answering is left within about a second, once three probes in a row
  go unanswered (`why="mandatory"`), with no handshake, and the
  sessions riding the link carry on.
- **The return waits for proof.** A recovered path takes the link back
  only once it answers probes again, and after the switch dwell
  (`why="discretionary"`).
- **Binding follows the hardware.** A transport bound to an interface
  lets go when the interface goes and binds again when it returns,
  with no restart. The Ethernet transport reports this as presence.
- **The node notices network changes.** When the route to a peer moves
  to another local address, the node repins its sends and tells the
  peer at once.

## Troubleshooting

- **`"capable": false` and one path.** The other node does not have
  multipath: it runs a version older than 0.6.0, or has
  `node.path.enabled: false`. The link works, on one path.
- **The Wi-Fi path never appears, or stays `probing`.** Check that the
  peer entry gives the right address for `udp/wifi`, that UDP 2121 is
  open on the Wi-Fi interface at both ends, and that the access point
  does not isolate clients. Each node can ping the other's Wi-Fi
  address if the network is fine.
- **The `wired` instance never binds.** Check the interface name with
  `ip -br link`; it must match exactly. An instance whose interface is
  missing at start does not stop the node, but logs
  `UDP interface absent; waiting for it to appear` and leaves the node
  degraded until the interface appears.
- **The link stays on Wi-Fi after the cable or adapter is back.** Check
  that the adapter has its address again and reads `UP` in
  `ip -br addr`. Give it up to half a minute after a long outage, since
  a dead path is probed with growing gaps. If the cable was out for
  more than about ten minutes, the wired path was discarded and is not
  probed again until you offer its address with `fipsctl connect`, as
  Step 6 shows. Check that the cable's instance has `role: preferred`.
- **The link stays on Wi-Fi from the start.** Without `role: preferred`
  the cable and Wi-Fi are ranked by score, and on a LAN they often
  score close enough that the link stays where it started.

For more, see
[diagnose-path-switching](../how-to/diagnose-path-switching.md), which
reads `path show` and the switch lines in detail.

## What's next

- [configure-multipath](../how-to/configure-multipath.md): the
  settings this tutorial left at their defaults, among them `role` and
  its other values, `mix_kinds` and a link that moves between a LAN
  and the internet, pinning a link to one path, and turning multipath
  off.
- [diagnose-path-switching](../how-to/diagnose-path-switching.md):
  what to do when a link does not switch, or switches when it should
  not.
- [bind-transports-to-interfaces](../how-to/bind-transports-to-interfaces.md):
  binding UDP and Ethernet transports to interfaces, on Linux and
  macOS, with docks, namespaces and `optional`.

For reference:

- [control-socket.md § Paths](../reference/control-socket.md#paths):
  every field of `path show`, the path states and roles, and each
  `why` of the `Path switched` line.
- [cli-fipsctl.md](../reference/cli-fipsctl.md#path-what): `fipsctl
  path show`, `pin` and `unpin`.
- [cli-fipstop.md § Paths](../reference/cli-fipstop.md#paths-peers-tab):
  paths in `fipstop`'s Peers tab, and
  [§ Interface block](../reference/cli-fipstop.md#interface-block)
  interface presence in its Transports tab.
- [../design/fips-multi-path-switchover.md](../design/fips-multi-path-switchover.md):
  why multipath works the way it does.
