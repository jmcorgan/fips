# Bind Transports to Network Interfaces

Two FIPS transports can be tied to a named network interface. A UDP
instance takes an optional `interface`, which pins its socket to one
NIC, and two instances bound to two NICs give a peer one path over
each. An Ethernet transport always names its interface. Both wait for
a named interface that is missing, bind it when it appears, and follow
it as it goes away and comes back, with no restart.

This guide has a UDP half and an Ethernet half. The design behind
both is in the
[Interface Presence](../design/fips-transport-layer.md#interface-presence)
section of the transport layer design; every key used here is in
[../reference/configuration.md](../reference/configuration.md#transports-transports).

## Before you start

- The daemon's configuration is `/etc/fips/fips.yaml` on Linux and
  OpenWrt, and `/usr/local/etc/fips/fips.yaml` on macOS.
- List the interface names with `ip -br link` on Linux, `ip link` on
  OpenWrt, or `ifconfig -l` on macOS. A name is 1 to 15 bytes with no `/`,
  whitespace or control characters; a name outside that is refused
  when the configuration loads.
- Run `fipsctl` as a member of the `fips` group, or with `sudo`. On
  OpenWrt, run it and the commands below as root, without `sudo`.
- A configuration change takes effect at the next start:

  ```sh
  sudo systemctl restart fips                           # Linux
  sudo launchctl kickstart -k system/com.fips.daemon    # macOS
  /etc/init.d/fips restart                              # OpenWrt
  ```

- The daemon's log is `journalctl -u fips` on Linux,
  `/usr/local/var/log/fips/fips.log` on macOS, and `logread -e fips` on
  OpenWrt.

## UDP: bind instances to NICs

What the binding does depends on the platform:

| Platform | Effect of `interface` |
| --- | --- |
| Linux | Sends and receives on that interface only |
| macOS | Sends on that interface only; receives from any |
| Any other | The instance does not start |

Linux uses `SO_BINDTODEVICE`. macOS uses `IP_BOUND_IF`, which binds
egress only, so datagrams to the instance's port arrive from any
interface. On any other platform, Android and FreeBSD included, the
instance fails to start and the daemon logs:

<!-- markdownlint-disable MD013 -->
```text
Transport failed to start transport_type="udp" name=wifi error=transport not supported: udp.interface (wlan0) is supported on Linux and macOS only
```
<!-- markdownlint-enable MD013 -->

The node goes on with its other transports and reports `Degraded`. A
node with no other transport exits.

A link made through Nostr NAT traversal is not held to the interface.
It runs on a socket of its own, bound to none, and leaves by whichever
interface the host's routing table gives for the peer. If FIPS must not
use another interface, leave Nostr rendezvous off
(`node.rendezvous.nostr.enabled: false`, the default), or block FIPS on
the other interfaces with the host's firewall.

### Step 1: Bind one instance

The shipped configuration has one UDP instance. To pin it to one NIC,
add `interface` to it and leave its `bind_addr` as it is:

```yaml
transports:
  udp:
    bind_addr: "0.0.0.0:2121"
    interface: "eth0"
```

OpenWrt ships `bind_addr: "[::]:2121"` instead, a dual-stack bind;
keep it there, here and in Step 2. Phones on the access SSID learn
the router's addresses from its mDNS advert and prefer the IPv6
link-local one, and an IPv4-only `0.0.0.0` bind silently drops their
first handshake message. A dual-stack instance dials IPv4 peers too.

### Step 2: Give each NIC an instance of its own

For a path over each of two NICs, replace the single block with named
instances, one per interface, each keeping the single block's
`bind_addr`:

```yaml
transports:
  udp:
    wired:
      bind_addr: "0.0.0.0:2121"
      interface: "eth0"
    wifi:
      bind_addr: "0.0.0.0:2121"
      interface: "wlan0"
```

On Linux the bound instances can share a port, because each socket is
tied to its own device. They cannot share it with an instance that
names no interface: with an unbound instance on `0.0.0.0:2121` as well,
the second to start fails with:

<!-- markdownlint-disable MD013 -->
```text
Transport failed to start transport_type="udp" name=wired error=transport failed to start: bind failed: Address already in use (os error 98)
```
<!-- markdownlint-enable MD013 -->

If the bound instance's interface is missing when the daemon starts,
the unbound instance takes the port without a conflict. When the
interface appears, the bound instance cannot bind: it logs
`UDP interface is present but will not bind; retrying` once at
`error` and keeps retrying for as long as the unbound instance holds
the port.

Bind every instance on that port, or give the unbound one another port.

On macOS give each instance its own port, for example `2121` for
`wired` and `2122` for `wifi`. The same-port arrangement relies on
Linux's device binding, which macOS does not have.

Each interface needs its own route to the peer; DHCP normally installs
a default route on each.

A UDP instance has no `optional` key: a configuration that sets one
on it does not load, and the daemon does not start. While a bound
instance's interface is missing the node reports `Degraded`.

### Step 3: Name the instance in peer addresses

With named instances, write each peer address's transport as
`udp/<instance>`. A bare `udp` is dialled on the first-created
instance that holds a socket of the address's family, bound or not,
and the configuration does not let you choose which that is. An IPv4
address takes an instance on a dual-stack `[::]` only when none is on
an IPv4 address. To reach
one peer over both NICs, list its address once per instance:

```yaml
peers:
  - npub: "npub1..."
    alias: "server"
    addresses:
      - transport: udp/wired
        addr: "203.0.113.5:2121"
        priority: 1
      - transport: udp/wifi
        addr: "203.0.113.5:2121"
        priority: 2
    connect_policy: auto_connect
```

The node dials the addresses in `priority` order. With multipath on
(the default, `node.path.enabled`) and a peer that has it too, the
link holds a path over each instance; a peer without multipath keeps
the link on one path. To rank the two, set `role` on the instances
(see [Multipath](../reference/configuration.md#multipath-nodepath)).

Write the address as a numeric `ip:port`. An instance bound to `[::]`,
as on OpenWrt, dials an IPv4 address where its socket is dual-stack,
the default on Linux and macOS; `fipsctl` then shows the peer at the
IPv4-mapped form, `[::ffff:203.0.113.5]:2121`. Where the host makes
such a socket IPv6-only (`net.ipv6.bindv6only=1` on Linux), or the
instance is bound to a specific IPv6 address, an IPv4 address is not
dialled on it, and the node logs
`No compatible operational UDP transport for address` at `debug`.
An instance-qualified address with a host name is not dialled at all;
with no other address the daemon logs:

<!-- markdownlint-disable MD013 -->
```text
Failed to initiate peer connection npub=npub1... alias=... error=no transport available for type: no operational transport for any of npub1...'s addresses
```
<!-- markdownlint-enable MD013 -->

### Step 4: Restart and check

Restart the daemon. An instance whose interface is there logs, at
start:

<!-- markdownlint-disable MD013 -->
```text
UDP transport started name=wired local_addr=0.0.0.0:2121 recv_buf=... send_buf=...
```
<!-- markdownlint-enable MD013 -->

One whose interface is missing logs instead, once:

<!-- markdownlint-disable MD013 -->
```text
UDP interface absent; waiting for it to appear transport_id=transport:1 interface=wlan0
```
<!-- markdownlint-enable MD013 -->

and `UDP interface bound` when the interface appears and the instance
binds.

`fipsctl show transports` has no `interface` block for UDP, and its
`state` reads `up` whether or not the instance holds a socket. The
sign of a bound instance is `local_addr`, present only while it holds
one. With `wlan0` missing (stats omitted):

```json
{
  "transports": [
    {
      "mtu": 1357,
      "name": "wifi",
      "state": "up",
      "transport_id": 1,
      "type": "udp"
    },
    {
      "local_addr": "0.0.0.0:2121",
      "mtu": 1357,
      "name": "wired",
      "state": "up",
      "transport_id": 2,
      "type": "udp"
    }
  ]
}
```

and `fipsctl show status` reads `"state": "degraded"`.

On Linux, `ss` shows the device each socket is tied to after a `%`:

```sh
sudo ss -ulpn 'sport = :2121'
```

<!-- markdownlint-disable MD013 -->
```text
UNCONN 0      0      0.0.0.0%eth0:2121      0.0.0.0:*    users:(("fips",pid=...,fd=...))
```
<!-- markdownlint-enable MD013 -->

Once the peer is linked, `fipsctl path show <npub>` lists its paths,
each with `transport` set to the instance it runs on.

### Kernels before 5.7

Before Linux 5.7, binding a socket to a device needs `CAP_NET_RAW`.
The packaged service runs as root and has it. A daemon set up by
[run-as-unprivileged-user.md](run-as-unprivileged-user.md) holds only
`CAP_NET_ADMIN`, so on such a kernel (`uname -r`) a bound instance
whose interface is there at start fails to start with an error ending
in `bind to interface eth0: Operation not permitted (os error 1)`; one
whose interface appears later logs
`UDP interface is present but will not bind; retrying`. Add the
capability in that guide's Step 2, and in its Step 4 override replace
the `AmbientCapabilities=` and `ExecStartPre=` lines with these:

```sh
sudo setcap cap_net_admin,cap_net_raw+ep /usr/bin/fips
```

```ini
[Service]
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
ExecStartPre=+/sbin/setcap cap_net_admin,cap_net_raw+ep /usr/bin/fips
```

The `+` makes systemd run `setcap` as root. Without it the line runs
as `User=fips`, `setcap` fails with
`unable to set CAP_SETFCAP effective capability: Operation not permitted`,
and the service does not start.

The Ethernet transport needs `CAP_NET_RAW` on every kernel.

### What a bound instance follows

- **Presence is the interface existing.** An interface that is down
  but still there keeps its socket; carrier is not read.
- **Missing at start**: the instance comes up with no socket and binds
  when the interface appears, within a second.
- **Gone at runtime**: the instance drops its socket and logs
  `UDP interface detached` at `warn` with `reason="interface gone"`.
  A deleted interface created again under the same name is a new
  device, `reason="interface replaced"`; a socket that failed while
  the interface stayed is `reason="socket died"`. It binds again as
  soon as the interface is back.
- **Paths**: a detach discards the paths on that instance. A link
  with a proven path on another transport carries on over it; a link
  left with none is removed, logged as
  `Withdrew peers whose interface went away`.
- **A bind that fails on a present interface** at start fails that
  instance's start: the node goes on with its other transports and
  reports `Degraded`, and a node with no other transport exits. After
  start it is retried with a backoff of 1 s rising to 30 s, and logged
  once, at `error`, as
  `UDP interface is present but will not bind; retrying`.
- **On macOS** an interface such as `en0` usually stays present when
  its network goes away, so presence rarely changes. A lost path shows
  instead through sends that fail and probes that go unanswered.

## Ethernet: docks, namespaces and bridges

The Ethernet transport sends raw frames on the interface it names, on
Linux and macOS only. On Linux it needs `CAP_NET_RAW`, and on macOS
read and write access to a `/dev/bpf*` device; the packaged daemon
runs as root and has both. A missing capability is a fault, not
absence. With the interface present at start, the transport fails to
start rather than waiting. With it absent at start, the transport
waits, and when the interface appears the bind fails, is logged once
at `error` as
`Ethernet interface is present but will not bind; retrying`, and is
retried with a backoff of 1 s rising to 30 s.

### Step 1: Name the interfaces, and mark the ones not always there

The shipped configuration carries the Ethernet block commented out,
except on OpenWrt, whose configuration ships its Ethernet transports
enabled. Uncomment it and use named instances, one per interface;
two instances on one interface are refused at load. Set
`optional: true` on hardware that is legitimately absent at times,
such as a dock or USB adapter:

```yaml
transports:
  ethernet:
    lan:
      interface: "eth0"
      listen: true
      announce: true
      auto_connect: true
      accept_connections: true
    dock:
      interface: "enx00e04c680001"
      optional: true
      listen: true
      announce: true
      auto_connect: true
      accept_connections: true
```

On Linux with systemd a USB adapter is usually named `enx` followed by
its MAC, so each adapter has a name of its own; on macOS it is `en`
and a number. Name each adapter you use.

`optional` changes only how absence is reported:

| | Node health while absent | Absence logged at |
| --- | --- | --- |
| `optional: false` (default) | `Degraded` | `info` or `warn`, then `error` |
| `optional: true` | unaffected | `info` only |

A required interface's absence is logged at `info` when it is missing
at start and at `warn` when it goes at runtime, then once at `error`
if it lasts past 10 s. Either way the transport keeps waiting for the
interface for as long as the daemon runs. Other events are logged at
the same level under either setting: an interface that is present but
will not bind at `error`, a binding that keeps dying at once and a
changed MAC at `warn`.

An optional interface that is present is used like any other.

### Step 2: Restart and check

`fipsctl show transports` carries an `interface` block for each
Ethernet transport. A dock adapter that is not plugged in reads:

```json
"interface": {
  "binds": 0,
  "carrier": false,
  "failed_attempts": 0,
  "name": "enx00e04c680001",
  "policy": "optional",
  "presence": "absent",
  "since_secs": 12
}
```

`presence` is `absent`, `binding` or `present`; `binds` counts
successful binds, and `failed_attempts` binds that failed on a present
interface. The log has
`Ethernet interface absent; waiting for it to appear (optional)` for
that transport. With nothing else missing, `fipsctl show status` reads
`"state": "running"`.

### Docks and USB adapters

- **Unplugged**: the transport logs `Ethernet interface detached` with
  `reason="interface down"`, at `warn` (at `info` with
  `(optional)` appended when optional), and its peers' paths on it go.
- **Plugged back in**: it binds again, logging
  `Ethernet transport started` with `rebind=true` and then
  `Ethernet interface recovered`.
- **Still missing after 10 s, required**: logged once at `error`, in
  a single message that begins
  `Ethernet interface still missing past the bring-up window;` and
  ends `node is degraded until it returns`. An optional interface
  never reaches this.
- **A different adapter under the same name**: the transport binds it,
  forgets the neighbours it had heard, and logs at `warn` a line
  beginning `Interface reappeared with a different MAC`.

Presence is the interface existing and administratively up. Carrier is
not required: a transport binds an interface with no cable in, and
`interface.carrier` reports the cable separately.

### Network namespaces (Linux)

A container runtime, or `ip link set <name> netns <ns>`, can move an
interface into another network namespace. While it is away the
transport treats it as absent, and when it is moved back the transport
binds again. A move and return too quick for the transport to see the
absence is still caught, and logged with `reason="interface replaced"`.
For a NIC you lend to a container from time to time, set
`optional: true` so that lending it does not degrade the node.

### Bridges

Bind a Linux bridge itself, such as OpenWrt's `br-lan` or a bridge
that connects containers or VMs, never one of its member ports
(`bridge link` lists them). A transport on a member port sends frames
but never forms a link, because the bridge takes the frames that
arrive on its members. A bridge with no member up is still present, so
the transport binds it, the node stays healthy, and
`interface.carrier` reads `false` until a port comes up.

## See also

- [configuration.md](../reference/configuration.md):
  `transports.udp.interface`, the Ethernet keys, and named UDP
  instances in peer addresses.
- [Interface Presence](../design/fips-transport-layer.md#interface-presence):
  why absence is waited out, what counts as present, and how health
  follows it.
- [fips-multi-path-switchover.md](../design/fips-multi-path-switchover.md):
  how a link moves between its paths.
- [diagnose-reachability.md](diagnose-reachability.md): when a peer
  is not reached at all.
