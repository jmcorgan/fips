# Diagnose MTU Issues

MTU symptoms in FIPS look like ordinary network failures: handshakes
succeed but bulk transfers hang, ssh connects but stalls after the
banner, an HTTP request times out on the first response. This guide
walks through the diagnostic surfaces that FIPS exposes so you can
distinguish a real MTU problem from its frequent imposters
(bufferbloat, transport saturation, transient packet loss).

For the underlying model — encapsulation overhead, proactive vs
reactive PMTUD, the per-destination MTU storage layout — read
[../design/fips-mtu.md](../design/fips-mtu.md) first.

## Symptom map

| Application symptom | Likely cause |
| ------------------- | ------------ |
| `iperf3 -c <host.fips>` control socket closes immediately after `Connecting to host`. | Forward-path MTU smaller than the negotiated MSS on the control connection. |
| `ssh user@<host.fips>` shows the SSH banner then hangs forever. | First post-banner exchange exceeds the path MTU; SYN MSS clamp did not engage in time, or the path narrowed mid-session. |
| `curl http://<host.fips>/` connects, then times out before the first response byte. | Same shape as the SSH-banner case, applied to the first server-to-client large packet. |
| Throughput bursts then drops to zero, recovers, drops again, in seconds-long cycles. | Bufferbloat masquerading as MTU failure — usually the upload of the underlay link is saturated. See [Distinguishing bufferbloat](#distinguishing-bufferbloat-from-mtu-drops). |
| `MtuExceeded` counters tick up under topology change but settle in seconds. | Normal: the reactive MTU mechanism doing its job. No action needed. |
| `MtuExceeded` counters tick continuously under steady state. | Forward-path MTU smaller than what the source learned via `path_mtu` echo. After `mmp.path_mtu` has settled, this is a bug — see [File a bug](#file-a-bug). |
| Small packets cross a direct UDP link and large ones never do, with `MtuExceeded` quiet. | The network under the link carries less than the transport's `mtu`. See [Underlay narrower than the transport MTU](#underlay-narrower-than-the-transport-mtu). |
| The log warns `Transport MTU too small for the IPv6 minimum`. | A transport's `mtu` is below 1357. See [Paths under 1280 bytes](#paths-under-1280-bytes). |
| A UDP transport's `recv_truncated` rises. | A peer sends larger datagrams than this node accepts. See [Peers with different UDP MTUs](#peers-with-different-udp-mtus). |
| The log warns `FilterAnnounce refused by the link as too large`, or the same of `TreeAnnounce`. | The link's MTU is too small for this node's own announcements. See [Announcements refused as too large](#announcements-refused-as-too-large). |

The first three are MTU candidates; the fourth is usually not. The
fifth is benign. The sixth is the bug shape worth filing. The last four
are settings to correct.

## Diagnostic toolkit

### `fipsctl show sessions`

The authoritative end-to-end MTU for an established session:

```sh
fipsctl show sessions | jq '.sessions[] | {display_name, state, mmp: .mmp.path_mtu}'
```

`mmp.path_mtu` is the value the session-layer MMP currently believes
is in force end-to-end. It updates on each PathMtuNotification echo
from the destination — immediately on decrease, with hysteresis on
increase. A field that starts at the local transport MTU (`1357` at
the default UDP MTU) and then settles at the path's value as echoes
arrive is healthy; one that
oscillates between two values may indicate a flapping path.

### `fipsctl show transports`

Per-transport MTU. The `mtu` field reports the transport-wide
default; for BLE, individual links may have a smaller negotiated
ATT_MTU.

```sh
fipsctl show transports | jq '.transports[] | {type, name, mtu}'
```

### `fipsctl show status`

`effective_ipv6_mtu` is the largest IPv6 packet the node takes for a
destination it knows nothing narrower about: the smallest `mtu` among
its bound transports, less 77.

```sh
fipsctl show status | jq .effective_ipv6_mtu
```

One narrow transport lowers it for the whole node, whichever link the
traffic takes. It follows the transports while the node runs: when a
narrow one binds or goes away, the node logs `Node egress MTU changed;
TCP MSS ceiling updated for new connections`. TCP connections already
open keep the segment size they agreed on, so reconnect after such a
change before you judge the result.

### `fipsctl path show`

On a node with multipath on, each path of a link shows the size it has
been tested at:

```sh
fipsctl path show <peer> | jq '.paths[] | {transport_type, addr, state, active, mtu}'
```

A path tested at its full size shows its transport's `mtu` less 36, so
1321 on UDP at the default. How to read anything else:

- **`null` on the path the link started on**: usual. No large packet has
  been tested there, so it does not clear the path.
- **`null` on any other path that is `live`**: only the smallest test
  packet was answered. Those of full, three-quarter and half size were
  lost. On UDP or Ethernet, suspect a path that is too narrow and test it
  as under
  [Underlay narrower than the transport MTU](#underlay-narrower-than-the-transport-mtu).
  A short outage while the path was being tested leaves the same `null`.
- **Smaller, on UDP or Ethernet**: a full-size packet did not get
  through, because the network between the nodes is narrower or the
  peer's own `mtu` is smaller. The node keeps to that size while it
  sends on the path, and goes on testing larger ones, so the value can
  rise again. It settles within about 32 bytes of the true limit.
- **Smaller or `null`, on TCP, Tor, Nym or Bluetooth**: not a sign of
  trouble. One lost test is enough to lower it, nothing raises it again,
  and the node does not size its packets by it.

### `fipsctl show cache`

The coordinate cache carries reverse-path-annotated MTU per
destination — the freshest "what fit on the way back from the
discovery target" estimate, consulted before the session has any
PathMtuNotification feedback.

```sh
fipsctl show cache | jq '.entries[] | {display_name, depth, path_mtu}'
```

Entries without a `path_mtu` field are pre-discovery or were
populated through a path that did not annotate the MTU.

### `fipsctl show peers`

Per-peer link state, including the link-layer MMP metrics. Useful
mostly for ruling out underlying loss (loss rate near zero, SRTT
sane) before chasing an MTU explanation.

```sh
fipsctl show peers | jq '.peers[] | {display_name, mmp: .mmp}'
```

### Trace logging

Module-scoped trace logging on the TUN reader, its TCP MSS clamp
and the MMP handler shows the per-packet decisions. The `tracing`
macros default the target to the emitting module path, so the
filter targets are the fully-qualified module paths under the
`fips` crate.

```sh
sudo systemctl edit fips
# Add:
# [Service]
# Environment=RUST_LOG=info,fips::ipv6tun::tun=trace,fips::ipv6tun::mss=trace,fips::node::handlers::mmp=debug
sudo systemctl restart fips
sudo journalctl -u fips -f
```

### tcpdump on `fips0`

Capturing on the TUN reveals the IPv6 packets the daemon hands the
kernel and vice-versa. Two important caveats live in the design doc
and are worth restating here:

- TX direction (outbound from a local app): tcpdump sees the packet
  **before** the daemon's TCP MSS clamp at the TUN boundary. The
  packet may be larger than the daemon will let leave the node.
- RX direction (inbound to a local app): tcpdump sees the packet
  **after** the daemon's MSS clamp on inbound SYN-flagged segments
  (SYN and SYN-ACK). The clamp
  fires only when `max_mss < kernel-natural-MSS`; otherwise it is a
  silent no-op.

```sh
sudo tcpdump -ni fips0 -w /tmp/fips0.pcap port 22 or port 80
# in another terminal, reproduce the symptom, then Ctrl-C
```

Open the pcap in Wireshark and check segment sizes against what the
session's `path_mtu` reports.

## Distinguishing bufferbloat from MTU drops

WAN bufferbloat (sustained upload saturation on a cable or DSL link)
produces a retransmit signature that looks remarkably like
oversized-packet drops. Both manifest as long stalls in TCP flows,
both clear when you stop pushing data, both can ramp the loss-rate
counter without obvious cause.

Two ways to disambiguate:

1. **Saturate the underlay first.** Run a reference upload outside
   FIPS (`iperf3 -c <internet-target>`) until it stabilises, then
   measure latency to the underlay's first hop with a separate `ping`.
   If RTT shoots up by hundreds of ms during the upload, the
   underlay buffer is the culprit, not FIPS MTU. Apply CAKE / fq_codel
   on the underlay router before continuing.

2. **Watch the FIPS counters during the symptom.** A real MTU
   problem ticks `MtuExceeded` (visible in `fipsctl show routing`'s
   `error_signals` block) and shifts the session's `mmp.path_mtu`
   downward. Bufferbloat ticks loss rate and RTT but leaves
   `path_mtu` and `MtuExceeded` alone.

If both signatures fire together, you have both problems.

## Cold-flow first-SYN

The MMP echo populates path-MTU state only after the first
end-to-end exchange, but the TUN reader has to size the very first
SYN before any echo has arrived. The cold-flow ceiling is the
1143-byte conservative fallback derived from the 1280-byte IPv6
floor. The first SYN may therefore be smaller than what the path
ultimately supports; once MMP echoes arrive, subsequent flows use
the larger learned value.

If the first SYN of a flow is still oversized relative to the path,
the receiving transit node generates an `MtuExceeded`, the source
shrinks immediately, and the next packet of the flow fits. This is
expected for one round trip; it becomes a problem only if it
persists.

## Underlay narrower than the transport MTU

The daemon learns the MTU of every FIPS link on the way, but not
always that of the ordinary network under one link. At the default
`mtu` of 1357, a UDP link needs a network that carries 1385-byte IPv4
packets, or 1405-byte IPv6 packets. A tunnel inside a tunnel, or some
mobile networks, carry less.

Test it with a ping to the peer's ordinary address, with fragmentation
off. The ping's data size to try is the transport's `mtu`, since a ping
adds as many bytes as UDP does:

```sh
ping -M do -s 1357 <peer-ip-address>   # Linux
```

If a small ping is answered and this one is not, lower `-s` until it is.
Then set that size, or a little less, on **both** nodes, and restart
them:

```yaml
transports:
  udp:
    mtu: 1300
```

Stay at 1071 or above, for the reason
[below](#announcements-refused-as-too-large).

## Paths under 1280 bytes

IPv6 hosts expect every path to carry a 1280-byte packet, and ignore a
message that says otherwise. FIPS adds 77 bytes, so that needs a
transport `mtu` of 1357. When the smallest bound transport is below it
and the TUN is up, the node warns:

<!-- markdownlint-disable MD013 -->
```text
WARN fips::node: Transport MTU too small for the IPv6 minimum: IPv6 packets above the effective MTU and up to 1280 bytes will be sent as IPv6 fragments, two to ten datagrams each, or dropped if the effective MTU is under 176; set each transport's mtu to at least 1357 transport_mtu=1300 effective_ipv6_mtu=1223 short_by=57
```
<!-- markdownlint-enable MD013 -->

The node keeps working. TCP connections are sized to fit and are not
affected; larger UDP packets cost two datagrams or more, and are lost if
any one of them is. So:

- If the network under the transport carries more, raise that
  transport's `mtu` to 1357.
- If it does not, leave the `mtu` where it is and accept the warning.
- If only a seldom-used transport is narrow, consider removing it: it
  lowers the limit for the whole node.

A narrow link further along the route does not cause this warning. It
shows as an `mmp.path_mtu` below 1357 on the session, and the node
splits packets for that destination in the same way. A packet over 1280
bytes is answered with a Packet Too Big that reports 1280, never less.
The rules are in the
[fragmentation policy](../design/fips-mtu.md#fragmentation-policy).

## Peers with different UDP MTUs

A node's receive buffers are sized from its own `mtu`. A UDP datagram
more than 100 bytes over it can be dropped, and is counted:

```sh
fipsctl show transports |
  jq '.transports[] | select(.type=="udp") | {name, mtu, recv_truncated: .stats.recv_truncated}'
```

If the count rises, find the peer whose `transports.udp.mtu` is higher
and bring the two within 100 bytes of each other. At `debug`, the line
`Dropping a UDP datagram larger than the receive buffer` names the
sender as `remote_addr`.

## Announcements refused as too large

A node sends each peer its position in the tree and a filter of the
destinations behind it. The filter's frame is always 1071 bytes, and
the tree announcement grows with the node's depth. On a link too small
for one of them the peering comes up, but the announcement never
arrives, and the node warns once:

<!-- markdownlint-disable MD013 -->
```text
WARN fips::node::bloom: FilterAnnounce refused by the link as too large; the peer will not hold this node's filter while the link MTU stays below the frame size peer=server mtu=1000 packet_size=1071
```
<!-- markdownlint-enable MD013 -->

`bloom.send_failed` or `tree.send_failed` in `fipsctl stats metrics`
goes on rising, because the node keeps trying. Without the filter, the
peer does not know which destinations are behind this node, so parts of
the mesh may not find them. Set the transport's `mtu` to 1071 or
more, and to at least the `packet_size` in the line. If the network
under it cannot carry that, use another transport for the link.

## Fixes

The operator's choices, in rough order of preference:

### Set a smaller transport MTU

If a known link in the path has a small MTU that discovery does not
pick up promptly (e.g., a Tor hop with an unusually tight cap), lower
`mtu` on the relevant `transports.*` block.
See [../reference/configuration.md](../reference/configuration.md)
for the per-transport MTU keys.

### Tune host UDP buffers

For UDP transports specifically, undersized kernel buffers can drop
oversized datagrams in a way that looks identical to MTU failure.
See [tune-udp-buffers.md](tune-udp-buffers.md).

### Accept the floor on intrinsically small links

Tor and BLE link MTUs are properties of the medium, not tunables.
For sessions that cross those links, the path MTU will be small; the
fix is to design applications around it (smaller TCP windows, fewer
large RTTs) rather than fight the transport.

### File a bug

The bug shape worth filing is session `mmp.path_mtu` itself
oscillating, or `MtuExceeded` ticking *within* an established
session after `mmp.path_mtu` has settled. The TCP-clamp mirror
(`path_mtu_lookup`) is now updated on every successful proactive
`PathMtuNotification` apply (tighter-only) as well as by the
reactive `MtuExceeded` handler, so a steady-state divergence
between the per-session `mmp.path_mtu` and the mirror used for
new TCP flows is itself a defect, not an expected behavior.

Capture `fipsctl show sessions`, `fipsctl show cache`, `fipsctl
show routing` (for the `error_signals` block), and a tcpdump from
`fips0` covering the symptom window. See
[../design/fips-mtu.md](../design/fips-mtu.md#per-destination-mtu-storage)
for the per-destination MTU storage layout.

## See also

- [../design/fips-mtu.md](../design/fips-mtu.md) — encapsulation
  overhead, the proactive `path_mtu` field, the reactive
  `MtuExceeded` mechanism, MSS clamping, the fragmentation
  policy.
- [../design/fips-mmp.md](../design/fips-mmp.md) — what the MMP
  metrics mean and how they are computed.
- [../design/fips-ipv6-adapter.md](../design/fips-ipv6-adapter.md) —
  TUN-side ICMPv6 PTB generation and the MSS clamp.
- [tune-udp-buffers.md](tune-udp-buffers.md) — host sysctl recipes
  that rule out kernel-buffer drops as a confounder.
