# FIPS Path MTU and Encapsulation Overhead

MTU is a cross-cutting concern in FIPS. No single layer owns it: the
transport reports per-link MTU, FMP propagates `path_mtu` along
forward and reverse paths, FSP echoes the observed path MTU end-to-end
back to the source, and the IPv6 adapter enforces the resulting
effective MTU at the TUN interface. This document is the canonical
home for the unified MTU model.

For operator-facing diagnostic recipes (interpreting `MtuExceeded`
counters, tuning IPv6 application MSS, troubleshooting cold-flow
oversize), see the relevant how-to under `docs/how-to/`.

## The MTU Problem in FIPS

A FIPS path can traverse heterogeneous link types — UDP/IP (1357
default, carries a 1280-byte IPv6 packet), Ethernet (interface
MTU − 4, typically 1496), BLE (per-connection L2CAP CoC MTU, 2048
default), Tor stream (1400 default), and the planned radio transports
(51–222) — within a single
end-to-end session.
The minimum MTU along the path determines the largest datagram a
session can deliver. Several properties make this harder than in
classic IP networks:

- **No fragmentation in transit.** FIPS does not fragment at transit
  nodes (see [Fragmentation policy](#fragmentation-policy)). A
  datagram that exceeds the next-hop link MTU is dropped, and the
  source is signaled. Below 1280 the ingress node fragments for the
  host (see [Fragmentation policy](#fragmentation-policy)).
- **Forward/reverse path asymmetry.** After tree reconvergence the
  return path may diverge from the forward path, so the bottleneck
  on each direction can differ.
- **First-flow race.** The very first SessionDatagram races
  destination discovery — the source has not yet learned the path MTU
  but must pick a payload size for the queued packet.
- **Variable per-link MTU.** Some transports (BLE) report different
  MTUs for different links rather than a single transport-wide value.

The unified MTU model below combines proactive and reactive
mechanisms to converge on a working effective MTU within the first
few packets of a session, then maintain it across topology changes.

## Encapsulation Overhead

The byte budget for a FIPS-encapsulated packet:

| Layer | Overhead | Purpose |
| ----- | -------- | ------- |
| Link encryption | 37 bytes | 16-byte outer header + 5-byte inner header (timestamp + msg_type) + 16-byte AEAD tag |
| SessionDatagram body | 35 bytes | ttl + path_mtu + src_addr + dest_addr (msg_type counted in inner header) |
| FSP header | 12 bytes | 4-byte prefix + 8-byte counter (used as AEAD AAD) |
| FSP inner header | 6 bytes | 4-byte timestamp + 1-byte msg_type + 1-byte inner_flags (inside AEAD) |
| Session AEAD tag | 16 bytes | ChaCha20-Poly1305 tag on session-encrypted payload |
| **Protocol envelope** | **106 bytes** | `FIPS_OVERHEAD` constant — the base payload budget for any service |

`FIPS_OVERHEAD = 106` is the constant the rest of the system reasons
about. Coordinate piggybacking via the CP flag adds variable extra
overhead — `2 + entries × 16` bytes per coordinate, with both source
and destination coordinates carried — and the send path skips the CP
flag if adding coords would exceed the transport MTU.

Service-specific overheads layer on top of `FIPS_OVERHEAD`:

| Service | Overhead | Note |
| ------- | -------- | ---- |
| DataPacket port header | +4 bytes | Always present for port-multiplexed services |
| IPv6 compression | −33 bytes | 40-byte IPv6 header → 7-byte format + residual |
| **IPv6 effective overhead** | **77 bytes** | `FIPS_IPV6_OVERHEAD` constant |

See [fips-ipv6-adapter.md](fips-ipv6-adapter.md) for the IPv6
compression scheme that lets the adapter reach `FIPS_IPV6_OVERHEAD`.

## Per-Link MTU Reporting

Each transport implements two MTU methods on its trait:

- `mtu() -> u16` — Transport-wide default MTU.
- `link_mtu(addr: &TransportAddr) -> u16` — Per-link MTU for a
  specific remote address. The default implementation falls back to
  `mtu()`, so transports with uniform MTU (UDP, raw Ethernet) need
  not override it.

FMP uses `link_mtu()` when it needs to reason about a specific
outbound link — typically for `path_mtu` annotation in
SessionDatagram and LookupResponse. Per-transport defaults:

| Transport | Default MTU | Per-link MTU source |
| --------- | ----------- | ------------------- |
| UDP | 1357 (carries a 1280-byte IPv6 packet) | uniform (`mtu()` fallback) |
| Ethernet | interface MTU − 4 (typically 1496) | uniform |
| TCP | 1400 | uniform (configured `mtu`) |
| Tor | 1400 | uniform |
| BLE | 2048 default; per-connection L2CAP CoC MTU | per-link (overrides `mtu()`) |

TCP reports the configured `mtu` to FMP and checks sends against it;
it does not report a per-connection MTU.

## Proactive PMTUD: SessionDatagram path_mtu

Every SessionDatagram and LookupResponse carries a 2-byte `path_mtu`
field. The source initializes it to its outbound value, and each
transit node applies `min(current, outbound value)` for its next hop
before forwarding. The receiver gets the minimum along the path the
message took.

The outbound value toward a direct peer is the link MTU. With
multipath on, on a connectionless transport, it is instead the size
the link's active path has been proven to carry, where that is
smaller (see
[fips-multi-path-switchover.md](fips-multi-path-switchover.md)). On a
connection-oriented transport, and on every link with multipath off,
it is the link MTU.

For SessionDatagram, the receiver of the forward-path minimum is the
session-layer destination, which then echoes the value back to the
source via PathMtuNotification (see
[End-to-end echo](#end-to-end-echo-pathmtunotification)).

For LookupResponse, the receiver is the original requester, and the
annotation is reverse-path-only: the value is the smallest MTU from the
target back to the requester. The requester uses it as a first estimate
for the other direction, which can differ in route and in link MTU, so
the estimate can be too large or too small. The session's own path MTU
signals lower one that is too large. One that is too small stays in the
TCP MSS clamp until its entry is released or expires (see
[Per-destination MTU storage](#per-destination-mtu-storage)).

Because the field is initialized by the source and mins as it travels,
it converges to the bottleneck without any additional probing. The
first SessionDatagram on a fresh session may carry an over-estimate
(the source has not yet been told a smaller min), which is what makes
the reactive MtuExceeded path necessary.

## Reactive PMTUD: MtuExceeded

When a transit node receives a SessionDatagram whose total wire size
exceeds the next-hop `link_mtu`, it cannot forward without
fragmentation. Instead:

1. The transit node generates a SessionDatagram addressed back to the
   source carrying an `MtuExceeded` payload (msg_type 0x22). The
   payload identifies the destination, the reporting router, and the
   bottleneck MTU.
2. The error is routed via `find_next_hop(src_addr)`. If the source
   is also unreachable, the error is dropped silently (no cascading
   errors).
3. The original oversized packet is dropped.

The source's FSP layer applies the reported bottleneck immediately
when it is below the session's current path MTU, because the original
packet has already been dropped, and the source then reduces payload
sizes on subsequent SessionDatagrams. The lowering also abandons any
increase the destination's notifications were building (see
hysteresis below). An `MtuExceeded` is not authenticated end to end
and can only say that some hop is too small, so it never raises the
path MTU: a bottleneck at or above the current value is ignored, and
leaves an increase in progress untouched. Raising the value is left
to the destination's own notifications.

MtuExceeded is the reactive complement to the proactive `path_mtu`
field. The proactive field tracks the minimum along the forward path
under steady-state convergence; MtuExceeded handles the in-flight gap
when an oversized packet hits a new bottleneck (forward path shifted,
peer's outbound MTU dropped, BLE renegotiated) before the source has
adapted.

Error generation is rate-limited at 100ms per destination at the
transit node to prevent storms during topology changes.

## End-to-End Echo: PathMtuNotification

PathMtuNotification (msg_type 0x13, session-layer) provides
end-to-end path MTU feedback, adapting RFC 1191 Path MTU Discovery
for overlay networks — the transit-node `min()` propagation replaces
ICMP Packet Too Big.

Mechanism:

1. The source sets `path_mtu` in each SessionDatagram envelope to its
   outbound value (the link MTU, or the active path's proven size; see
   [Proactive PMTUD](#proactive-pmtud-sessiondatagram-path_mtu)).
2. Each transit node applies `min(current, outbound value)` for its next
   hop before forwarding.
3. The destination receives the forward-path minimum and sends a
   PathMtuNotification (2-byte body: `u16 LE path_mtu`) back to the
   source.
4. The source applies the notification with hysteresis:
   - **Decrease**: immediate (take lower value), abandoning any
     increase in progress.
   - **Increase**: requires 3 consecutive notifications carrying the
     same higher value, spanning at least 2 × notification interval. A
     different higher value starts the count again.
5. Notifications are sent on first measurement, at once when the
   observed value falls below the value the last notification
   carried, and periodically at `max(10s, 5 × SRTT)`. The comparison
   is against the value last reported to the source, not against this
   node's own path MTU for the opposite direction, so a drop is
   reported at once even when the two directions differ.

The hysteresis on increase prevents oscillation when the path MTU
fluctuates around a boundary; the immediate decrease prevents
delivering oversized packets after a path has narrowed.

PathMtuNotification is wrapped in a session-layer encrypted message
and travels back to the source via the session's normal forwarding
path. It is part of the session-layer MMP report stream's traffic
budget and (along with SenderReport and ReceiverReport) does not
reset the session idle timer.

## Per-Destination MTU Storage

Two storage locations track per-destination MTU, serving different
consumers:

- **Session-canonical** (`MmpSessionState.path_mtu`, type
  `PathMtuState`). Holds the running end-to-end path MTU for an
  established FSP session. Updated by both `PathMtuNotification`
  (proactive, end-to-end echo) and reactive `MtuExceeded` from
  transit routers. Read by the session layer when constructing
  outbound `SessionDatagram` envelopes. When a peer's link moves its
  traffic to another path, or the size its active path is proven to
  carry changes, every session whose next hop is that peer is lowered
  at once to the new outbound value if that is smaller; a session's
  value rises only on its destination's notifications.

- **TCP-clamp mirror** (`path_mtu_lookup` in the logs, `path_mtus` on
  the Node). The node publishes each change to the IPv6 adapter's copy,
  which the TUN-side TCP MSS clamp (`per_flow_max_mss` in
  `crates/fips/src/ipv6tun/mss.rs`) reads at first-SYN time so outbound TCP flows
  are clamped to the per-destination MTU rather than a generic
  ceiling. Written from four sites, each keeping the tighter of the
  stored and the new value, except that a link seed replaces the
  stored value when it comes from a different transport than the
  previous seed, from a move to another path of the same link, or
  from a change in the size the active path is proven to carry:
  - Discovery's `LookupResponse` handler — reverse-path
    annotated value carried back by the discovery target.
  - The link seed, when a peer is promoted to an active link,
    seeding with the link's outbound value so traffic to that
    peer immediately uses the per-link value rather than a
    generic default. The seed is taken again when the link's
    traffic moves to another path, and when the size its active
    path is proven to carry changes on a connectionless transport.
  - The reactive `MtuExceeded` handler, mirroring the
    bottleneck reported by a transit router.
  - The proactive `PathMtuNotification` handler, mirroring
    the new effective end-to-end value so a fresh TCP flow
    benefits immediately from PMTU knowledge the session has
    already acquired.

Entries are released when the path they describe is declared gone:
on `PathBroken` (at most once a second per destination), on peer
removal, and on session handshake timeout or idle removal. Entries
learned from discovery responses also expire with the coordinate
cache TTL (`node.cache.coord_ttl_secs`); values from the session's
notifications and from `MtuExceeded` are held until a release. A
release or an expiry restores a direct peer's link MTU rather than
leaving the entry empty. The mirror therefore holds the smallest
value reported since the last release, not the smallest value ever
reported.

### Defences against forged signals

`MtuExceeded`, `PathBroken` and `CoordsRequired` carry no end-to-end
authentication, and a forged path MTU signal could pin a
destination's TCP MSS clamp near zero. The receive path limits what
one can do:

- **Floors.** A `PathMtuNotification` or `LookupResponse` `path_mtu`
  below 256 bytes (`MIN_ACTIONABLE_PATH_MTU`) is ignored, and so is an
  `MtuExceeded` bottleneck below `MIN_REACTIVE_PATH_MTU` (also 256).
- **Admission.** A routing signal is acted on only when it names a
  destination this node has bound itself, by initiating a session
  toward it or completing the session handshake with it.
- **Corroboration.** An `MtuExceeded` bottleneck is accepted only if
  this node has sent a frame to that destination larger than the
  claimed value since the last accepted decrease.
- **Rate-limited release.** `PathBroken` releases the stored value at
  most once a second per destination, so a stream of forged
  `PathBroken` signals cannot discard a learned bottleneck as fast as
  it is relearned.

## TCP MSS Clamping

The IPv6 adapter intercepts TCP SYN and SYN-ACK packets at the TUN
interface and clamps the Maximum Segment Size (MSS) option to:

```text
clamped_mss = effective_ipv6_mtu - 40 (IPv6 header) - 20 (TCP header)
```

Clamping is applied in three places:

- **TUN reader** (outbound): clamps MSS on outbound SYN-flagged
  segments (SYN and SYN-ACK)
- **TUN writer** (inbound): clamps MSS on inbound SYN-flagged segments
  (SYN and SYN-ACK)
- **Release of held packets** (outbound): clamps again a SYN-flagged
  segment that was held while its session was set up

Together these ensure both directions of a TCP connection use
appropriately-sized segments from the start, avoiding the initial
oversized-packet loss that would occur if the adapter relied on ICMP
Packet Too Big alone.

Clamping is **conditional**: when `per_flow_max_mss` already has an
entry for the flow, that entry is used; otherwise the clamp falls
back to a ceiling derived from the most pessimistic effective IPv6
MTU the adapter knows about (1143, from the 1280-byte IPv6
minimum). The fallback handles cold-flow first-SYN traffic — the very
first SYN of a flow may arrive before the MMP path-MTU echo and any
per-flow lookup has been populated, so the conservative ceiling
prevents the SYN-ACK chain from negotiating a too-large MSS that
would later drop. A SYN-flagged segment held until its session is
established is clamped again when it is released, with the path MTU
discovery has just stored, so the first connection to a new
destination gets the learned MSS rather than the fallback.

The adapter integrates with the MTU subsystem rather than owning it.
The "why we clamp and what `max_mss` means" lives here in the MTU
design; the "how the clamp is implemented at the TUN" lives in the
[IPv6 adapter](fips-ipv6-adapter.md#tun-side-tcp-mss-clamping) doc.

## ICMP Packet Too Big

When an outbound packet at the TUN exceeds the effective IPv6 MTU,
the adapter generates an ICMPv6 Packet Too Big message and delivers
it back to the application via the TUN. This triggers the kernel's
Path MTU Discovery mechanism for non-TCP traffic and for any TCP flow
where MSS clamping was insufficient. Below 1280 the ingress node
fragments a packet of up to 1280 bytes instead of answering, since a host
ignores a Packet Too Big that reports less than 1280 (see
[Fragmentation policy](#fragmentation-policy)).

ICMPv6 Packet Too Big generation is rate-limited by a token bucket per
source address (a burst of 10, then 10 a second) to prevent storms from
applications sending many oversized packets. The ICMP response is
delivered locally back through the TUN; no network traversal is needed,
so delivery is reliable.

## Fragmentation Policy

FIPS does not perform fragmentation at transit nodes, and fragments
at the ingress node only what a host cannot size down itself:

- **Why no transit fragmentation.** Session-layer encryption is
  end-to-end — the AEAD tag authenticates the entire plaintext.
  Fragmenting an encrypted SessionDatagram would require either
  exposing plaintext structure to transit nodes (unacceptable) or
  reassembling before decryption (opens an attack surface — a transit
  node could replay or withhold fragments to influence reassembly).
- **Fragmentation at the ingress node, below 1280 only.** A host
  assumes every path carries a 1280-byte IPv6 packet and ignores a
  Packet Too Big that reports less (RFC 8201, Section 4). When the
  path to a destination cannot carry 1280 bytes after encapsulation,
  because the node's own transport or a link on the route is under
  1357 bytes, the node that reads a packet of up to 1280 bytes from
  its TUN splits it into ordinary IPv6 fragments (a Fragment header,
  next header 44) and the destination host reassembles them. The
  fragments are IPv6 packets like any other, so no node on the route
  and nothing on the wire changes. The node fragments for the smaller
  of its own effective IPv6 MTU and the session's path MTU, so where
  the narrow link is further along the route, oversized packets sent
  before the narrow link's `MtuExceeded` (or the destination's
  `PathMtuNotification`) arrives are still lost there, as before;
  once it has lowered the session's path MTU, the packets after it
  are fragmented. RFC 8200 reserves fragmentation to
  the packet's source and asks a link that cannot carry 1280 bytes to
  fragment below IPv6 (Section 5); the ingress node does this on the
  link's behalf. Packets that fit, packets over 1280 bytes, packets
  carrying a Hop-by-Hop or Routing header, packets whose headers
  through the transport header would not fit in the first fragment,
  and paths whose IPv6 MTU is under 176 bytes (more than ten
  fragments) are not fragmented: they get a Packet Too Big as before,
  reporting 1280 for a packet over 1280 on such a path. Each fragment
  is a datagram with its own encapsulation: a 1280-byte packet becomes
  two while the path's IPv6 MTU is at least 672 bytes, and ten at an
  IPv6 MTU of 176 to 191, the smallest the node fragments for
  (transports of 253 to 268 bytes). The TCP clamp keeps new
  connections from needing it.

Some transports may perform fragmentation and reassembly internally
(e.g., BLE L2CAP) and can advertise a larger virtual MTU than the
physical medium supports — this is transparent to FIPS.

## Operational Considerations

Diagnosing MTU-related symptoms (handshakes succeed but bulk
transfers stall, ssh hangs after `Welcome` banner, sporadic
`MtuExceeded` spikes during topology changes) requires inspecting
per-link MTU, per-session MTU, and the per-destination
path MTU (`path_mtu_lookup` in the logs). See
[../how-to/diagnose-mtu-issues.md](../how-to/diagnose-mtu-issues.md)
for the operator recipes. The relevant control-socket queries are
`fipsctl show sessions` (per-session MTU), `fipsctl show transports`
(per-link MTU), and `fipsctl show identity-cache` (with adapter MTU
context).

## See also

- [fips-transport-layer.md](fips-transport-layer.md) — the `mtu()` /
  `link_mtu()` trait surface and per-transport defaults
- [fips-mesh-layer.md](fips-mesh-layer.md) — SessionDatagram and the
  MtuExceeded error signal
- [fips-session-layer.md](fips-session-layer.md) — session-layer
  PathMtuNotification echo, applied with hysteresis
- [fips-ipv6-adapter.md](fips-ipv6-adapter.md) — TUN-side ICMPv6 PTB
  generation, MSS clamping integration, IPv6-specific overhead table
- [../reference/wire-formats.md](../reference/wire-formats.md) —
  SessionDatagram, LookupResponse, MtuExceeded, PathMtuNotification
  byte layouts
