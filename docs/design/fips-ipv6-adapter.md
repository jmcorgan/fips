# FIPS IPv6 Adapter

The IPv6 adapter sits above the FIPS Session Protocol (FSP) and adapts the
FIPS datagram service for unmodified IPv6 applications. It presents each FIPS
node as an IPv6 endpoint, so standard socket applications (SSH, HTTP, SCP)
can communicate over the mesh without modification.

## Role

The adapter bridges two worlds: IPv6 applications that address destinations by
IP address, and the FIPS mesh that addresses destinations by public key
(npub). The adapter handles the translation: DNS resolution from npub to
`fd00::/8` ULA (Unique Local Address) address, identity cache management so
FIPS can route IPv6 packets,
MTU enforcement so packets fit through the mesh, and the TUN interface that
connects to the kernel's IPv6 stack.

Applications that are FIPS-aware can bypass the adapter entirely and use the
native FIPS datagram API, addressing destinations directly by npub.

![Where the adapter sits](diagrams/fips-native-api-stack-comparison.svg)

The adapter is the `fips0` box, and the arrow leaving it is the point: an IPv6
packet arriving there does not go out to a wire. It becomes an FSP payload, so
the whole IP stack above runs inside the mesh's own stack — TCP included, which
is what lets an unmodified `ssh` or `curl` work across the mesh. The right-hand
column is the same mesh reached without the adapter, and
[fips-native-api.md](fips-native-api.md) covers that path.

## DNS Integration

### The Problem

IPv6 addresses in the `fd00::/8` range are derived from public keys via a
one-way hash (SHA-256). Given only an IPv6 address, the public key cannot be
recovered — and without the public key, FIPS cannot compute the node_addr
needed for routing.

The identity cache must be populated *before* packets arrive at the TUN
interface, or they cannot be routed.

### DNS as Entry Point

DNS resolution serves as the "routing intent" signal. When an application
resolves `npub1xxx...xxx.fips`, the FIPS DNS service:

1. Reads the npub from the `.fips` domain name, or looks it up when the
   name is an alias
2. Derives the `fd00::/8` IPv6 address from the public key
3. Primes the identity cache with the mapping
   (IPv6 address prefix ↔ NodeAddr ↔ PublicKey)
4. Returns the IPv6 address to the application

When the application subsequently sends packets to that address, the identity
cache already contains the mapping needed for routing.

### DNS Name Format

```text
npub1xxxxxx...xxxxx.fips
my-laptop.fips
```

A name is one label followed by `.fips`, in any letter case. The label is an
alias or an npub. The responder looks for an alias first, in the hosts file
and among the `alias` fields of the configured peers, and uses the npub the
alias stands for; otherwise it reads the label itself as an npub. Either way
the address is derived from the npub, so an alias and its npub give the same
address. A name with more labels, such as `www.my-laptop.fips`, does not
resolve. [host-aliases.md](../how-to/host-aliases.md) covers setting aliases,
and [dns.md](../reference/dns.md) lists what the responder answers.

### Traffic Without Prior DNS Lookup

A packet may arrive at the TUN for an `fd00::/8` destination without a prior DNS
lookup — cached address, manual configuration, etc. Since the address derivation
is one-way, the npub cannot be recovered from the address alone.

FIPS returns ICMPv6 Destination Unreachable (Code 0: No route to destination)
for packets to unknown addresses. The identity cache must be populated before
traffic can be routed.

Known cache population mechanisms:

- **DNS lookup**: The primary path
- **Inbound traffic**: Authenticated sessions from other nodes populate the
  cache with their identity information

### Mesh-Interface Query Filter

The DNS responder is intended for local applications resolving `.fips`
names; queries arriving over the mesh interface itself are dropped. The
daemon records the index of the TUN interface at startup and compares
it against the arrival interface of each incoming UDP DNS query. When
they match — meaning the query came from another mesh node, not from a
local socket — the responder discards the query without replying.

Where the index is unknown but a TUN is up (an application-supplied TUN,
Windows, or a device name that did not resolve), the responder recognises
a mesh query by address instead, in
[`mesh_query`](../../crates/fips/src/ipv6tun/dns.rs). Every packet the node delivers
from the mesh into its TUN carries the remote node's `fd00::/8` address
as source and the node's own mesh address as destination. On unix a
query addressed to the node's mesh address from any other source is
dropped; on Windows, which reports no destination, a query from any
remote `fd00::/8` source is dropped, so Windows LAN clients with ULA
addresses go unanswered on a non-loopback bind while a TUN is up. A local
process sending from the node's own mesh address is always answered.

The check is implemented in
[`is_mesh_interface_query`](../../crates/fips/src/ipv6tun/dns.rs) and prevents two
classes of misbehaviour: a peer asking the daemon to resolve `.fips`
names on its behalf (which would let one node use another as an
identity-cache priming proxy), and accidental query loops where a
misconfigured resolver forwards `.fips` queries back into the mesh.
Local applications binding to the host's loopback or non-mesh
interfaces are unaffected.

## IPv6 Address Derivation

Node IPv6 addresses use the IPv6 Unique Local Address (ULA) prefix `fd00::/8`:

```text
Public Key (32 bytes)
    │
    ▼
SHA-256 → node_addr (16 bytes, truncated)
    │
    ▼
fd + node_addr[0..15] → IPv6 address (16 bytes)
```

The `fd` prefix places node addresses in the IPv6 Unique Local Address (ULA)
space defined by RFC 4193. ULAs are the IPv6 equivalent of RFC 1918 private
addresses (10.x, 172.16.x, 192.168.x) — they are reserved for local use and
are not routable over the public Internet. RFC 4193 claims a globally unique
prefix only with high probability, and says a leaked address conflicts with no
other address, not that it cannot leak: keeping these addresses inside a site
is left to border routers and firewalls (Section 4.3). FIPS also does not use
the RFC's layout of a random 40-bit Global ID in a /48. The 120 bits after `fd`
are the node's hash, so a FIPS address is as unique as that hash makes it.
These are overlay identifiers — they appear in the TUN interface for
application compatibility but have no meaning outside the FIPS mesh.

## Identity Cache

The derivation from public key to NodeAddr and IPv6 address is one-way
(SHA-256 truncation). Given a destination IPv6 address from an outbound packet
on the TUN interface, the adapter cannot recover the public key or NodeAddr
needed for FIPS routing. The identity cache provides the reverse lookup:
it maps the address prefix (15 bytes — the IPv6 address minus the `fd`
prefix) back to `(NodeAddr, PublicKey)`, allowing the adapter to route
IPv6 traffic into the mesh. This cache is needed only when using the IPv6
adapter; the native FIPS API provides the public key directly.

### Eviction Policy

The mapping is deterministic (derived from the public key) and never becomes
stale. The cache uses **LRU-only eviction** bounded by a configurable size
(default 10K entries). There is no TTL — entries are evicted only when the
cache is full and space is needed for a new entry. LRU-only eviction is
necessary because there is no other way for the FIPS router to recover the
routing identity from an IPv6 address, and IPv6 traffic for a destination may
arrive an arbitrarily long time after the DNS resolution that populated the
cache entry.

### Relationship to DNS TTL

The identity cache timeout must be longer than the DNS TTL to ensure that while
an application believes its DNS resolution is valid, the corresponding routing
entry remains present. The DNS TTL (default 300s) governs when applications
re-query; the identity cache (LRU, no TTL) is always available as long as the
entry hasn't been evicted by memory pressure.

## MTU Enforcement

The adapter sits at the boundary between the host's IPv6 stack and the
FIPS encapsulation budget. Its job is to keep IPv6 packets small
enough that they fit through the FIPS protocol envelope on every link
along the path. The cross-cutting MTU model — proactive
SessionDatagram `path_mtu` annotation, reactive MtuExceeded signals,
end-to-end PathMtuNotification echo, and per-destination MTU storage
— is documented in [fips-mtu.md](fips-mtu.md). What the adapter
contributes is the IPv6-specific overhead accounting and the TUN-side
enforcement integration.

### IPv6-Specific Overhead

For IPv6 traffic, FSP port multiplexing adds 4 bytes (port header)
while IPv6 header compression saves 33 bytes (40-byte header →
7-byte format + residual), yielding a net `FIPS_IPV6_OVERHEAD` of
77 bytes, which includes the 106-byte `FIPS_OVERHEAD` protocol
envelope: 106 + 4 + 7 - 40. The full encapsulation breakdown lives in
[fips-mtu.md](fips-mtu.md#encapsulation-overhead).

### Effective IPv6 MTU

The effective IPv6 MTU visible to applications is:

```text
effective_ipv6_mtu = transport_mtu - FIPS_IPV6_OVERHEAD
```

For typical deployments:

| Transport MTU | Effective IPv6 MTU | Notes |
| ------------- | ------------------ | ----- |
| 1280 | 1203 | Below the IPv6 minimum |
| 1357 | 1280 | UDP default (`transports.udp.mtu`); carries the IPv6 minimum |
| 1472 | 1395 | UDP set to `mtu: 1472`, e.g. over 1500-byte Ethernet |

The transport MTU here is the smallest among the transports that can send
at that moment, so the result fits whichever of them a packet leaves by. A
transport whose network interface is missing is not counted. The value
therefore changes while the node runs: plugging in a narrow interface lowers
it, and unplugging that interface raises it again. The node works it out when
a transport binds or unbinds, and once a second in case it missed a change,
and passes it to the adapter. The TUN reader and writer share one copy of the
[MSS ceiling](#tun-side-tcp-mss-clamping) derived from it and read that copy
for each packet, so a change applies to connections opened after it. A
connection already open keeps the segment size it agreed.

IPv6 mandates that every link support at least 1280 bytes. The minimum
transport path MTU for the IPv6 adapter is therefore:

```text
1280 + 77 = 1357 bytes
```

On a path below that, the ingress node fragments a host's packets of
up to 1280 bytes into IPv6 fragments the destination host reassembles
(see [fips-mtu.md](fips-mtu.md#fragmentation-policy)), down to a
transport MTU of 253 bytes (IPv6 MTU 176, at most ten fragments).
Transports with smaller MTUs (such as the planned radio transports, at
about 250 bytes) would not support the IPv6 adapter without some form of
internal fragmentation and reassembly. Otherwise, applications on those
transports would have to use the native FIPS datagram API.

### TUN-Side ICMP Packet Too Big

When an outbound packet at the TUN exceeds the effective IPv6 MTU,
the adapter generates an ICMPv6 Packet Too Big message and delivers
it back to the application via the TUN. This triggers the kernel's
Path MTU Discovery mechanism, which adjusts TCP segment sizes for
subsequent transmissions.

A host ignores a Packet Too Big that reports less than 1280, so where
the effective IPv6 MTU toward a destination is under 1280 a packet of up
to 1280 bytes is sent as IPv6 fragments instead, and a packet over 1280
is answered with a Packet Too Big reporting 1280, which the host
accepts. The node decides this, since it holds the limits: where it
would refuse a datagram as too big, it lets one whose packet can be
fragmented carry on whole (`outbound::can_split`), and splits it only
where it sends it, on an established session or when it releases the
datagrams it held while the session was set up (`outbound::split`, which
rebuilds the packet, fragments it and compresses each fragment). A held
datagram that the path known at its release is too narrow for, and that
cannot be split for it, is answered with a Packet Too Big then rather than
sent whole. The adapter reports 1280 in the Packet Too Big it builds for a
refusal, and in the one it answers itself for a destination no key names.

ICMP Packet Too Big generation is rate-limited by a token bucket per
source address (a burst of 10, then 10 a second) to prevent storms from
applications sending many oversized packets. The ICMP response is
delivered locally back through the TUN; no network traversal is needed,
so delivery is reliable.

### TUN-Side TCP MSS Clamping

The adapter intercepts TCP SYN and SYN-ACK packets at the TUN
interface and clamps the Maximum Segment Size (MSS) option:

```text
clamped_mss = effective_ipv6_mtu - 40 (IPv6 header) - 20 (TCP header)
```

Clamping is applied in three places:

- **TUN reader** (outbound): clamps MSS on outbound SYN-flagged
  segments (a local initiator's SYN, a local listener's SYN-ACK)
- **TUN writer** (inbound): clamps MSS on inbound SYN-flagged segments
  (a remote initiator's SYN as well as the SYN-ACK answering a local one)
- **Release of held packets** (outbound): a SYN-flagged segment held
  while discovery and the session handshake run is clamped again when
  the session is established, with the path MTU discovery has just
  stored, since the reader clamped it before that value was known. This
  is done by the node, not the TUN reader, so it applies to an
  [app-owned TUN](#app-owned-tun-embedded-hosts) as well

The clamp finds the TCP header behind any Hop-by-Hop, Routing and
Destination Options headers and clamps the SYN to the same ceiling as one
without them. The MSS option is the effective MTU less the fixed IPv6 and
TCP headers, and a sender takes the extension headers it sends off its own
segments (RFC 9293 Section 3.7.1), so the clamp takes nothing off for them.
It leaves a SYN behind an Authentication, Fragment or ESP header, or a
header it does not know, unclamped: the first authenticates the segment, the
second leaves part of it in other fragments, and the others hide the TCP
header. It updates the TCP checksum for the two bytes it
rewrites rather than recomputing it, so the checksum does not depend on the
pseudo-header's destination, which a Routing header can make another
address than the fixed header's.

Together, these ensure both directions of a TCP connection use
appropriately sized segments from the start, avoiding the initial
oversized packet loss that would occur with ICMP Packet Too Big
alone. The conditional clamp (per-flow lookup with cold-flow
fallback) and the rationale for `max_mss` semantics are in
[fips-mtu.md](fips-mtu.md#tcp-mss-clamping).

### ICMP Rate Limiting

Packet Too Big is limited by a token bucket per source address, as RFC
4443 Section 2.4 (f) recommends: a burst of 10, then 10 a second. A short
burst of oversized packets from one source, to one destination or to
several, is answered for each packet, so the host learns the path MTU of
every destination; a source that keeps sending them is held to the rate.

Destination Unreachable is limited by one token bucket for the whole
adapter, as RFC 4443 Section 2.4 (f) requires: a burst of 10, then 10 a
second, the defaults the RFC gives for a small or mid-size device. The
bucket covers every Destination Unreachable the host is sent: for a
destination outside `fd00::/8`, for one no key names, and for the packets
the node held for a destination it found no route to. It is one bucket
rather than one per source because nearly every packet the host sends to
the mesh comes from the node's own address.

### Packets Not Answered With an Error

Some packets the adapter cannot carry are dropped with no ICMPv6 error,
following RFC 4443 Section 2.4 (e), so that errors never answer errors and one
packet never draws an error from many nodes:

- an ICMPv6 error message or an ICMPv6 Redirect. The adapter looks for the
  ICMPv6 header behind any extension headers, not only right after the IPv6
  header
- a packet to a multicast address
- a packet whose source is a multicast address or the unspecified address
  (`::`)

A packet cut off before it shows what it carries, and a later fragment of an
ICMPv6 message, could be an error message, so neither is answered.

### ICMPv6 Errors From the Mesh

A host acts on an ICMPv6 error by the packet the error quotes, not by who
sent it: it can refuse a UDP flow or a TCP connection being opened, or lower
a path MTU. A mesh node could quote a packet of a flow it has no part in, so
the adapter delivers an ICMPv6 error (types 1 to 4) only when the quoted
packet's source is the node's own address and its destination is the node the
error came from. The session proves the second. The mesh has no routers that
send ICMPv6 errors, so no other node has reason to send one.

The adapter looks for the error behind any extension headers. It drops an
error whose quote is too short to hold both addresses, and a packet cut off
before it shows whether it is an error. A fragment after the first passes: it
cannot be judged, and is useless to the host without the first. Every other
packet passes without a look at its payload. A drop is logged at debug.

An error about a flow that [`fips-gateway`](fips-gateway.md) translated
passes, since the flow entered the mesh from the node's own address and the
error quotes it so; the host's connection tracking then hands the error to
the LAN host.

## TUN Interface

The TUN device (`fips0`) is the mechanism that connects the adapter to the
kernel's IPv6 stack. It is an implementation detail of the adapter, not its
defining feature.

### Architecture

```text
Applications (sockets using fd00::/8 addresses)
       │
       ▼
Kernel IPv6 Stack (routing: fd00::/8 → fips0)
       │
       ▼
TUN Device (fips0)
    ├── Reader Thread (blocking I/O → packet processing)
    └── Writer Thread (bounded queue → TUN writes)
```

### Setup on Each Platform

The node sets the device up itself, with system calls rather than by running
`ip`, `ifconfig` or `netsh`, so a failure carries the kernel's own error and
does not depend on another program's output. On every platform the device gets
the node's address as a `/128`, the MTU from `tun.mtu`, and a route that sends
`fd00::/8` to it.

| Platform | Device name | Set up through | Also | At a clean stop |
| -------- | ----------- | -------------- | ---- | --------------- |
| Linux | `tun.name` | netlink | A [policy rule](#policy-rule-linux) | Device and rule deleted |
| macOS | Chosen by the kernel (`utunN`) | Interface ioctls, a routing socket | | Taken down; gone once the node closes it |
| FreeBSD | Chosen by the kernel (`tunN`) | Interface ioctls, a routing socket | IPv6 enabled on the device | Taken down, not destroyed |
| Windows | `FIPS` | Wintun, IP Helper | Waits for the adapter's IPv6 interface | Route deleted; adapter removed when the node closes it |

On Windows a new adapter appears in the IPv6 stack a little after it is
created. The node waits up to 5 seconds for it, and then fails the setup.

If any step but the policy rule fails, the TUN setup fails, but the node does
not stop. It logs `Failed to initialize TUN, continuing without it` with the
cause, reports `tun_state` as `failed`, and runs on: it still forwards for the
mesh and serves native applications, but IPv6 applications on this host cannot
use the mesh. On Linux, macOS and FreeBSD the node first checks that the kernel
has IPv6 turned on, and on Linux that the new device has too; if not, the
error names what is off.

What happens when an interface named `tun.name` already exists is under
`tun.name` in
[configuration.md](../reference/configuration.md#tun-interface-tun).

### Policy Rule (Linux)

A route alone is not enough on Linux, where policy rules decide which routing
tables are looked up, and in what order. Other network software can add a rule
that sends all traffic to a routing table of its own; Tailscale is one example.
If that rule comes first, mesh traffic may never reach the `fd00::/8` route in
the main table.

The node therefore adds an IPv6 rule of its own at priority 5265, which looks
up `fd00::/8` in the main table. It carries `suppress_prefixlength 0`, which
makes the rule ignore the main table's default route. The mesh route still
matches while the node runs. If the node is killed and leaves the rule behind,
the rule finds no mesh route. Traffic to another network in `fd00::/8` then
takes the main table's own route for that network, or goes on to whichever
table has one, instead of leaving by the default route.

The next start removes a leftover rule before adding its own. If the rule
cannot be added, the node logs that and carries on with the route alone.

### Reader Thread

The TUN reader receives raw IPv6 packets from applications and processes them:

1. Validate IPv6 header
2. Extract destination `fd00::/8` address
3. Check the source is the node's own address: any other returns ICMPv6
   Destination Unreachable code 5 (source address failed ingress/egress
   policy), since the receiver rebuilds the source from the session. The
   check comes after the off-mesh answer, the hairpin and the MSS clamp, so a
   packet from any source to a destination outside `fd00::/8` is answered
   code 0 (no route), and a SYN is clamped before it is refused
4. Look up identity cache — miss returns ICMPv6 Destination Unreachable
5. Retrieve NodeAddr and PublicKey from cache
6. Look up or establish FSP session
7. Compress IPv6 header: strip addresses and payload length, build format 0x00
   payload with residual fields (traffic class, flow label, next header, hop limit)
8. Prepend port header (src_port=256, dst_port=256)
9. Encrypt with session keys
10. Route through FMP toward destination

The node does the session steps: the adapter hands it each packet
compressed, as a datagram with its destination's key. A datagram
held while its session is set up is sent when the session is
established. A SYN-flagged segment among them is clamped again first,
by the node's own path MTU map, which discovery has filled by then
(`outbound::reclamp`), and any of them over the node's limit or the
session's path MTU is sent as IPv6 fragments when it can be, and answered
with a Packet Too Big when it cannot (see
[TUN-Side ICMP Packet Too Big](#tun-side-icmp-packet-too-big)).

### Writer Thread

A single writer thread services a bounded queue of outbound packets:

- Inbound mesh traffic on port 256 (IPv6 header reconstructed from session
  context + residual fields, then delivered as complete IPv6 packets, except
  [ICMPv6 errors](#icmpv6-errors-from-the-mesh) that are not about our traffic
  with their sender)
- ICMPv6 error responses (Packet Too Big, Destination Unreachable)
- Self-addressed packets the reader hairpins back (macOS; see
  [Self-Addressed Packets](#self-addressed-packets))

The writer clamps TCP MSS on every SYN-flagged segment it writes, whatever
its source. The queue-based design eliminates contention on TUN writes and cleanly
separates concerns. New packet sources can be added by cloning the sender
handle.

The queue holds at most `node.buffers.host_channel` packets (default 4096).
No producer waits for room: a packet that finds the queue full is dropped
and counted, as a router's full output queue drops, so a writer that has
fallen behind never holds the receive loop back and never lets the queue
grow without limit. The count is shared by every clone of the sender and is
read with `TunTx::dropped`; the node logs "Host not reading; dropping packets
toward it" at warn (target `fips::ipv6tun::queue`) at the first drop and at
each doubling of the count, so a stall shows without a line per packet. Only
a queue whose reader has gone is an error to the producer.

### Self-Addressed Packets

The Linux kernel routing table processes rules in priority order:

1. **Local table**: Intercepts traffic to addresses assigned to this machine
2. **Main table**: Routes `fd00::/8` to the TUN device

On Linux, then, traffic to the node's own mesh address goes through `lo` and
never reaches the TUN reader. macOS `utun` interfaces do send self-addressed
traffic down the tunnel, so the reader checks every packet's destination
against the node's own address and, on a match, hands it to the writer,
which writes it back to the TUN (`handle_tun_packet`). The check is
unconditional on every platform.

### Status Socket

The adapter answers for its own state, such as whether the TUN is up, its name
and the IPv6 MTU, on a socket of its own beside the daemon's control socket.
The daemon's control socket does not answer for it. The adapter is a module
apart from the node, so its state is its own to report, and a socket of its own
prepares for the adapter to become a separate daemon. It changes nothing in how
packets are carried. `fipsctl` and `fipstop` read both sockets and show one
answer.

The path and commands are in
[control-socket.md](../reference/control-socket.md#ipv6-adapter-status-socket).

### Configuration

The TUN block (`tun.*`) is documented in
[../reference/configuration.md](../reference/configuration.md).

### Privileges

On Linux, creating the TUN device requires `CAP_NET_ADMIN`. The shipped Debian
systemd unit runs the daemon as `root` by default; for the
alternative — running under a dedicated unprivileged service
account with the capability granted on the binary — see
[../how-to/run-as-unprivileged-user.md](../how-to/run-as-unprivileged-user.md).

### App-Owned TUN (embedded hosts)

On platforms where FIPS is embedded rather than run as a daemon — Android,
where the `VpnService` owns the TUN fd and the app has no `CAP_NET_ADMIN`, and
iOS, where a packet tunnel extension (`NEPacketTunnelProvider`) owns the
interface and the app sees packets only through `packetFlow` — FIPS does not
create `fips0` itself. Instead the embedder owns
the fd and exchanges IPv6 packet bytes with FIPS over channels.

`Node::enable_app_owned_tun()` sets this up. It is called after `Node::new` and
before `start()` (and before the node is moved into a background task), mirroring
`control_read_handle()`, and returns two app-side channel ends:

- **app → mesh** — the embedder pushes IPv6 packets read from its fd into
  `app_outbound_tx`. `run_rx_loop` drains them through the adapter's
  `Handles::outbound` into the node's `handle_datagram`, and they are routed
  exactly as the Reader Thread's output would be.
- **mesh → app** — inbound mesh traffic on port 256 is reconstructed and written
  to the node's `tun_tx` (the same sink the Writer Thread reads); the embedder
  pulls from `app_inbound_rx` and writes to its fd. The queue is bounded at
  `node.buffers.host_channel` packets as the Writer Thread's is, so an embedder
  that falls that far behind loses packets: each is counted in
  `Node::tun_tx().dropped()`, and the node logs the warning the Writer Thread
  section names.

With the channels installed, `start()` skips system-TUN creation (it gates on
`tun_tx` being unset), so FIPS does no `CAP_NET_ADMIN` operations.

Because packets enter via `app_outbound_tx` rather than the Reader Thread, they
**bypass `handle_tun_packet`**: FIPS does not filter them by the `fd00::/8`
prefix, and of the [TUN-Side TCP MSS Clamping](#tun-side-tcp-mss-clamping) only
the clamp at the release of held packets applies: any SYN-flagged segment (a SYN
or a SYN-ACK) held until its session is established is clamped when it is
released, as on a system TUN, because the node holds and releases the
datagrams of both paths. Every other SYN-flagged segment, in either
direction, goes unclamped, since those clamps are done by the system TUN's
reader and writer. For the same reason a packet of up to 1280 bytes on a
path under 1280 is sent as IPv6 fragments, as on a system TUN.
Nor does FIPS refuse an off-mesh destination up front: `Handles::outbound`
looks up bytes 1 to 15 of any destination among the keys the node can route to,
and on a miss answers with ICMPv6 Destination Unreachable on `app_inbound_rx`,
sourced from the node's own mesh address; a key it holds is resolved again by
`handle_datagram` through the node's identity cache. An oversize packet to an
`fd00::/8` destination gets Packet Too Big on the same channel; one to any
other destination is answered as
undeliverable, with Destination Unreachable, or with nothing for a multicast
group, since the mesh could not carry it at any size. A packet
whose source is not the node's own mesh address is not forwarded; it is
answered with Destination Unreachable code 5, as on the system TUN. The
embedder is therefore responsible for routing only `fd00::/8` to its TUN, for
expecting ICMPv6 errors on `app_inbound_rx`, and for clamping TCP MSS on
SYN-flagged segments in both directions.

On iOS the same contract maps onto the packet tunnel provider: the
`NEPacketTunnelNetworkSettings` carry an `NEIPv6Settings` with the node's mesh
address (prefix length 128) and a single included route, `fd00::/8`; the
settings' `mtu` is 1280, the IPv6 minimum and the system TUN's default
(`tun.mtu`), never the node's effective IPv6 MTU, which can be lower (the node
fragments on narrower paths, as it does behind the system TUN); packets from
`packetFlow.readPackets` go to `app_outbound_tx`, and packets from
`app_inbound_rx` go back through `packetFlow.writePackets` as `AF_INET6`.

### App-Owned DNS Path (embedded hosts)

An embedded host that owns the TUN fd generally has no system DNS socket to aim
at the responder either. On Android, `VpnService.Builder.addDnsServer()` takes an
address with no port — the resolver always uses 53, which an unprivileged app UID
cannot bind — and it points the resolver *into* the tunnel, so `.fips` queries
surface as IPv6/UDP packets on the app's own fd rather than at any socket FIPS
holds. The [DNS responder](#dns-integration) itself needs no changes for this:
its bind is a plain UDP socket, and with no system TUN the
[mesh-interface filter](#mesh-interface-query-filter) has no interface index
and falls back to recognising mesh queries by the node's own mesh address.

`Node::dns_local_addr()` closes the gap. It reports the address read back off the
bound socket — so a `dns.port = 0` config yields the port the kernel assigned —
and is `None` when no responder came up. The embedder lifts the DNS payload out
of the packet it read, sends it to that address over an ordinary UDP socket of
its own, and splices the answer back into a reply packet.

It is a one-shot read taken after `start()` returns and before the node is moved
into a background task, because `run_rx_loop` then borrows the node exclusively
for its whole lifetime and no `&Node` remains to call it on. By that point the
value is settled: the responder is either up for the rest of the node's life or
it never came up.

iOS is the same shape. The packet tunnel provider sets an `NEDNSSettings`
whose server is an address inside `fd00::/8`, with `matchDomains = ["fips"]`
(and `matchDomainsNoSearch`), so only `.fips` names are sent to it; because
that address is routed into the tunnel, each query arrives as an IPv6/UDP
packet on `packetFlow` and is proxied to the responder as above.
Names outside `fips` keep using the device's own resolver.

Proxying to the responder rather than resolving in the app is what keeps the
[identity cache](#identity-cache) warm. Answering a `<npub>.fips` query is what
registers that peer's public key, and its IPv6 address is a truncated hash of a
hash of the pubkey — the key cannot be recovered from the IPv6 address alone. An
app that resolves the AAAA itself leaves the cache empty, and the first packet to
the resolved name is rejected with ICMPv6 Destination Unreachable. Direct
neighbours mask the omission, since their identity arrives with the Noise
handshake and never needed resolving.

The address is retracted on `stop()`, and also when the responder ends on its
own at runtime. `run_dns_responder` never returns, but the responder runs inside
a wrapper that reports a panic as a DNS exit on the adapter's exit channel. The
node's receive loop hands that exit to the adapter, which retracts the address
before the node republishes its health, so an embedder never reads an address
nobody answers on. Watching a responder that dies mid-run is still not
something an embedder can do today, and would in any case need a way to read
live node state from a backgrounded `run_rx_loop` — a general gap rather than a
DNS-specific one.

## Implementation Status

| Feature | Status |
| ------- | ------ |
| TUN device creation and configuration | **Implemented** |
| Address, MTU and route setup by system calls (Linux, macOS, FreeBSD, Windows) | **Implemented** |
| `fd00::/8` policy rule (Linux) | **Implemented** |
| TUN reader/writer threads | **Implemented** |
| ICMPv6 Destination Unreachable | **Implemented** |
| ICMPv6 Packet Too Big | **Implemented** |
| ICMP rate limiting (per-source) | **Implemented** |
| ICMPv6 errors from the mesh checked against their sender | **Implemented** |
| TCP MSS clamping (SYN + SYN-ACK) | **Implemented** |
| DNS service (.fips domain) | **Implemented** |
| DNS responder mesh-interface filter | **Implemented** |
| App-owned TUN (`Node::enable_app_owned_tun`) | **Implemented** |
| App-owned DNS path (`Node::dns_local_addr`) | **Implemented** |
| Port-based service multiplexing (port 256) | **Implemented** |
| IPv6 header compression (format 0x00) | **Implemented** |
| Per-destination route MTU (netlink) | Planned |
| Transit MTU error signal | **Implemented** |
| Path MTU tracking (SessionDatagram field) | **Implemented** |
| Path MTU notification (end-to-end echo) | **Implemented** |
| Endpoint fragmentation/reassembly | Transport drivers |
| IPv6 fragmentation at the ingress node (paths under 1280) | **Implemented** |

## Design Considerations

### Path MTU Discovery and Fragmentation Policy

Path MTU Discovery (proactive `path_mtu` annotation, reactive
MtuExceeded, end-to-end PathMtuNotification) and the fragmentation
policy that drives the design (none in transit; at the ingress node
only below 1280) both live in the unified MTU treatment at
[fips-mtu.md](fips-mtu.md). The adapter is a consumer of that model —
its job is to enforce the resulting effective IPv6 MTU at the TUN with
ICMP Packet Too Big, TCP MSS clamping and, below 1280, IPv6
fragmentation.

## References

- [fips-concepts.md](fips-concepts.md) — Protocol overview
- [fips-architecture.md](fips-architecture.md) — Layer architecture and
  identity model
- [fips-session-layer.md](fips-session-layer.md) — FSP (below the adapter)
- [fips-mtu.md](fips-mtu.md) — Unified path MTU model (proactive,
  reactive, hysteresis, fragmentation policy)
- [../reference/wire-formats.md](../reference/wire-formats.md) — FSP and
  SessionDatagram wire formats
- [../reference/configuration.md](../reference/configuration.md) — TUN
  configuration parameters
- [../how-to/run-as-unprivileged-user.md](../how-to/run-as-unprivileged-user.md)
  — privilege options for the daemon, including the unprivileged
  service-account path
