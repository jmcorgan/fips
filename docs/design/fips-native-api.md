# Native Datagram API

The native datagram API lets a local program move bytes between two public keys
over FSP, with no IPv6 emulation and no TUN device in the path. A program calls
`connect` for a flow to a public key and a port, or `bind` for a port to receive
flows on, and from then on uses ordinary socket calls.

This document explains what the interface is for and where its edges are. For
the surface itself — every type, method, errno and command — see
[../reference/native-api.md](../reference/native-api.md). For the steps to enable
it and write a program, see
[../how-to/use-the-native-datagram-api.md](../how-to/use-the-native-datagram-api.md).

## Where it sits

![Stack comparison](diagrams/fips-native-api-stack-comparison.svg)

The two endpoints at the top are the same node reached two ways. **The
`fips://` form is illustrative**: no code in this repository parses it, nothing
registers the scheme, and the API takes a key and a port as separate arguments
rather than a URL. It is drawn because it is the shape an address takes on that
side, against a `.fips` name the adapter's DNS really does resolve.

Read row by row, the native path replaces three layers and declines to replace a
fourth. FSP takes TLS's place and anchors trust in the key rather than in a
certificate authority. FMP takes IPv6's place and routes by spanning tree and
bloom filter rather than by address prefix, with the address derived from the
key. The transport layer takes the medium's place and can be several media at
once.

**There is nothing where TCP was**, and on the native path that is the single
most consequential row today. No acknowledgement, no retransmission, no ordering
and no flow control: a program that needs any of them builds it into its own
payload.

The row stays empty, and nothing on this surface is waiting to fill it. A
program that needs reliability runs TCP over `fips0`, as the next paragraphs
explain; that is the intended answer, not a stopgap. A program written as if a
reliability layer were underneath fails in the ways this document's "not a
reliability layer" section describes.

**The two paths are not alternatives at the bottom.** They converge. An
unmodified IPv6 program does not stop at a wire: its packets reach `fips0`, and
the adapter hands each one to FSP as a payload. That is the arrow running up the
middle of the diagram, and it is why the left stack is drawn ending at an
interface rather than at Ethernet.

So the whole left column runs *inside* the right one. **TCP included** — which
is the practical answer to the empty row above it. A program that needs a
reliable ordered stream over the mesh already has one: run it over `fips0` and
let TCP do what TCP does, inside FSP's encryption. What the native API offers
instead is the same mesh with four layers of machinery removed, for a program
willing to do without them.

The bottom of the diagram is not always the bottom of the stack either. When
FIPS overlays an existing network its transport is UDP, which still rides IP and
Ethernet beneath; when the mesh *is* the network, a transport sits on a link
directly.

## What it is instead of

The fastest way to place the interface is by contrast with the TUN device, which
is the other way a program gets FIPS traffic.

| | TUN interface | Native datagram API |
| --- | ------------- | ------------------- |
| Addressing | IPv6 address | public key, written as an npub |
| Name resolution | DNS over the mesh | none: the program supplies the key |
| Kernel object | TUN device, routes | a `FipsStream` per peer |
| Encapsulation | IPv6 emulated over FSP | FSP port pair, no IP layer |
| Program sees | an IP network | a `FipsStream` |
| Privilege | `CAP_NET_ADMIN` to create the device | membership of group `fips` |
| Demultiplexing | by address and port | by flow, one stream each |

**The IPv6 emulation is not removed by this interface.** It continues to run
beside it on FSP port 256, which is why that port and the tier around it are
refused to a program. What the native API removes is a program's *dependence* on
it: a program that wants to move bytes between two known public keys no longer
has to acquire an IPv6 address, resolve a name, and hand its payload to a
protocol stack that will encapsulate it again.

Both paths reach the same place. A native datagram and an emulated IPv6 packet
are both FSP payloads with a port pair, carried in the same encrypted session to
the same peer. The difference is entirely on the local side of the daemon.

## Status

**The wire is connected**: a datagram sent on a flow leaves the node over FSP,
and one arriving on a held port reaches its flow.

**The interface around it is experimental.** It is not versioned, it has no
compatibility promise, and three of its five commands exist only to let the
daemon's own checks drive the receive path without a peer. It is Linux, FreeBSD
and macOS only — Windows cannot be supported, as it has no `SCM_RIGHTS` — and it
is off by default.

## Grants and shares

Two limits here can look arbitrary: a program may not use ports 256 to 1023,
and one peer, known by its key, may not fill the flow table. Both follow from
the node having one port table and one flow table, which every local program
shares.

**Ports 256 to 1023 are for FIPS standard services.** A peer that sends to port
256 expects the IPv6 shim, on every node. If any program that can open the
socket could use the range, a peer could no longer tell a service from a program
that had taken its number. The API therefore refuses the range to every client.
It refuses it as a remote port too, so a program cannot send to a peer's
standard service in this node's name.

**A grant names who may use a port in that range.** Each port has one grantee,
so the configuration decides who answers on it, not which program started first.
The IPv6 adapter is the one grantee in effect today. It runs inside the daemon,
reaches FSP without this socket, and has port 256 built in, whether or not the
API is enabled. An entry in `node.native_api.grants` is checked when the node
starts and gives a socket client nothing yet, because the socket does not read
who is calling. See
[Grants](../reference/configuration.md#grants) for the list's rules.

**A share keeps one key from filling the table.** An arriving flow takes a slot
before any program has seen it, and nothing in front of the listener decides
which peers may open one. So the inbound flows of one key are held to a quarter
of `max_flows`, which at the default leaves room for 64 at once. Flows a local
program opens do not count, because opening them was that program's choice.
There is no such share between local programs, as the next section says. See
[Enabling it](../reference/native-api.md#enabling-it) for what the share counts.

## What this is not

**Not a stable interface.** It is an experiment on the v1 wire. Names, fields,
reply shapes and the command set may change without a deprecation cycle.

v1 and v2 are generations of the FIPS protocol itself, the wire format nodes
exchange. They are not versions of this API, and they are separate from release
numbers. The deployed mesh speaks v1; v2 is a redesign that is still being
specified.

**Not the application interface of v2.** An application interface for the v2
protocol is planned and is not yet designed. Nothing here governs it. The one
thing this interface takes from the v2 design work is the FSP port tiers,
because port 256 already carries the IPv6 shim on the deployed wire and a new
service must not collide with it.

**Not a reliability layer.** There is no acknowledgement, no retransmission, no
ordering guarantee and no flow control between the two ends. A datagram is
carried or it is dropped. Some drops are counted inside the daemon and none are
reported to a program for real traffic. A program that needs delivery guarantees
builds them itself, on top, in the payload — or runs over `fips0` and lets TCP
provide them.

Reliable Object Delivery (ROD), part of the v2 design, does not fill this gap
either. It is internal to the protocol: it carries one bounded object, such as
a routing snapshot too large for one packet, across a single link between
neighbouring nodes. It is not a stream transport for programs. **Nothing here
waits for a reliability layer**: no field, reply shape or command on this
surface is reserved for one, and a program written today should assume there is
none.

**Not an authorization boundary.** The socket's group ownership is the whole of
the access control. Any process that can open it can send as this node's identity
and can receive mesh traffic on any port it can claim, and there is no per-program
separation beyond the port registry. Because the descriptor carries the flow, a
process handed one over `SCM_RIGHTS` can send as this node on that flow without
ever opening the socket. See
[../reference/security.md](../reference/security.md#native-datagram-api).

The remote side has no boundary either. A flow arriving on a held port is
accepted from any node that has a session with this one, and nothing checks
who is calling: the only limits on arrivals are counts, namely the listener's
backlog, `max_flows`, and the quarter of `max_flows` one peer may hold as
inbound flows. A program that serves only some nodes checks each flow's
`peer_addr()` itself, and refusing a flow by dropping it holds the flow's slot
until the listener closes (see
[../reference/native-api.md](../reference/native-api.md#fipslistener)). The
`fips0` firewall does not help here: native datagrams never pass through the
TUN, in either direction, so the `inet fips` nftables table neither filters
nor counts them.

**Not multi-tenant.** `max_flows` is node-wide with no per-program share, so one
program can exhaust it, and every other program then sees `EMFILE` on `connect`
and silent drops on its listeners.

**Not a connection in the TCP sense.** A successful `connect` is a local
registration and contacts no peer. There is no handshake, no keepalive and no
notification that a peer went away. A flow ends when its descriptor closes, or
when the daemon can no longer write to it because the program shut down its
reading side, and in no other way. The one delay is an accepted flow never sent
on, which ends only once its listener has closed as well (see
[../reference/native-api.md](../reference/native-api.md#fipslistener)). In
particular **a peer cannot end your flow: it has no close to send.** That
single fact shapes every program written against this interface, and the
consequences are drawn out in
[../how-to/use-the-native-datagram-api.md](../how-to/use-the-native-datagram-api.md#four-things-that-will-bite-you).

## See also

- [fips-session-layer.md](fips-session-layer.md) — FSP, which carries the
  datagrams and owns the port pair
- [fips-ipv6-adapter.md](fips-ipv6-adapter.md) — the other consumer of FSP, and
  what this interface is an alternative to
- [../reference/native-api.md](../reference/native-api.md) — the surface, the
  line protocol and the command reference
