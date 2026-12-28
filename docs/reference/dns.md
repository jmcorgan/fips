# `.fips` DNS

How `.fips` names are formed and how FIPS answers DNS queries for them.
Two programs answer:

- **The daemon's responder**, on `[::1]:5354` by default, returns a
  node's mesh address.
- **The gateway's listener**, on `[::1]:5365` by default, is part of
  `fips-gateway`, a service running alongside the fips daemon. It asks
  the daemon's responder and returns an address from its own pool.

Both use UDP only. The settings are
[`dns.*`](configuration.md#dns-responder-dns) for the daemon and
[`gateway.dns.*`](configuration.md#gateway-dns-gatewaydns) for the
gateway.

## Names

A name has exactly two labels, `<npub>.fips` or `<hostname>.fips`, in
any letter case, with or without a trailing dot. A longer name such as
`www.<hostname>.fips` does not exist.

The daemon looks the first label up as a hostname, then reads it as an
npub. A hostname cannot start with `npub1`, so the two never collide.

- **npub**: the 63-character NIP-19 form of a public key, in upper,
  lower or mixed case. Each key has one npub, up to letter case: text
  with a bech32m checksum or with non-zero padding bits does not
  resolve.
- **hostname**: a name from the hosts file, or the `alias` of a
  configured peer.

The address is computed from the npub. An answer therefore does not
show that the node exists or can be reached.

The hosts file wins over a peer alias of the same name. Its format is in
[../how-to/host-aliases.md](../how-to/host-aliases.md), and it is read
from:

| Platform | Hosts file |
| -------- | ---------- |
| Linux | `/etc/fips/hosts` |
| macOS, FreeBSD | `/usr/local/etc/fips/hosts` |
| Windows | `C:\ProgramData\fips\hosts` |

## Responses

| Query | Daemon | Gateway |
| ----- | ------ | ------- |
| AAAA for a name that resolves | `NOERROR` with the mesh address | `NOERROR` with a pool address |
| ANY for a name that resolves | `NOERROR`, no records | As for AAAA |
| Any other type for a name that resolves | `NOERROR`, no records | `NOERROR`, no records |
| A `.fips` name that does not resolve | `NXDOMAIN` | `NXDOMAIN` |
| A name outside `.fips` | `NXDOMAIN` | `REFUSED` |
| Class other than IN or ANY | `REFUSED` | `REFUSED` |
| Opcode other than `QUERY` | `NOTIMP` | `NOTIMP` |
| No question, or a malformed one | `FORMERR` | `FORMERR` |
| The daemon does not answer, or the gateway has no pool address to give | | `SERVFAIL` |

The gateway's `SERVFAIL` cases are in
[../design/fips-gateway.md](../design/fips-gateway.md#dns-resolution-flow).

A reply carries the query's ID and its RD and CD bits. The daemon sets
AA and the gateway sets RA, except on `NOTIMP`, `FORMERR` and the
`REFUSED` for a wrong class, which carry neither. `NOTIMP` and `FORMERR`
are a header alone; every other reply repeats the question. No reply
carries an EDNS record, and none is long enough to be truncated.

The gateway adds an SOA record to `NXDOMAIN` and to `NOERROR` without
records, so a client can cache them for up to `gateway.dns.ttl` seconds.
The daemon adds none.

An AAAA answer from the daemon also registers the node's key with the
daemon, which it needs before it can route traffic to the address. The
other types do not. The gateway always asks the daemon for AAAA, so a
query of any type through it registers the key.

## Datagrams dropped without a reply

Both programs drop these. The log line `DNS datagram dropped`, at debug
level, gives the reason:

| `reason` | Datagram |
| -------- | -------- |
| `short` | Shorter than a DNS header (12 bytes) |
| `fills-buffer` | 4096 bytes or longer |
| `response` | A response, not a query |
| `service-port` | Sent from port 0, 7, 13, 17, 19 or 37 |
| `not-query-shaped` | More than one question, any answer or authority record, or more than one additional record |

Queries from the mesh are dropped too; see
[Bind address and unanswered queries](#bind-address-and-unanswered-queries).

## TTLs

| Answer | Setting | Default |
| ------ | ------- | ------- |
| Daemon, AAAA | `dns.ttl` | 300 s |
| Gateway, AAAA | `gateway.dns.ttl`, or less for a name that has carried no traffic yet | 60 s |
| Gateway, no records or `NXDOMAIN` | `gateway.dns.ttl` | 60 s |

The largest TTL is 2147483647, because resolvers read a larger one as
zero. A larger setting is used as 2147483647, with a warning in the log.

The daemon's answer for an `<npub>.fips` name cannot go stale. The
answer for a hostname can: after it is pointed at another npub, a client
may keep the old address for up to `dns.ttl` seconds.

## Bind address and unanswered queries

`dns.bind_addr` is one IP address, `::1` by default. An IPv6 wildcard,
`"::"`, takes IPv4 queries as well.

On Linux and FreeBSD, `fips-dns-setup` always points the host's resolver
at `[::1]:5354`, so with another port, or an address that does not
include `::1`, configure the resolver yourself. On pfSense the package
sets `127.0.0.1`, and its `fips-dns-setup` follows `dns.bind_addr` and
`dns.port` but refuses a wildcard address.

If the address does not parse or the port is taken, the daemon logs
`Invalid dns.bind_addr; DNS responder not started` or
`Failed to start DNS responder`, and runs on without it, in the
`degraded` state.

A bind address other than loopback answers every host that can reach it,
with the exceptions below. They keep other mesh nodes from using the
responder, and keep replies out of the mesh.

The gateway's listener, which `gateway.dns.listen` binds, drops every
query that arrives on the mesh interface. It answers an `fd00::/8`
client as the Linux rows below say for `"::"` and for one address with
the index unknown, so a ULA client on the LAN is answered on either
kind of bind.

### Queries from the mesh

| Case | Dropped |
| ---- | ------- |
| Linux, macOS, FreeBSD, with the daemon's own TUN | Every query that arrives on the mesh interface |
| The same, with a TUN whose interface index is unknown, and Android | Every query to the node's own mesh address from any other source, including a LAN client that asks that address |
| Windows, with a TUN up | Every query from an `fd00::/8` address other than the node's own, including LAN clients with ULA addresses |
| No TUN up | None |

The index is unknown when an application supplies the TUN, and when the
daemon logs a line at start that begins `Mesh interface index
unresolved; DNS mesh filter falls back to`.

On Linux, a query this host sends to its own mesh address counts as
arriving on the mesh interface. Point a local resolver at loopback.

### Queries from an `fd00::/8` address on another interface

Such a source can be a LAN host with a ULA address, or a host that
forges a mesh address. The responder answers only where it can keep the
reply from being routed into the mesh:

| Platform | Bind address | Reply |
| -------- | ------------ | ----- |
| Linux | `"::"` | Sent only out of the interface the query arrived on |
| Linux | One address, mesh interface known | None, not even to a ULA client on the same link. Use `"::"` to serve a ULA LAN |
| Linux | One address, no TUN or index unknown | Sent only if the routing table takes it back out of the arrival interface or delivers it on this host |
| macOS, FreeBSD, Android | Any | As in the row above. With one address and the mesh interface known, also none when the arrival interface is unknown |
| Windows, no TUN up | Any | Sent by the routing table; there is no mesh route |

With `"::"` on Linux, two more kinds of query get no reply: one from a
ULA client whose queries arrive on a different interface than the one
that leads back to it, and one from a local process that sends from the
node's mesh address to another of the node's addresses.

These rules have limits:

- **Linux, `"::"`, on a node that forwards IPv6.** A router that routes
  `fd00::/8` back to the node can return the reply to the node's TUN.
  The IPv6 adapter refuses it if it left from a LAN address, the usual
  case. If the arrival interface has no preferred global-scope address
  (a ULA counts), the reply leaves from the node's mesh address and
  enters the mesh when the forged source is a node this node knows.
- **The routing-table check** reads the outgoing interface from the
  source address the kernel picks, so the mesh interface must have an
  IPv6 address. The daemon's own TUN always does. When a TUN is up but
  no interface holds the node's mesh address (an application-supplied
  TUN without one), a reply is sent only on this host or to a client on
  one of the arrival interface's own prefixes, so a ULA client behind a
  LAN router gets none. An application that puts the mesh address on
  another interface and leaves its TUN without one is not covered.
- **Linux policy routing** by source address can send a reply from a
  responder bound to one address by a different route than the check
  assumed.

The rules were measured on Linux and FreeBSD. macOS and Android run the
same code but were not tested.

## See also

- [configuration.md](configuration.md#dns-responder-dns): the `dns.*`
  keys and the host map.
- [../how-to/host-aliases.md](../how-to/host-aliases.md): give nodes
  short names.
- [packages.md](packages.md#fips-dns-integration): how each package
  points the host's resolver at the daemon.
- [../design/fips-ipv6-adapter.md](../design/fips-ipv6-adapter.md): how
  an address is derived from an npub.
- [../design/fips-gateway.md](../design/fips-gateway.md): the gateway's
  DNS flow and pool.
