# crates/fips-core/src/transport/udp

What a transport over UDP decides about the datagrams it sends: which address
families a socket can send to, and which address of a name it takes. How large a
packet may be is decided one level up, in `mtu`.
Binding a socket, sending, asking a resolver, counting and logging are the host's.

Hidden from the docs, and outside the crate's semver promise. fips-mesh uses it in
`transport::udp`, and its node asks `dial_addr` through
`transport::udp_dial_addr`.

## Files

- `mod.rs`: declares the modules and re-exports what a host uses.
- `family.rs`: `reaches`, whether a socket may be asked to send to an address, or
  `WrongFamily`, whose text names both ends; `dial_addr`, the address at which a
  socket reaches a remote, or `None`; and `pick`, which of the addresses found for
  a name a socket sends to.
- `tests/`: the unit tests; its README describes it.

## Invariants

- **A send and a dial do not ask the same question.** Both refuse an IPv6 address on
  an IPv4 socket. An IPv4 address on an IPv6 socket is refused to a dial unless the
  socket is dual-stack, and then given in its IPv4-mapped form; a send leaves it to
  the kernel. Do not make one of the two.
- **An address of the socket's own family comes before the resolver's order.** DNS64
  sorts a synthesized IPv6 address first, which an IPv4 socket cannot send to.
- **No socket, no clock and no allocation.** The refusal formats its text only when the
  host asks for it.
