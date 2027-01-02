# crates/fips-core/src/transport/udp

What a transport over UDP decides about its datagrams: what a received one is, how
large the buffer for one is, how long to wait after a read that failed, which address
families a socket can send to, and which address of a name it takes. How large a
packet may be is decided one level up, in `mtu`.
Binding a socket, reading, sending, waiting, asking a resolver, counting and logging
are the host's.

Hidden from the docs, and outside the crate's semver promise. fips-mesh uses it in
`transport::udp`, where `Classifier` and `DatagramClass` are public, and its node
asks `dial_addr` through `transport::udp_dial_addr`.

## Files

- `mod.rs`: declares the modules and re-exports what a host uses. `classify` is a
  public module of its own.
- `classify.rs`: `hear`, what a datagram just read is (`Heard`): cut short, to be
  discarded, or a frame for FMP. `classify`, the second half of that: the class
  (`DatagramClass`) of a whole one under a `Classifier` of the host's, or under the
  default filter, which discards punch packets (`utils::punch`).
- `reads.rs`: `buffer_len`, the size of a receive buffer: the MTU and 100 bytes.
  `Reads`, the waits after failed reads: none after the first, then 100 ms, doubling
  to 1 s, until a read gives a datagram.
- `family.rs`: `reaches`, whether a socket may be asked to send to an address, or
  `WrongFamily`, whose text names both ends; `dial_addr`, the address at which a
  socket reaches a remote, or `None`; and `pick`, which of the addresses found for
  a name a socket sends to.
- `tests/`: the unit tests; its README describes it.

## Invariants

- **Every path that receives for an instance asks here**, with the instance's
  classifier, or punch packets reach FMP as frames. The shared socket asks `hear`.
  In fips-mesh a socket connected to one peer asks `classify`, after it has dropped
  what was cut short.
- **A datagram cut short is asked nothing else.** What is left of it may look like
  anything.
- **The socket that serves every peer is never given up**, unlike that of an Ethernet
  binding: a failed read may be about one peer, and the others still come in by it.
- **A send and a dial do not ask the same question.** Both refuse an IPv6 address on
  an IPv4 socket. An IPv4 address on an IPv6 socket is refused to a dial unless the
  socket is dual-stack, and then given in its IPv4-mapped form; a send leaves it to
  the kernel. Do not make one of the two.
- **An address of the socket's own family comes before the resolver's order.** DNS64
  sorts a synthesized IPv6 address first, which an IPv4 socket cannot send to.
- **No socket, no clock and no allocation.** `classify`, `hear`, `Reads::came` and
  `reaches` are asked for each datagram or each read.
