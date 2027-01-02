# crates/fips-core/src/transport/udp

What a transport over UDP decides about its datagrams: what a received one is, how
large the buffer for one is, how long to wait after a read that failed, which address
families a socket can send to, which address of a name it takes, how long it uses that
address, and what becomes of a datagram sent to a name that has none yet. How large a
packet may be is decided one level up, in `mtu`.
Binding a socket, reading, sending, waiting, asking a resolver, counting and logging
are the host's.

Hidden from the docs, and outside the crate's semver promise. fips-mesh uses it in
`transport::udp`, where `Classifier` and `DatagramClass` are public, and its node
asks `dial_addr` through `transport::udp_dial_addr`.

## Files

- `mod.rs`: declares the modules and re-exports what a host uses. `classify` and
  `names` are public modules of their own.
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
- `names.rs`: `numeric`, the address that an `ip:port` is by itself, and `Names`, what
  a transport knows of the names it sends to.
  - An address is current for 60 s (`TTL`). After that the name is looked up again,
    and until an hour after it was found (`STALE_AFTER`) the old address still serves
    while that runs or when it fails. At most 256 names are remembered.
  - `ask` says what is known of a name and whether to look it up (`Asked`). The sender
    that is told to waits for the answer, at most `COLD_WAIT` (250 ms), and
    `Found::after` says what it has then.
  - `hold` keeps a datagram until the lookup ends, at most four for each name
    (`MAX_HELD`), and `Hold::target` says whether it goes to the old address at once,
    is held, or is refused. One that goes to the old address leaves a copy here.
  - `answered` and `lost` end a lookup, and `answered` gives back what to send and
    what to count as lost (`Settled`). `stop` drops what is held.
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
- **A name is looked up by one sender at a time, and only that one waits.** The
  others get the old address, or have their datagram held.
- **Each `Asked::LookUp` is followed by one `answered` or `lost`.** Without it the name
  counts as being looked up for good. A host calls `lost` also when the lookup dies.
- **A copy is not a datagram lost, nor one to send twice.** It goes out only to an
  address other than the one its datagram went to, and a failed lookup does not count
  it. The same bytes are held once, so a handshake that is sent again waits once.
- **All that is held for a name goes out by what the first came with**, in the order it
  was held, unless the transport has stopped since.
- **The names are strings that strangers may choose.** So there is a limit to how many
  are remembered, and they are kept in order and not by a hash that would need a
  random key.
- **No socket and no clock.** The time is handed in. `classify`, `hear`, `Reads::came`,
  `reaches` and `numeric` are asked for each datagram or each read, and allocate
  nothing; only a datagram that is held is copied.
