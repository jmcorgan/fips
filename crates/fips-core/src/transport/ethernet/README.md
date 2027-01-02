# crates/fips-core/src/transport/ethernet

What a transport that speaks raw Ethernet frames decides about them: how a packet
and a beacon are written, what a received frame is, which addresses may be sent
to, how large a packet may be, which neighbours are kept until the node asks, when
to beacon, and when a socket that keeps failing is given up.
Opening a socket on an interface, reading, sending, waiting, counting and logging
are the host's. When the interface counts as there is decided one level up, in
`presence`.

Hidden from the docs, and outside the crate's semver promise. fips-mesh uses it in
`transport::ethernet`, on Linux and macOS alike.

## Files

- `mod.rs`: declares the modules and re-exports what a host uses.
- `wire.rs`: the bytes, and nothing else that knows them. `data_frame` puts the
  3-byte header (`HEADER_LEN`) before a packet; `data_payload` takes it off again
  with the padding, or says why it cannot (`DataFrameError`). `Beacon` is what a
  node broadcasts of itself: `bytes` writes it, `read` takes it from a frame, and
  `hint` is the key its sender claims.
- `frame.rs`: `hear`, what a received frame is (`Heard`): nothing, a frame from a
  group address, a packet, a malformed data frame, a beacon, or a type this node
  does not know. `destination`, the one host's address that a frame may be sent to,
  or `BadMac`. `payload_mtu`, the transport's MTU on an interface, or `TooSmall`;
  `UNBOUND_MTU`, what it says before it has one; and `buffer_len`, the size of a
  receive buffer.
- `neighbours.rs`: `Neighbours`, who was heard since the last look, by MAC
  address. `add` keeps a neighbour or refuses it, and `take` gives all of them
  (`Taken`) and says when refusals are worth a line in the log.
- `loops.rs`: what the two loops of a binding go by; each loop has a value of its
  own. `Reads`: the wait after a failed read, 100 ms for each failure in a row, and
  none after the fifth, which gives the socket up; the thread that reads for the
  loop on macOS has one of its own. `Beacons`: one
  beacon at once and then one at each interval, and the third failure in a row after
  the first beacon gives the socket up.
- `tests/`: the unit tests; its README describes it.

## Wire format

- Data frame: `[0x00][length:2 LE][payload][padding]`
- Beacon: `[0x01][version 0x01][x-only public key:32]`, 34 bytes, which may be
  followed by padding

## Invariants

- **Only `wire.rs` knows an offset.** The other files and every test but
  `tests/wire.rs` build and read frames through it.
- **Nobody on the segment is trusted.** Any host can send any frame, under any
  source address. A frame from a group address is dropped, since an answer to one
  would reach every host. At most 1024 neighbours are held, a neighbour that is
  held is refreshed even when there is no room, and refusals are told at the first
  and then at each tenfold, so that a flood costs neither memory nor log. The key
  in a beacon is a claim, which the handshake proves.
- **A beacon is read only if it is wanted.** With listening off its key is not even
  checked. The host counts it all the same.
- **Neighbours come out in the order they were last heard**, because the node dials
  in that order and a neighbour chooses its own address.
- **Beacons keep their times.** Each is due one interval after the last was due, not
  after it went out, so a late one does not put off the rest.
- **Giving a socket up is how a dead one is found.** The loop ends, and the presence
  machine is told that it no longer runs. Nothing here opens a socket again.
- **No socket, no clock and no randomness.** The time is handed in. The table is an ordered map, so it
  needs no random key against chosen addresses.
