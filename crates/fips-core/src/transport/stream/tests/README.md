# crates/fips-core/src/transport/stream/tests

Unit tests for the files one level up. None needs a socket or a runtime, and the
only clock is one that the test moves.

- `mod.rs`: declared from `../mod.rs` as `mod tests`. The depths and times are
  the ones deployed nodes count on, written out as numbers; and a frame is a
  msg2 by its version and its phase.
- `conn.rs`: attached from `../conn.rs` with `#[path]`. Two connections
  accepted from one remote address on two local ones have two keys, and a
  dialled one has another; and a key tells which end opened its connection.
- `inbound.rs`: attached from `../inbound.rs` with `#[path]`. What counts as
  one source; which cap applies; and which deadline a read has, with those
  a host sets and without.
- `table.rs`: attached from `../table.rs` with `#[path]`, one rule of the table
  of connections in each. Which limit a refusal names, what counts under it, and
  that a host may have no limit for a source;
  which connection an address stands for; that one with the same name replaces the
  one before; when an address may be dialled, and that a dial's failure is told
  once and gives way to the next dial; that what nobody asks about is taken out in
  time, and only that;
  how long an accepted connection may take over its first frame and each later
  one; that a closed connection frees its place and address at once and is a
  closing one until its writer has ended; how many frames of each lane may wait,
  in what order the writer is given them, when it is woken and when it is told to
  stop; that it is known whether a msg2 was sent; that a connection leaves once,
  with why and with how many frames; and that an end reported late takes out
  nothing else.
- `script.rs`: attached from `../table.rs` as `mod script_tests`. Its `Host` is
  a transport without its sockets: it asks the table and does what it is told,
  on the test clock, which it moves from one deadline to the next. Each test but
  one is a script, a list of events, each with everything the host then does:
  how long a peer may stay silent, also while the node is slow to take a frame;
  when a place or an address is free again, with a limit for each source and
  without; which connection a frame goes to; one dial at a time, whose failure
  is told once; a connection that is there to use from when it opens, and is
  ended if nobody does; what goes out first; what a closed connection's writer
  may still do; and that a stop leaves nothing to come. The last test plays 750
  random sequences of the same events, the last 250 with no limit for a source,
  each replayed from its seed, which a failure names, and checks after every
  event that each connection and dial is in one place, the counts are those of
  the entries, no limit is passed and nobody is refused below one, every address
  leads to its own connections, no frame is lost or out of order, no writer
  sleeps over one, and just what is overdue is taken out; and at the end that
  each connection that joined has ended once. New rules of the table get a
  script here.
