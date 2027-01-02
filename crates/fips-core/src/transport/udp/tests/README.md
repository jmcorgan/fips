# crates/fips-core/src/transport/udp/tests

Unit tests for the files one level up. None needs a socket, a name server, a runtime
or a clock. Each file is attached from the source file of its name with `#[path]`.

- `classify.rs`: what the default filter discards and passes, that a classifier of
  the host's decides in its place, what a whole datagram is heard as, and that one cut
  short is that whatever is left of it, with no classifier shown it.
- `reads.rs`: the waits after failed reads, in a row and started again by a read that
  gives a datagram at each step of them, and the size of a receive buffer.
- `family.rs`: which pairs of a socket and an address a send is refused for and a
  dial is refused or rewritten for, with the one direction in which the two differ;
  the text of the refusal; and which of the addresses found for a name is taken.
