# crates/fips-core/src/transport/udp/tests

Unit tests for the files one level up. None needs a socket, a name server, a runtime
or the system's clock. Each file is attached from the source file of its name with
`#[path]`.

- `classify.rs`: what the default filter discards and passes, that a classifier of
  the host's decides in its place, what a whole datagram is heard as, and that one cut
  short is that whatever is left of it, with no classifier shown it.
- `reads.rs`: the waits after failed reads, in a row and started again by a read that
  gives a datagram at each step of them, and the size of a receive buffer.
- `family.rs`: which pairs of a socket and an address a send is refused for and a
  dial is refused or rewritten for, with the one direction in which the two differ;
  the text of the refusal; and which of the addresses found for a name is taken.
- `names.rs`: `Names` on a clock that only the test moves, one script for each rule: an
  address at the limits of its two ages, one lookup at a time for each name, what a
  sender has when its wait is over, where a datagram that was held or refused goes, how
  many are held, what an answer, a failure, a loss and a stop do with them, and which
  names are forgotten for a new one. Random calls from fixed seeds then have to agree
  with the same rules over plain lists, and every kind of answer has to have come up.
