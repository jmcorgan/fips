# crates/fips-core/src/transport/udp/tests

Unit tests for the files one level up. None needs a socket, a name server or a
runtime. Each file is attached from the source file of its name with `#[path]`.

- `family.rs`: which pairs of a socket and an address a send is refused for and a
  dial is refused or rewritten for, with the one direction in which the two differ;
  the text of the refusal; and which of the addresses found for a name is taken.
