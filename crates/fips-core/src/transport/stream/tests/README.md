# crates/fips-core/src/transport/stream/tests

Unit tests for the files one level up. None needs a socket, a runtime or a
clock.

- `mod.rs`: declared from `../mod.rs` as `mod tests`. The depths and times are
  the ones deployed nodes count on, written out as numbers; and a frame is a
  msg2 by its version and its phase.
- `conn.rs`: attached from `../conn.rs` with `#[path]`. Two connections
  accepted from one remote address on two local ones have two keys, and a
  dialled one has another; and a key tells which end opened its connection.
- `inbound.rs`: attached from `../inbound.rs` with `#[path]`. What counts as
  one source; which cap applies; and which deadline a read has, with those
  a host sets and without.
