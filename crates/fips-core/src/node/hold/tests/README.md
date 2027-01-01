# crates/fips-core/src/node/hold/tests

Unit tests for the files one level up, on `testutil::TestInstant`, so no test
reads a clock or sleeps.

- `mod.rs`: the two bounds of `HoldLimits`.
- `native.rs`: `NativeHold`, attached from `../native.rs` with `#[path]`. What a
  flush asks for after each verdict, with a refusal of the first, a middle and
  the last send, the limit read again after each, what is counted, the bounds,
  the purge, and that a call with nothing held allocates nothing.
- `tun.rs`: `TunHold`, attached from `../tun.rs` with `#[path]`. What becomes of
  a datagram by what a lookup came to, whether a flush goes on after each piece
  and what it leaves, what an age is counted from and what ends it, how long the
  routing hold applies, the order in which datagrams are put back, what a tick
  releases, the count and the log latch of a full table, and that neither a call
  with nothing held nor a datagram on its way out, taken or refused, allocates
  anything.
