# crates/fips/src/peer/tests

Unit tests for files in `crates/fips/src/peer/`, kept out of the source files. Each file
here is a test module of the source file of the same name one level up,
declared from that file with `#[cfg(test)] #[path = "tests/<file>.rs"]`, so it
stays a child module of its source file and can reach that file's private
items.

- `active.rs`: tests for `ActivePeer` (`crates/fips/src/peer/active.rs`), declared from
  that file as `#[cfg(test)] #[path = "tests/active.rs"] mod tests;`, so they
  keep their test names. They cover the peer's link state: tree position and
  filter bookkeeping, decrypt failures charged to the original pair and
  started again by an authentic frame there, the replay counter, rekey
  jitter and msg1 resends, the pending, current and previous sessions across a cutover
  (held in the peer's link rekey machine, so every session a test peer holds
  authenticates one peer key, and its indices are leased outside any
  allocator), the replay window and the inner-header timestamp each cutover
  restarts, the withheld handshake diagnostics, the link MMP receive state
  and last accepted receiver report that a cross-connection move resets as a
  cutover does, and that the rekey dampening, the pending hold and the drain
  run on the peer clock, which `crate::time::advance` moves, and that a
  path's Dead time is stamped on that clock.
- `data.rs`: tests for `PeerData` (`crates/fips/src/peer/data.rs`), declared from that
  file as `#[cfg(test)] #[path = "tests/data.rs"] mod tests;`. They cover what
  a new record holds, read through `ActivePeer`, which is the only way in to a
  peer's record, for each of its constructors, and read from the record itself
  for the fields no accessor tells apart. They also cover `settle`: for each
  transition it applies, a record dirtied in every row, and a new one, hold
  afterwards what the transition table's cell says, row by row, from the
  value before or from the row's own reset, with the replay total the same
  allocation the decrypt workers hold; MMP is compared field by field through
  the core's `fresh_diff`. They cover `depart`, which hands a removal what
  it reads of the record, the same values the accessors give; and two source
  scans of `data.rs`, each with a planted line: it denies wildcard arms, and
  `settle` and `depart` each destructure the record naming every field the
  struct declares, with no rest pattern. The scans read `data.rs` with LF line
  endings, and a test runs both on a CRLF copy, as a Windows checkout has.
- `handshake.rs`: tests for `Handshake` (`crates/fips/src/peer/handshake.rs`), the
  node's entry for one handshake in flight. They cover its Noise
  operations: a full IK handshake, the wrong direction refused, a failure
  that drops the handshake handle, and an initial dial receiving a msg2
  that does not authenticate, which it refuses while keeping the
  handshake, so the genuine msg2 still completes the session; the failure
  mark the stale-connection sweep reads; and the handshake state the
  control API shows at each step. A release-only test checks that taking
  the crypto carrier leaves no session keys in the slot it empties.

`mod.rs` still carries an older inline `mod tests` block. New tests go
here rather than into it; the inline block is not converted in passing.
Node-level tests of peer behaviour live in
`crates/fips/src/node/tests/`.
