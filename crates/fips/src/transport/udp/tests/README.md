# UDP transport tests

Unit tests for files in `crates/fips/src/transport/udp/`. Each file here but
`exit.rs` is the test module of the source file of the same name one level up,
declared from that file as `#[cfg(test)] #[path = "tests/<file>.rs"] mod tests;`,
so it stays a child module of its source file and can reach that file's private
items.

- `classify.rs`: tests for `classify.rs`, the datagram classification hook.
  The default filter discards the two reserved punch-packet prefixes and
  passes everything else; a classifier registered with an instance decides
  in its place. Each receive path is checked to apply the classifier it was
  given: a started instance, an adopted instance, the receive loop itself
  and, on Linux and macOS, a per-peer connected socket's drain thread. The
  tests register a classifier that discards only datagrams starting `0xAA`,
  so a registered classifier can be told apart from the default filter.
  A started and an adopted instance with no classifier are checked to
  keep both punch packets from FMP. Being a child of `classify`, the
  module also reaches the receive loop, which is private to `mod.rs`.

- `binder.rs`: tests for `binder.rs`, Linux only. An instance whose
  interface is missing starts with no socket and reports the interface
  absent (no privilege needed). As root, in a network namespace of each
  test's own with a dummy interface: an instance binds when its interface
  appears after start, one whose interface is deleted drops its socket
  and binds again when the interface is recreated, each change reported
  on the presence channel, and one whose interface is replaced by a new
  one of the same name between two looks binds to the new one. The root
  tests are `#[ignore]`d and run by `testing/root-tests.sh`.

- `exit.rs`: tests for `mod.rs`, declared from it as `mod exit_tests`. What
  `recv_task_finished` reports when a task ends by itself: the end of the
  receive loop; and, on Linux and macOS, for an instance bound to an
  interface, only the end of its binder with no receive loop running, or with
  one whose interface is gone or replaced. An
  instance that waits for its interface, one whose binder will replace an
  ended loop, and one that still receives without its binder are not
  reported. It binds no interface, so it needs no privilege: the instance
  names one no host has, or the loopback with the index the test records for
  it.

`mod.rs` and `dns.rs` still carry inline `mod tests` blocks.
Those blocks predate the rule that unit tests live in this directory, and
this directory's tests do not move them. The tests of `io/` live in
`io/tests/`.
