# UDP transport tests

Unit tests for files in `crates/fips/src/transport/udp/`. `binder.rs` and `dns.rs`
are each the test module of the source file of the same name one level up, declared
from that file as
`#[cfg(test)] #[path = "tests/<file>.rs"] mod tests;`. The others are declared from
`../mod.rs`: `mod.rs` as a plain `mod tests;`, and `send.rs`, `recv.rs`,
`classify.rs`, `log.rs` and `exit.rs` by path, as `send_tests`, `recv_tests`,
`classify_tests`, `log_tests` and `exit_tests`. So each stays a child module of its
source file and can reach that file's private items.

What a datagram is, how the waits after failed reads grow, which address family a
socket sends to, how long the address of a name is used and what waits for a lookup
are decided in `fips_core::transport::udp` and tested there. The tests here show that
the transport asks and does as it is told.

- `mod.rs`: tests for `mod.rs`. Starting, stopping and sending through an
  instance on the loopback: delivery each way, a burst in order, the packet
  too large for the MTU, a send before start, an IPv6 address on an IPv4
  socket, and punch packets that do not reach the channel. The receive loop's
  wait after errors, by itself on paused time and in the loop on Linux and
  macOS; the two loop tests start the test binary again for themselves by name
  (`transport::udp::tests::receive_loop_...`), so a rename has to reach the
  name they pass. What `resolve_socket_addr_for` makes of a numeric address, a
  name and bytes that are neither. Which settings accept connections, and the
  ephemeral port of `outbound_only`.

- `send.rs`: tests for `mod.rs`, what a send is refused for and what each
  refusal counts. A packet one byte over the MTU is refused with both sizes
  and counts in `mtu_exceeded` alone; that is asked before a name is looked up
  and before there has to be a socket. An IPv6 address on an IPv4 socket is
  refused in words that name both ends, and counts as a failed send.

- `recv.rs`: tests for `mod.rs`, what the receive loop counts and hands on. A
  punch packet counts as received and goes no further, an empty datagram is
  handed on, and the loop ends at the first datagram nobody takes. They run on
  every platform, since the loop that reads one datagram at a time is compiled
  only where there is no batched read. On every Unix, a datagram one byte over
  the buffer counts in `recv_truncated` alone and the next one arrives; on
  Windows the read of one is an error.

- `log.rs`: tests for `mod.rs` and `dns.rs`: the words, the level, the target and
  the fields of the lines about a packet sent, received or dropped, a failed
  receive, and a send that waited for a lookup, since operators search the log
  for them. What a send to an expired address must not log is asked in
  `dns.rs`.

- `dns.rs`: tests for `dns.rs`, no real resolver in any of them. On paused
  time: a lookup that hangs, fails, panics or answers costs a caller at most
  the cold wait, and what each leaves in the cache. On loopback sockets, with
  a resolver that answers when the test lets it: which datagrams are held,
  refused, sent and counted when the lookup ends, on the bare state and
  through a started transport. Also the two ages of an address at their
  limits, by which socket the held ones go out, before and after a restart,
  what a send is told whose lookup has just failed, and a transport whose
  socket is away.

- `classify.rs`: tests for `mod.rs`, the datagram classification hook.
  Each receive path is checked to apply the classifier it was
  given: a started instance, an adopted instance, the receive loop itself
  and, on Linux and macOS, a per-peer connected socket's drain thread. The
  tests register a classifier that discards only datagrams starting `0xAA`,
  so a registered classifier can be told apart from the default filter.
  A started and an adopted instance with no classifier are checked to
  keep both punch packets from FMP.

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
  reported. Also the words for what ended a binding, and which is said where
  more than one holds. It binds no interface, so it needs no privilege: the instance
  names one no host has, or the loopback with the index the test records for
  it.

The tests of `io/` live in `io/tests/`.
