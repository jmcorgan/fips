# `crates/fips/src/transport/ethernet/tests/`

Unit tests for the files in `crates/fips/src/transport/ethernet/`. Those of the
sockets are in `../backend/tests/`. Each file here is a child module of the source
file it tests, declared from that file as
`#[cfg(...)] #[path = "tests/<file>.rs"] mod <name>;`, so it can reach the
source file's private items. `mod.rs` is the exception: it is the `tests`
module of `../mod.rs`, declared as `#[cfg(test)] mod tests;`.

- `mod.rs` tests `../mod.rs`: the MAC address helpers; that a
  missing interface starts the transport absent and a bind fault fails the
  start; what a send, a second start, a stop and a drop do while the interface
  is away; that a stop waits for the binder to end, on Linux; the presence edges
  published, kept while the channel is full and delivered once there is room; that
  the time an absence may last runs from the
  start; that an interface gone during its bind is no failed bind; that a
  poisoned lock still answers; and the interface queries of
  `../io.rs`, asked of the loopback interface and of one that is not there.
  One test reads an interface with no addresses, which the runner makes and
  names in `FIPS_TEST_ADDRLESS_IFACE`. Three bind a real interface where they
  may, and where they may not fail if `FIPS_TEST_PRIVILEGED` is set, or, for
  the bind fault, check the refusal instead.
- `rebind.rs` tests `../mod.rs` as module `rebind_tests`: an Ethernet
  transport whose interface is deleted and recreated under the same name, as
  an OpenWrt network or wifi reload does, goes on beaconing, sending and
  receiving on the new interface without a restart, with beacons on and off.
  The tests build a network namespace with a bridge and two veth pairs, run
  a node transport and a peer transport on them, and recreate the node's
  veth, which gives it a new index and MAC. A third test moves the node's
  veth to another namespace and back, which keeps its index, and checks
  that the node is rebound all the same. A fourth checks what that rebind
  reads: a packet socket reports the index it was bound to until its
  interface is unregistered, and -1 after, even once the interface returns
  with the same index. A fifth deletes the interface under a bound socket and
  then puts another in its place: reading the MAC address or the MTU reports
  the interface absent both times. A sixth sets the interface's MTU to 200:
  the start fails naming the least MTU, and a transport whose interface comes
  back at 200 stays unbound, counting its failed binds, which back off however
  often another link changes, until the MTU is raised to 1400, which ends that
  count, is the MTU the transport then reports, and lets a packet of just that size
  in whole. A seventh takes the interface down and up:
  the node is told of the binding, its end and the next one, once each, and the
  transport reports two binds and no failed one. An eighth binds an interface
  that `sysfs` calls a wired card, through a directory mounted over the real one,
  and the transport reports that medium until it stops.
- `detach.rs` tests `../mod.rs` as module `detach_tests`: a beacon buffered
  before the interface detaches is dropped with the binding, not left for
  the next discovery tick to drain. A binder that begins with a binding the
  start made tells the node once when its interface goes; a stop tells it once
  if the interface was present and nothing if it was not; a drop tells it
  nothing. A teardown ends every loop of its binding. It needs no root and runs in the normal
  test run: the transport names an interface no host has and is marked
  bound, so the binder's next probe takes the detach branch without a
  socket.
- `log.rs` tests `../mod.rs` as module `log_tests`: the words, the level, the
  fields and the target of every line about the interface, since operators and
  the integration suites search the log for them.
- `congestion.rs` tests `../mod.rs` as module `congestion_tests`:
  the transport reports its kernel drop total to the node's congestion
  sample, and a sample with no socket to read leaves the total as it was.
- `medium.rs` tests `../mod.rs` as module `medium_tests`: the medium a
  transport reports is unknown until a binding has read it from the
  interface, and teardown forgets it, so a name that comes back on other
  hardware is read afresh. It needs no root: the transport names an
  interface no host has.
- `stats.rs` tests `../stats.rs` as its `tests` module: kernel drop readings
  add up to a running total, and the total appears under `kernel_drops` in
  the stats JSON that `show_transports` serves and the chaos harness reads.
- `send_frame.rs` tests `../io.rs` as its `tests` module: `send_frame`, which
  only the macOS reader thread calls, delivers into a channel with room and
  stops for a receiver that is gone or a shutdown request while the channel is
  full. One test is `#[ignore]`d and listed as a known defect: it shows that a
  plain `blocking_send` never returns there.
- `io.rs` tests `../io.rs` as module `interface_tests`: `ENODEV` and `ENXIO` from a call on an
  interface report it absent, and any other error is a start failure naming
  the call.
- `frames.rs` tests `../mod.rs` as module `frame_tests`: what `dispatch_frame`
  does with a received frame, with no socket. A frame from a group (multicast or
  broadcast) source address is dropped and counted in `group_drops`; the payload
  of a data frame is delivered, and the sender of a beacon kept. Every beacon counts
  in `beacons_recv`, but the sender of one that cannot be read, and of any with
  `listen` off, is not kept, and of 1025 senders the last is refused
  and counted in `beacons_dropped`. An empty frame counts as nothing; an
  unknown type or a malformed data frame counts as received and no more. A
  discovered peer has the sender's MAC address and its key, and is reported once.
  What a frame is taken for is logged at trace in fixed words, and beacons refused
  for want of room at `warn` once at the first and again at the tenth. What a
  frame is, and where one may be sent, is tested in `fips-core`, and so are the
  bytes: frames are made with `data_frame` and `Beacon` here.
- `mtu.rs` tests `../mod.rs` as module `mtu_tests`: the refusal of an interface
  whose MTU is too small names the interface, its MTU and the least one; a
  transport that has never bound reports what a 1500-byte interface leaves. It
  needs no socket. The rule is tested in `fips-core`.
- `send.rs` tests `../mod.rs` as module `send_tests`, on Linux: a send on an
  unbound transport is refused for the interface, then a frame over the MTU
  for its size, with both numbers, and only then a bad address, in words that say
  what is wrong with it; none of them moves a counter.
- `loops.rs` tests `../mod.rs` as module `loop_tests`, on Linux and on a
  paused clock: the receive loop waits 100, 200, 300 and 400 ms after its
  first four errors in a row and ends at the fifth, and the beacon sender ends
  at the third failure after its first beacon, whose own failure is not
  counted. Each logs the first error of a streak and that it gave up. Ten errors
  with a frame after each do not end the receive loop, and each is waited out for
  100 ms. Of three beacons that go out, the last two are traced. The rules are
  tested in `fips-core`; this says that the loops go by them. Both files use
  `PacketSocket::over`, a packet socket over a pipe:
  it needs no privilege, and every read and send on it fails. Where one has to
  succeed, it is over a datagram or a stream socket of the loopback network.
- `exit.rs` tests `../mod.rs` as module `exit_tests`: the binder's look reads a
  binding as running only while both its loops run, and `recv_task_finished`
  reports a transport only when its binder has ended and no receive loop
  runs, or its device is gone or replaced. The first case is asked through
  `TransportHandle`, as the node asks. One that waits for its interface, one whose binder will replace an
  ended receive loop, and one that still receives, whether or not its beacon
  does, are not reported. It needs no root: the transport starts on an
  interface no host has, and the test puts its own tasks where a binding's
  would be, on the loopback interface where the device must be there. A real binding
  is not covered here.

## Rules

- No source file in `crates/fips/src/transport/ethernet/` has an inline test
  block; tests go here, in the file for their subject.
- What a frame is taken for is decided in `fips-core`, so a new receive rule gets
  its test there. What the transport then counts, logs and delivers is
  `dispatch_frame`, apart from the socket, and is tested in `frames.rs`.
- The network-namespace tests in `rebind.rs` need root. They are
  `#[ignore]`d, so the normal test run skips them, and
  `testing/root-tests.sh` runs them as one group, with their count; GitHub
  CI's `test-root` job and `testing/ci-local.sh --root-tests` run that script
  under `sudo`, and `ci-local.sh` at every tier as uid 0 in a container.
  Adding or removing a test there changes the group's count. By hand,
  build with `cargo test --lib --no-run` and run the test binary under `sudo`
  with `--ignored rebind_tests`.
- `rebind_tests` is declared `#[cfg(all(test, target_os = "linux"))]`, not
  per test, because its harness calls the Linux-only `testutil::run_ok` and
  `testutil::in_netns`, and the macOS cross-check type-checks test modules.
- A transport opens its socket, and reopens it after a recreate, in the
  calling thread's network namespace, so each test runs its whole body
  inside `testutil::in_netns` on a current-thread runtime built there.
- On macOS these tests are compiled by the cross-check here and run by GitHub CI
  only.
