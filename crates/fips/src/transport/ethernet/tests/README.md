# `crates/fips/src/transport/ethernet/tests/`

Unit tests for files in `crates/fips/src/transport/ethernet/` that keep their tests
outside the source file. Each file here is a child module of the source file
it tests, declared from that file as
`#[cfg(...)] #[path = "tests/<file>.rs"] mod <name>;`, so it can reach the
source file's private items. `mod.rs` is the exception: it is the `tests`
module of `../mod.rs`, declared as `#[cfg(test)] mod tests;`.

- `mod.rs` tests `../mod.rs`: the MAC address and data frame helpers; that a
  missing interface starts the transport absent and a bind fault fails the
  start; what a send, a second start, a stop and a drop do while the interface
  is away; the presence edges published, kept while the channel is full and
  delivered once there is room; that the time an absence may last runs from the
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
- `congestion.rs` tests `../mod.rs` as module `congestion_tests`: on Linux
  the transport reports its kernel drop total to the node's congestion
  sample, where it used to report nothing, and a sample with no socket to
  read leaves the total as it was. Elsewhere it reports nothing.
- `medium.rs` tests `../mod.rs` as module `medium_tests`: the medium a
  transport reports is unknown until a binding has read it from the
  interface, and teardown forgets it, so a name that comes back on other
  hardware is read afresh. It needs no root: the transport names an
  interface no host has.
- `stats.rs` tests `../stats.rs` as its `tests` module: kernel drop readings
  add up to a running total, and the total appears under `kernel_drops` in
  the stats JSON that `show_transports` serves and the chaos harness reads.
- `neighbor.rs` tests `../neighbor.rs` as its `tests` module: a beacon reads
  back as the key it was built from, and a short one or one of another type or
  version does not; the buffer holds one entry for each MAC, drains the oldest
  sighting first, refuses and counts a new MAC once 1024 are held, and always
  refreshes one it holds.
- `send_frame.rs` tests `../io.rs` as its `tests` module: `send_frame`, which
  only the macOS reader thread calls, delivers into a channel with room and
  stops for a receiver that is gone or a shutdown request while the channel is
  full. One test is `#[ignore]`d and listed as a known defect: it shows that a
  plain `blocking_send` never returns there.
- `io.rs` tests `../io.rs` as module `interface_tests`: `ENODEV` and `ENXIO` from a call on an
  interface report it absent, and any other error is a start failure naming
  the call.
- `io_linux.rs` tests `../io_linux.rs` as module `drop_tests`: frames turned away by a full receive
  buffer are counted by `take_drops`, and reading the count resets it. It
  opens a packet socket on `lo`, so it needs `CAP_NET_RAW`; unprivileged it
  returns early, and fails instead when `FIPS_TEST_PRIVILEGED` is set. Run
  it by hand under `sudo` with that variable set. Its other tests need no
  privilege: the MAC address and MTU reads each report an index no interface
  has as absence, and both read `lo`.
- `socket_leak.rs` tests `../io_linux.rs` as its `tests` module: an open that
  fails, for a missing interface or an invalid name, leaves no descriptor
  behind. It counts them in a child process that runs this one test by its full
  name, so a rename has to change the name there too. It needs `CAP_NET_RAW`,
  with the same rule as `io_linux.rs`.
- `frames.rs` tests `../mod.rs` as module `frame_tests`: the per-frame
  receive rules in `dispatch_frame` and the destination check in
  `parse_mac_addr`, with no socket. A beacon or data frame from a group
  (multicast or broadcast) source address is dropped and counted in
  `group_drops`, and a send to a group destination is refused; the same
  frames from a unicast source are buffered or delivered. Every beacon counts
  in `beacons_recv`, but one of another version, one with a bad key and any
  with `listen` off is not buffered, and of 1025 senders the last is refused
  and counted in `beacons_dropped`. An empty frame counts as nothing; an
  unknown type or a malformed data frame counts as received and no more. What a
  frame is taken for is logged at trace in fixed words, and beacons refused for
  want of room at `warn` once at the first and again at the tenth. One
  test states the 3 bytes of the header; the other files reckon with
  `HEADER_LEN`.
- `mtu.rs` tests `../mod.rs` as module `mtu_tests`: the MTU of a binding is
  the interface MTU less the frame header or a smaller configured one; an
  interface MTU that leaves 256 bytes is the least accepted, and the refusal of
  a smaller one names the interface, its MTU and that least one; a transport
  that has never bound reports what a 1500-byte interface leaves. It needs no
  socket.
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
  100 ms. Of three beacons that go out, the last two are traced. Both files use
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
- `io_macos.rs` tests `../io_macos.rs` as module `ioctl_tests`: each BPF
  ioctl request number it checks equals the `<sys/ioccom.h>` encoding of its
  `<net/bpf.h>` definition. The checks are `const` assertions, evaluated when
  the test target compiles, so the macOS cross-check on Linux fails on a wrong
  number. The encoder is also checked against two requests already in use on
  a Mac, so it is not only agreeing with itself. Its run-time tests, which
  only a Mac runs, need no root: the MAC address and MTU reads each report an
  interface that is gone as absent, and both read `lo0`.
- `bpf.rs` tests `../io_macos.rs` as its `tests` module: a read is split into
  its frames, with runts and a header that claims more than was read skipped;
  the `bpf_hdr` layout is the kernel's; and the shutdown pipe the reader thread
  waits on reads as it should. Two more are `#[ignore]`d, since they open a BPF
  device as root: the kernel grants more than its default buffer, and the drop
  count of a bound descriptor can be read. Only a Mac runs any of it.

## Rules

- No source file in `crates/fips/src/transport/ethernet/` has an inline test
  block; tests go here, in the file for their subject.
- The receive loop's per-frame decision lives in `dispatch_frame`, apart
  from the socket, so a new receive rule gets its test in `frames.rs`.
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
- macOS (BPF) is compiled by the cross-check and not run. A check on
  `io_macos.rs` that must hold without a Mac is written as a `const`
  assertion in `io_macos.rs` here, since only compilation reaches it.
