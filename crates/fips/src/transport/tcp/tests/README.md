# TCP transport tests

Unit tests for files in `crates/fips/src/transport/tcp/`, kept out of the source files.
Each file here is declared from its source file one level up with
`#[path = "tests/<file>.rs"]`, so it stays a child module of that file and
can reach its private items.

- `mss.rs`: the receive bound on connections whose kernel `TCP_MAXSEG` is
  below the configured `mtu`. It clamps the MSS on a raw socket on the far
  side and checks that a frame above the clamp but within the configured MTU
  is delivered without a receive error, for an accepted connection, a
  connect-on-send connection and a background connection. Declared from
  `mod.rs` as
  `#[cfg(all(test, target_os = "linux"))] #[path = "tests/mss.rs"] mod mss_tests;`:
  the whole file is Linux only, because the transport reads the MSS only on
  Linux and the file uses the `TCP_MAXSEG` socket option, so nothing in it
  builds on other platforms.
- `lane.rs`, declared from `mod.rs` as `mod lane_tests`: the path-message
  lane. A connection whose data queue is full still takes a path message;
  the writer sends a waiting path message before every frame still in the
  data queue; and a connection that has stopped draining refuses path
  messages once their own queue of `PATH_QUEUE_DEPTH` is full, so its path
  still fails. Each test dials a listener that does not read, with small
  socket buffers at both ends, and fills the data queue until the writer
  waits in `write_all`. Frames go through the transport handle's lane send,
  as the node's do.
- `accept.rs`, declared from `mod.rs` as `mod accept_tests`, Unix only: the
  accept loop in a process with no file descriptor left. It tries again once
  a second rather than spinning on the connections waiting, and accepts once
  a descriptor is free. The test re-runs itself in a child process, through
  `crate::testutil::shortage`, so the lowered limit reaches no other test.
- `exit.rs`, declared from `mod.rs` as `mod exit_tests`: an accept loop that
  ended by itself is reported by `recv_task_finished`, and the transport
  still stops, after which there is nothing to report; and a connection taken
  before that end still delivers its frames.
- `again.rs`, declared from `mod.rs` as `mod again_tests`, Linux only: a
  client that resets its connection and connects again from the same address
  and port while the first one's receive loop is still running. The new
  connection takes over the pool entry and the inbound slot, the old one's
  receive loop and writer are stopped, the accept line counts one open
  connection, and the new one still delivers frames;
  as many such reconnects as there are slots still leave room for fresh
  peers. The old loop is held by a full packet channel, so nothing depends on
  timing. Linux only because the client keeps its port with a second socket
  bound to it, which other systems do not allow in the same way.
- `bench.rs`, declared from `mod.rs` as `mod bench_tests`: a measurement run by
  hand, in a release build, of what one frame costs to send and to receive.
  Its header gives the command, the cases and the variables. It uses only what
  a caller of the transport uses, so the same file measures two builds whose
  insides differ; keep it so, and compare only builds with this file the same
  in each.

The rules every connection-oriented transport keeps, among them the receive
bound when the two ends are configured with different `mtu` values, are
checked once for all of them in `crates/fips/src/transport/tests/conformance/`, TCP
included, rather than here.

`mod.rs` still carries an inline `mod tests` block. That block predates the
rule that unit tests live in this directory; a new test for `mod.rs` belongs
here.
