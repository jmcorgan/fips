# TCP transport tests

Unit tests for files in `crates/fips/src/transport/tcp/` and its `backend/`, kept
out of the source files. Each file here is declared from `../mod.rs` with
`#[path = "tests/<file>.rs"]`, so it stays a child module of that file and
can reach its private items.

- `start.rs`, declared from `mod.rs` as `mod start_tests`: starting and
  stopping, with and without a listener, and the plain facts the transport
  gives about itself.
- `inbound.rs`, declared as `mod inbound_tests`: what bounds an accepted
  connection. The inbound cap and where it comes from; the bound for each
  source (what counts as one source is tested in `fips-core`); the first-frame
  deadline and the idle deadline, for a silent peer, one that drips bytes and one that keeps
  to the deadline; and the counts in the accept line.
- `connect.rs`, declared as `mod connect_tests`: dialling. The addresses tried
  in turn, by name and by number, and the error logged when none answers; the
  background connect, its states and its timeout and refusal counts; that
  a connection is there to use from the moment it opens, whoever has asked;
  that a question asked while the pool is in use waits for it, a connection that
  joins in no runtime leaves nothing half joined, and one that joins after the
  runtime has shut down does not lock up;
  a dial that panics, and one that never ran, fail and say so;
  that stopping closes one nobody asked about, and one that opens
  later; what becomes of a result nobody asks about, which the next call after
  its time drops, whichever it is, with all that was kept for it; and that
  neither a failure nor a connection the far end has closed stands in the way of
  the next connect.
  FreeBSD's package job names
  `transport::tcp::connect_tests::background_connect_timeout_is_counted` by
  its full path, to run it apart; it fails when that name matches no test.
- `send.rs`, declared as `mod send_tests`: a frame each way, on a connection
  this end opened and on one the peer did; `NotConnected`, with nothing
  opened, when there is none; and a full queue, which fails the send at once
  and leaves the connection pooled. The exact point at which it does: a writer
  that has not run has 64 data frames and 8 path messages waiting for it, and
  writes the path messages first, each queue in order and every frame whole.
  And a frame queued at the moment the writer goes to sleep is written. That
  moment is so short that the test catches a writer that misses it in most
  runs, not in all; another plays the writer itself, takes the moment apart and
  catches it in every run, for a frame and for a close. A connection whose
  writer or receive loop has ended without a word is gone, and a send answers
  `NotConnected`.
- `receive.rs`, declared as `mod receive_tests`: how a receive loop ends. One
  that has nothing to wait for ends after its connection has joined. It stops
  its own writer, one that is busy and one that sleeps, removes its own pool
  entry and never a newer connection's at the same address, and it drops a
  frame it reads once its connection has been taken out. And what a loop does
  while the node does not take its frames: the idle deadline runs from the
  delivery of the last frame, not from its read, and a connection the peer has
  closed keeps its slot until its last frame is taken.
- `close.rs`, declared as `mod close_tests`: a deliberate close and a stop,
  each with a peer that has stopped reading; the order of the lines each way
  of ending logs; that a stopped transport counts no
  connection; the order in which a stop ends its tasks, the accept loop, dials,
  readers and the writers of closed connections; that a closed connection is no
  longer counted, and its address or its inbound slot can be used again, while
  its writer is still stuck; that this
  writer is stopped after 5 s, is let go as soon as it has written what was
  queued, and takes nothing out if a write of it fails, and that none of these
  leaves a task behind that the table has let go; a write
  error, what it counts and logs, and that it stops the receive loop, as a close
  does; two
  inbound connections that share a remote address (that test is Linux only);
  and the direction, reason and `msg2_sent` of the line each close logs, also
  for a msg2 that is still queued when the node closes.
- `common.rs`, declared as `mod test_common`: helpers more than one of the
  files here uses, among them a connection whose receive loop is held on a
  delivery. A helper only one file uses stays in that file.
- `mss.rs`: the receive bound on connections whose kernel `TCP_MAXSEG` is
  below the configured `mtu`. It clamps the MSS on a raw socket on the far
  side and checks that a frame above the clamp but within the configured MTU
  is delivered without a receive error, for an accepted connection and for
  one dialled in the background. Declared from
  `mod.rs` as
  `#[cfg(all(test, target_os = "linux"))] #[path = "tests/mss.rs"] mod mss_tests;`:
  the whole file is Linux only, because the transport reads the MSS only on
  Linux and the file uses the `TCP_MAXSEG` socket option, so nothing in it
  builds on other platforms.
- `lane.rs`, declared from `mod.rs` as `mod lane_tests`: the path-message
  lane. A connection whose data queue is full still takes a path message;
  the writer sends a waiting path message before every frame still in the
  data queue; a connection that has stopped draining refuses path
  messages once their own queue of `PATH_QUEUE_DEPTH` is full, so its path
  still fails; and behind the frame the writer has in hand wait 64 data frames
  and 8 path messages more, which all come out whole and in that order. Each
  test dials a listener that does not read, with small socket buffers at both
  ends, and fills the data queue until the writer waits in `write_all`. Frames
  go through the transport handle's lane send, as the node's do.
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
  receive loop and writer are stopped, it has one close line, the accept line
  counts one open connection, and the new one still delivers frames;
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

The rules of the table of connections are tested in `fips-core`, beside the
table (`crates/fips-core/src/transport/stream/tests/`), with no socket and no
runtime.

The rules every connection-oriented transport keeps, among them the receive
bound when the two ends are configured with different `mtu` values, are
checked once for all of them in `crates/fips/src/transport/tests/conformance/`, TCP
included, rather than here.
