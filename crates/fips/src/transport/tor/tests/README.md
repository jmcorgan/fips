# Tor transport tests

Unit tests for files in `crates/fips/src/transport/tor/`, kept out of the source files.
Each file here is declared from its source file one level up with
`#[path = "tests/<file>.rs"]`, so it stays a child module of that file and
can reach its private items.

- `control.rs`: the Tor control client in `control.rs` one level up, against
  a control port it cannot trust. Replies are read as bytes: a status code
  or separator that is not ASCII, or content that is not UTF-8, is a
  protocol error rather than a panic. The caps are tested at their edges: a
  line of exactly 8 KiB with its terminator is accepted and one byte more is
  refused, a reply just under 64 KiB is accepted and one over is refused,
  and 1024 data lines are accepted and 1025 refused. A port that never
  answers fails `authenticate` at the 30 s deadline, and, on Linux, a port
  whose accept queue is full fails `connect` at the 30 s deadline; both are
  measured on tokio's paused clock so the tests do not wait in real time.
  After a reply fails part-way, here over the line cap, every later query
  fails as out of step rather than reading the rest of that reply as its
  answer, while an error reply read in full leaves the client usable. On
  the sending side: a password with a line break never reaches the port as
  a second command, and is refused by `ControlAuth::from_config` without
  being echoed, as is an unknown `control_auth` string. Cookie
  authentication runs SAFECOOKIE: it succeeds against a port holding the
  cookie; against a port with the wrong cookie it stops after sending its
  nonce; against a port that refuses `AUTHCHALLENGE` it fails with no plain
  `AUTHENTICATE` fallback; and no port, stand-in or mock, ever receives the
  cookie's hex. A password sent to a non-loopback TCP peer logs one
  warning, and one sent over loopback logs none. A TCP connection to one of
  the host's own non-loopback addresses is recorded as remote; that test is
  skipped, with a message, on a host with no route and so no such address.
  Most parsing tests read a canned reply through a client built over an
  in-memory buffer; the rest talk to a stand-in port that records what it
  is sent, or to the SAFECOOKIE-capable mock in `mock_control.rs`.
  Declared from `control.rs` as
  `#[cfg(test)] #[path = "tests/control.rs"] mod control_tests;`.

- `monitoring.rs`: the control-port monitoring task in `mod.rs`. A control
  port on loopback answers the first GETINFO 31 s late, past the reply
  deadline, and everything else at once. The test checks that the task
  opens one new connection and goes on to cache the port's true values,
  instead of reading each later reply as the answer to the query before it.
  It runs on tokio's paused clock, which the test moves itself one second
  at a time, after holding it still for a short real-time settle, so a
  prompt reply over the real sockets is read before its deadline expires.
  Declared from `mod.rs` as
  `#[cfg(test)] #[path = "tests/monitoring.rs"] mod monitoring_tests;`.

- `start.rs`, declared from `mod.rs` as `mod start_tests`: starting and stopping
  in each of the three modes, what makes a start fail, the settings a transport
  has by default, and the plain facts it gives about itself.

- `addr.rs`, declared from `mod.rs` as `mod addr_tests`: which addresses can be
  dialled, `.onion`, numeric and by name, and that the address of an advert can be
  read back.

- `inbound.rs`, declared from `mod.rs` as `mod inbound_tests`: connections an
  onion service accepts. The one limit on how many there may be, with nothing
  limited by where they come from, since they all come from the Tor daemon. The
  first-frame and the idle deadline, that the second runs from the delivery of the
  last frame, and what a connection closed at one logs. A peer address that is
  used again while the last connection from it is still in the pool, whose two
  tasks are stopped. That a receive loop which ends at once does so after its
  connection has joined, and that a closed connection's slot is free while its
  writer is still stuck. A plain socket connects where the Tor daemon would.

- `connect.rs`, declared from `mod.rs` as `mod connect_tests`: the background
  connect through the mock SOCKS5 proxy in `../../socks5/mock.rs`. That its
  connection is there to use as it opens, whoever has asked, that a question asked
  while the pool is in use waits for it, and which counter a timeout, a refusal and
  any other SOCKS failure each go to. What becomes of a connection nobody asks
  about is tested for each transport together in `../../tests/connect.rs`.

- `send.rs`, declared from `mod.rs` as `mod send_tests`: a frame through the
  proxy, and `NotConnected`, with nothing dialled, when there is no connection.

- `close.rs`, declared from `mod.rs` as `mod close_tests`: a close, and a receive
  loop that ends, each take one connection out of the pool and its count, and
  never a newer one at the same address; the order in which a stop ends its
  tasks; and that a connection this end dialled has no read deadline.

- `common.rs`, declared from `mod.rs` as `mod test_common`: helpers more than one
  of the files here uses, among them a started onion service, and a connection
  or a dial put into the transport by hand. A helper only one file uses stays in
  that file.

- `accept.rs`, Unix only: the onion-service accept loop in a process with no
  file descriptor left. It tries again once a second rather than spinning on
  the connections waiting, and accepts once a descriptor is free. The test
  re-runs itself in a child process, through `crate::testutil::shortage`, so
  the lowered limit reaches no other test. Declared from `mod.rs` as
  `mod accept_tests`.

- `exit.rs`: an onion-service accept loop that ended by itself is reported by
  `recv_task_finished`, asked through `TransportHandle` as the node asks. The
  transport is started in `directory` mode with a
  hostname file the test writes. Declared from `mod.rs` as `mod exit_tests`.

What Tor and Nym do alike with a connection is tested for both together in
`../../socks5/tests/`, and the rules every connection-oriented transport keeps in
`../../tests/conformance/`.

`control.rs` still carries an inline `mod tests` block. That block predates the
rule that unit tests live in this directory; a new test for it belongs here, in
`control_tests`.
