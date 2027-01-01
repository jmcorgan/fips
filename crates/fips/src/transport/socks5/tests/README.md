# SOCKS5 transport tests

Unit tests for the shared proxied-transport code in `crates/fips/src/transport/socks5/`,
the writer and the receive loop that the Tor and Nym transports both use,
kept out of the source files. Each file here is declared from a source file
one level up with `#[path = "tests/<file>.rs"]`, so it stays a child module
of that file.

- `lane.rs`, declared from `mod.rs` as `mod lane_tests`: the path-message
  lane on the shared writer, checked once through each transport, since
  each routes its own sends into that writer. A connection whose data queue
  is full still takes a path message; the writer sends a waiting path
  message before every frame still in the data queue; and a connection that
  has stopped draining refuses path messages once their own queue of
  `PATH_QUEUE_DEPTH` is full, so its path still fails. Each test dials,
  through the mock SOCKS5 proxy in `mock.rs`, a listener that does not read,
  and fills the data queue until the writer waits in `write_all`. Frames go
  through the transport handle's lane send, as the node's do.

- `both.rs`, declared from `mod.rs` as `mod both_tests`: what a connection does on
  Tor and on Nym alike, each rule checked once for each. A writer that has not run
  has 64 data frames and 8 path messages waiting for it, and the next one of each
  is refused and counted. A failed write ends the connection and its receive loop,
  and is no receive error. A close ends the receive loop too. A closed connection
  is gone at once, and its address can be connected to again while its writer is
  still stuck; that writer gets 5 s and no more. And the log of each way a
  connection ends, compared line by line. The transports are driven through their
  handle and seen from outside, so the tests do not depend on how they keep their
  connections. It uses the helpers of `lane.rs`.

- `conn.rs`, declared from `conn.rs` one level up as `mod conn_tests`: how the two
  loops of a connection in the common pool end, with a plain socket at the far end
  and no transport. A writer whose write fails and a receive loop that ends each
  leave a newer connection at the same address alone; a receive loop that ends
  stops its own writer, one that is busy and one that sleeps; a loop that ends
  without a word leaves no connection behind; a frame read once its connection has
  left is dropped. And what a dial comes to: a connection that opens after a stop is
  closed, a failure is told to the first send, and joining after the runtime has
  shut down does not lock up.

`dialer.rs` still carries an inline `mod tests` block. That block predates the
rule that unit tests live in this directory; a new test for the shared code
belongs here.
