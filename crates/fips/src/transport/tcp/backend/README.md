# crates/fips/src/transport/tcp/backend

The socket code of the TCP transport: what listens, dials, reads, writes and
sets a socket up. The transport itself, `TcpTransport` in `../mod.rs`, starts the
accept loop and the dials. Which connections there are and what may happen to
them is decided by the table in `fips_core::transport::stream::table`, which the
code here asks through the pool (`../../pool.rs`), one short use of its lock for each
question. Every target has the same code; the one system call that only Linux has
is in `read_mss_mtu`.

## Files

- `mod.rs`: declares the files and hands `../mod.rs` what it starts.
- `accept.rs`: `accept_loop`. It reads the accepted socket's local address first
  (the pool key needs it), asks the table whether the peer may join, configures
  the socket, and lets the connection join. If it took the place of a closed
  connection from the same address and port, whose receive loop had not cleaned
  up yet, the accept loop stops that one's tasks. It accepts through
  `crate::utils::accept::next`, which waits a second after an error a retry would
  meet again.
- `conn.rs`: what runs for each connection, and how it ends.
  - `start_connection` starts the two loops of a connection and gives its tasks,
    for one that was accepted and for one that was dialled. They differ only in
    the key.
  - `tcp_send_loop`, the only place a TCP write is awaited, asks the table for one
    frame at a time, one use of the lock for each.
  - `tcp_receive_loop` reads whole frames up to `RECV_CEILING` and delivers them
    to the node. It tells the table of each frame and is told how long the next
    may take, one use of the lock for each, and tells it how the connection ended.
  - Both loops hold what the pool's `takes_out` gives, which takes the connection
    out and stops the other loop when one of them ends without having reported it,
    as by a panic, and then has it logged here.
  - `log_closed` is the close line of a connection. Whoever takes a connection out
    of the pool, a loop that ended, a close, a stop or the accept loop for one that
    was replaced, is given what it was and why it ended, and logs it. Its
    `msg2_sent` says whether a msg2 was written, except at a close, whose writer
    still has its queues to write: there it says whether one was queued.
- `dial.rs`: `Dialler`, what the task of a dial works with. Its `dial` is that
  task, and its `ended` reports what the dial came to: a connection joins the pool
  in the same use of the lock, and a failure is kept there for whoever asks.
  `open_connection` resolves a peer's address, connects, counts a
  failure and sets the socket up. `connect_to_any_addr` tries the resolved
  addresses in resolver order within one connect timeout.
- `socket.rs`: `configure_socket` and `configure_accepted_socket` set
  `TCP_NODELAY`, a keepalive and buffer sizes. `read_mss_mtu` reads `TCP_MAXSEG`
  on Linux for the logs only; it bounds nothing.

## Rules for this level

- Nothing here decides who may join, how long a peer may stay silent or which
  frame goes out next. Such a rule belongs in the table, where it can be tested
  without a socket.
- The pool's lock is never held across an `.await`, and a loop makes whatever takes
  that lock when dropped in its own body. The README one level up says why.
- The tests of this code are in `../tests/`, beside those of the transport that
  runs it.
