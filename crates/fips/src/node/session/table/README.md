# crates/fips/src/node/session/table

`Sessions`, the node's sessions by their remote node's address, which is the
field `sessions` of `Node`. Code outside the session handlers asks through a
method named for what it wants: what the session to a destination is for a
datagram (`toward`, a `Toward`), its key (`key`, `peer_key`, `proven`,
`known`), its path MTU (`path_mtu`, `routed`, `path_gone`), a message that
never left (`unsent`), the coordinates to be sent again (`rewarm`), and which
are idle (`idle`). `end` ends one, whatever the reason, and returns which it was
(`Gone`) and what it measured. Its caller hands that to the node's `session_gone`,
with the name from before the end or without one, as each line always had it. A new
session whose first setup is refused is not among these: it goes in `sent`, and
only its opener is told.

It also decides who may open one: `admit` for a session of this node's own,
which only a full table refuses, and `admit_setup` for a received setup, which
meets the table, the half-open share and its link peer's budget in an order its
text explains. It counts what the sessions count (`stats`); what is counted
beside that is in counters of the node's, which it is given (`SessionCount`). No
code outside changes an entry in place: `get_mut`, `insert`, `remove` and
`stats_mut` are for tests alone.

Everything that leads to effects comes in one way: `handle` takes a
`SessionEvent`, the answer to an effect being one, and returns the effects. One
effect is asked for without it: the warmup that a probe wants, or that goes
ahead of a data packet its coordinates do not fit in, which the node runs itself
(`send_warmup`) in the middle of what it is doing. How it is made and what it
counts is decided here all the same (`build`, `sent`). The application's packets
do not go through it or the work queue, which would allocate for each of them.
They are calls (`packets.rs`), and only what a frame makes its session ask for,
which is nothing in steady state, is returned as effects.

- `mod.rs`: the type, what is read of the sessions by name, and who may open
  one.
- `event.rs`: `SessionEvent`, what the sessions are told, and `handle`.
- `handshake.rs`: this node's own attempt at a session (`open`), and why a new
  session was not opened (`opened`); what a setup, an ack, a msg3 and a poll come
  to (`setup_came`, `ack`, `msg3`, `polls`), `Up` among it when a session's first
  handshake completes; and `outputs`, which makes effects of what a session's
  machine asks for, and counts it.
- `packets.rs`: the application's packets. Out: whether one may be sent and
  carries the coordinates (`outgoing`, `spend_warmup`), its seal (`seal_data`), or
  a counter and key for a worker to seal it with (`reserve`), and what is counted
  once it is sent (`sent_data`). In: what a frame reads as and what that makes its
  session ask for (`open_frame`), what is measured of it (`arrived`), and that its
  data was handed on (`took_data`). Each is one lookup in the table, and a frame
  is not copied until a session is found that can read it.
- `reports.rs`: the reports a tick sends, the periodic line about what a session
  measures, how a tick whose reports failed spaces out the next ones, and what a
  peer's report (`report_heard`) or path MTU (`mtu_notified`) changes.
- `send.rs`: `build`, which makes a message a session sends of its own accord as
  its turn in the queue comes, and `sent`, which takes what became of it: a new
  session whose first setup is refused ends there.
- `signals.rs`: which routing signals are believed (`believes`), the budget of
  warmups they ask for (`warm`), and what a CoordsRequired and an MtuExceeded
  lead to (`coords_wanted`, `mtu_exceeded`).
- `tests/`: unit tests, with a README of their own.
