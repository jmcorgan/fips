# crates/fips/src/node/session/table

`Sessions`, the node's sessions by their remote node's address, which is the
field `sessions` of `Node`. Code outside the session handlers asks through a
method named for what it wants: what the session to a destination is for a
datagram (`toward`, a `Toward`), its key (`key`, `peer_key`, `proven`,
`known`), its path MTU (`path_mtu`, `routed`, `path_gone`), a message that
never left (`unsent`), the coordinates to be sent again (`rewarm`), and which
are idle (`idle`). `end` ends one and returns what it leaves (`Gone`); its
caller logs that and names the node, by the name from before or after the end
as each always has.

It also decides who may open one: `admit` for a session of this node's own,
which only a full table refuses, and `admit_setup` for a received setup, which
meets the table, the half-open share and its link peer's budget in an order its
text explains. It lends its buffer to the open of a frame (`open_frame`), and
counts what the sessions count (`stats`); what is counted beside that is in
counters of the node's, which it is given (`SessionCount`). The handlers in
`../../handlers/session/` that send and receive a frame still change an entry in
place through `get_mut`, and count through `stats_mut`.

Everything that leads to effects comes in one way: `handle` takes a
`SessionEvent`, the answer to an effect being one, and returns the effects. One
effect is asked for without it: the warmup that a probe wants, or that goes
ahead of a data packet its coordinates do not fit in, which the node runs itself
(`send_warmup`) in the middle of what it is doing. How it is made and what it
counts is decided here all the same (`build`, `sent`).

- `mod.rs`: the type, what is read of the sessions by name, and who may open
  one.
- `event.rs`: `SessionEvent`, what the sessions are told, and `handle`.
- `handshake.rs`: this node's own attempt at a session (`open`), and why a new
  session was not opened (`opened`); what a setup, an ack, a msg3 and a poll come
  to (`setup_came`, `ack`, `msg3`, `polls`), `Up` among it when a session's first
  handshake completes; and `outputs`, which makes effects of what a session's
  machine asks for, and counts it.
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
