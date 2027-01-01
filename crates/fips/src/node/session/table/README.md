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
text explains. It holds the budget of warmups that routing signals ask for
(`warmup_due`, `coords_wanted`), lends its buffer to the open of a frame
(`open_frame`), and counts what the sessions count (`stats`). The handlers in
`../../handlers/session/` and `../../handlers/rekey.rs` still change an entry in
place through `get_mut`, `insert` and `remove`, and count through `stats_mut`.

- `mod.rs`: the type, what is read of the sessions by name, and who may open
  one.
- `tests/`: unit tests, with a README of their own.
