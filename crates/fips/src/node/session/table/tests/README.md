# crates/fips/src/node/session/table/tests

Unit tests for `Sessions` (`../`), as its child module, so that they reach its
private items. What the node does with its sessions is tested in
`../../../tests/`.

- `mod.rs`: the bounds on who may open one, each asked by itself. The order they
  are asked in is tested on nodes, in `../../../tests/session.rs`.
- `handshake.rs`: a first handshake and a rekey between two tables, told of each
  message as the node tells them (`handle`), by what place in the tree each
  message goes, what one counts once it is sent, which carry a negotiation
  payload, and an ack that reads under another key than the one dialled.
- `packets.rs`: what a data message counts each way, which frames are read, and
  what is measured of one from an epoch that a cutover retired.
- `reports.rs`: which reports a tick sends and in what order, and what a tick
  whose reports fail comes to.
- `signals.rs`: about whom a signal is believed, how often one is answered, and
  what an MtuExceeded is held to.
