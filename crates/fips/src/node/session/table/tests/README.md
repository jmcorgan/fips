# crates/fips/src/node/session/table/tests

Unit tests for `Sessions` (`../`), as its child module, so that they reach its
private items. What the node does with its sessions is tested in
`../../../tests/`.

- `mod.rs`: the bounds on who may open one, each asked by itself. The order they
  are asked in is tested on nodes, in `../../../tests/session.rs`.
- `reports.rs`: which reports a tick sends and in what order, and what a tick
  whose reports fail comes to.
- `signals.rs`: about whom a signal is believed, how often one is answered, and
  what an MtuExceeded is held to.
