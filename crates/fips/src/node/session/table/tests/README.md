# crates/fips/src/node/session/table/tests

Unit tests for `Sessions` (`../`), as its child module, so that they reach its
private items. What the node does with its sessions is tested in
`../../../tests/`.

- `mod.rs`: the bounds on who may open one, each asked by itself, and what a
  routing signal is answered with. The order the bounds are asked in is tested
  on nodes, in `../../../tests/session.rs`.
