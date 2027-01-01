# crates/fips-core/src/node/path_mtus

The path MTU of each destination, as far as this node knows one. The IPv6
adapter clamps TCP to it, and the node cuts the packets it held by it.
`PathMtus` is the owner of it: it alone holds and changes this state, and it
only decides. In the fips-mesh crate, `node/path_mtu.rs`,
`node/handlers/lookup.rs`, `node/handlers/session/` and
`node/handlers/timeout.rs` give it each event, tell the IPv6 adapter what it
returns and log what became of the value.

## Files

- `mod.rs`: `PathMtus`, with `PathMtuEntry` (a value, and when a lookup gave
  it), `Write` and `Seeded` (what became of a value, for its log line) and
  `Publish` (what the adapter is to be told). What writes a value: `seed` (the
  size of a direct peer's link), `learned` (a lookup's answer) and `tighten`
  (what a session heard of its path). What drops one: `release` (the path is
  gone) and `expire` (a lookup's value has aged out). `admits_release` paces
  the releases that a `PathBroken` asks for. `attach` gives the adapter the
  limits to start with.
- `tests.rs`: the unit tests.

## Invariants

- **The tighter value stays.** All three writers go by one rule, in the private
  `write`: an equal or looser value changes nothing, the time of a lookup's
  value included. The one exception is a seed that shows the peer's traffic has
  moved: it comes from another transport than the last seed did, or its caller
  says so. Then the old value describes a path the traffic has left.
- **Only a lookup's value expires.** It is the one written for a destination
  that may never have a session or a link here, so no release would reach it.
- **A release drops the record of the seeding transport, an expiry keeps it.**
- **The log prints `PathMtuEntry` with `{:?}`.** Its name and its two fields are
  part of that text, so the peer's key is kept in a map beside it.
- **`Publish` is not an effect.** As with the identity cache's `KeyNews`, the
  caller tells the adapter at once and not through the work queue. An entry with
  no key is never published.
- **An owner only decides.** Its fields are private and listed in
  `scan::OWNERS`, whose tests read every source here but the tests.
