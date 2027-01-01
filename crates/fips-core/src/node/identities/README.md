# crates/fips-core/src/node/identities

The identity cache: the keys of the nodes this node can name by address.
`IdentityCache` is the owner of it: it alone holds and changes this state,
and it only decides. In the fips-mesh crate, `node/identities.rs` gives it
each event with the time, the configured size and the keys sessions have
proven, and tells the IPv6 adapter what it returns.

## Files

- `mod.rs`: `IdentityCache` and `KeyNews`. What changes the cache:
  `register` (a key the node learned), `resolve` (find the key of an
  address, and mark it as used), `keep` (a session's proven key, if none is
  cached), `offer` (a key a local application gave, if none is found) and
  `learned` (a key the adapter's DNS responder handed to the host). What it
  tells the adapter: `attach` gives the keys to start with, `sweep` the ones
  to forget, and each of the others the key it stored if the adapter does not
  hold it.
- `tests.rs`: the unit tests, on made-up nodes and no session table.

## Invariants

- **The store is bounded.** Past the configured size the entry least lately
  used goes, and never the one just stored. A stranger chooses its address, so
  the map is `utils::hash::HashMap`, keyed from the host's entropy source.
- **The adapter's copy is never narrower than what the node can resolve.** An
  evicted key is only marked. A sweep tells the adapter to forget it once it is
  neither cached again nor held by a session, since a session that has proven
  its peer's key answers for the cache.
- **`KeyNews` is not an effect.** The work queue carries what is waited for or
  answered. Telling the adapter is a send on an unbounded channel, with no
  answer that anything is decided by, and keys are stored in functions that are
  not `async`. So the caller tells the adapter at once, before it calls the
  cache again, and the adapter hears each change in the order it was made.
- **Which reads count as a use.** `resolve` and `offer` stamp the entry they
  find; `contains` and `keep` do not. The stamp is in milliseconds of the
  caller's wall clock and is also shown by the control socket.
- **An owner only decides.** Its fields are private and listed in
  `scan::OWNERS`, whose tests read every source here but the tests.
