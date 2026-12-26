# crates/fips/src/node/peering

The controller for the node's peer set: configuration names a desired set,
and a reconciler moves the observed set toward it (the auto-connect peers,
the Nostr overlay pool, and transport-neighbour and LAN growth) without
exceeding the `node.limits` ceiling. Startup and steady state run the same
loop. The module is `node::peering`, private to `node` (`mod peering;` in
`../mod.rs`); every item is `pub(in crate::node)` or narrower.

The level follows the node's sans-IO split. `reconcile.rs` and `lan.rs`
decide and do no I/O: time, randomness and the live maps enter as inputs.
The I/O around them is in two places. `driver.rs` here holds the reflexes,
the retry-dial cadence and the advert protection and offer peer pushes.
The builders of the reconciler's inputs (`build_peering_policy`,
`observe_peering`, `build_peering_budget`) and the other cadence call
sites (the startup connect, the overlay sweep, transport-neighbour and LAN
discovery) are in `../lifecycle/mod.rs`.

## State

`Peering` (in `reconcile.rs`) is the node's `peering` field: the
`PeeringReconciler` with its durable retry schedule (`retry_pending`), the
links waiting for a transport-level connect before their handshake
(`pending_connects`), the advert authors last pushed to the Nostr engine
(`advert_protected`), the offer peer set last pushed to it (`offer_peers`),
the `via_nostr` peers whose dial no retry follows because
`node.retry.max_retries` is 0, so that a new advert is dialled itself
(`sole_dials`; a peer leaves it when it links), and the held LAN candidates
(`lan`).

## Files

- `mod.rs`: the module doc and the five declarations.
- `reconcile.rs`: the decision core. `reconcile` runs four layers in
  priority order: the mandatory floor (configured auto-connect peers and
  the retry-dial phase), the overlay pool (Nostr open discovery, which only
  enqueues into the retry schedule; a later retry-slot call dials), the
  opportunistic growth layer (transport-neighbour beacons and held LAN
  candidates), and the ceiling, enforced inline in each layer through the
  `Budget` the driver builds. An anonymous transport-neighbour leg, a
  beacon that names no key, is the one exception: it has no node address
  to key admission on, so it is dialled without spending the budget or
  meeting the per-peer cap, after the gates the driver applied when it
  built the pool. `reconcile_overlay` and
  `reconcile_opportunistic` run one layer each. The inputs are `Policy`
  (configuration), `Observed` (an immutable snapshot of the live maps),
  `Budget` and `DiscoveryPools`; the output is a list of `PeeringAction`.
  `Gate`, derived from the published `NodeState`, makes the core inert
  before the node runs and clears the schedule and emits nothing while it
  drains. `on_handshake_timeout` and `on_link_dead` are the reflexes that
  reschedule a retry. The module doc states the cadence contract: the
  driver fills only the input relevant to each cadence slot.
- `retry.rs`: `RetryState`, one peer's entry in the retry schedule
  (count, next attempt, reconnect flag, expiry, and where its addresses
  came from), and `PeeringClock`, the
  monotonic host clock the schedule runs on, so a system clock step neither
  holds nor fires a retry. The schedule lives in the reconciler, not on a
  connection, because each redial makes a fresh connection and the backoff
  count must survive it. `MAX_RETRY_CONNECTIONS_PER_TICK` is here.
- `lan.rs`: `PendingLan`, mDNS candidates held between ticks as (node,
  address) pairs, the address as its transport dials it, with the bounds
  that keep a sender on the link from starting unbounded handshakes under
  fresh keys: at most 64 pairs, 4 addresses per node, a 10 minute age limit,
  8 unconfigured LAN handshakes in flight and 2 per IP address.
  `lan_target_on_link` accepts an
  advertised address only if it lies on the link its record arrived on;
  `KnownLabels` refuses an advert whose host label belongs to a known peer
  under another npub. Each constant's doc says why it has its value and
  that it is not measured. Its tests are still in an inline block.
- `driver.rs`: the `impl Node` methods at the core's edge:
  `note_handshake_timeout`, `note_leg_timeout` and `note_link_dead`, the
  reflex wrappers every peer-loss site calls (the handshake, establish,
  dial, timeout, MMP, dispatch and removal paths), which derive the gate
  from the live state and drop a timeout for a peer already connected. A
  failed dial counts once per dial round: `note_leg_timeout` takes the
  failed leg's link while it is still registered, and neither timeout
  wrapper counts a failure while another outbound leg or pending connect
  toward the peer is in flight; `process_pending_retries`,
  the retry-dial cadence; `first_failure`, by which the first failed dial of
  a peer whose advert is still being fetched is logged at debug and every
  later one at WARN; `expedite_retry`, which makes a retry due when a
  new advert of its peer arrives; and `push_advert_protection` and
  `install_advert_protection`, which tell the Nostr engine which advert
  authors (configured and connected peers) survive a full advert cache;
  and `push_offer_peers` and `install_offer_peers`, which tell it the
  configured peers that use Nostr traversal (`PeerConfig::uses_nostr`),
  the only senders whose traversal offers it answers under the
  `configured_only` and `disabled` policies. The per-tick push sends a
  changed set; `update_peers` pushes at once; a started engine is given the
  set before its first await.
- `vet.rs`: `Provenance`, where a dial's addresses came from, and
  `vet_open_address`, the dial-time check of an open-discovery candidate's
  addresses. The overlay layer marks its entries `OpenAdvert`; the retry
  slot and the fallback after a failed NAT traversal pass the mark to the
  dial, which resolves each UDP or TCP address (the UDP transport's cache,
  or a TCP lookup bounded to 250 ms) and dials it at the first resolved
  address the advert endpoint rule admits, as a numeric address, or not at
  all on that attempt. Configured peers, the control API and an update to
  a peer's configuration dial as `Held`, as given.
- `tests/`: unit tests for `reconcile.rs` declared as its child module
  `claim_tests`; its own README describes them. `reconcile.rs` still
  carries an older inline `mod tests` block as well.

Node-level tests that drive real dials through this level are in
`../tests/`, for example `anon_beacon.rs` (anonymous beacons from a peer
the node is already linked with), `dial_origin.rs` (where a dial came
from), `lan_label.rs` (forged mDNS adverts),
`startup_sweep_clock.rs` (the Nostr startup sweep's clock), `advert_dial.rs`
(the dial-time check of open-discovery addresses) and the retry
schedule tests in `unit.rs`.

## Rules for this level

- The core reads no clock and performs no I/O. A new decision takes its
  inputs through `Policy`, `Observed`, `Budget` or `DiscoveryPools`; a new
  side effect is a `PeeringAction` the driver carries out.
- The posture is ceiling-only: the core refuses to grow and never sheds.
  `PeeringAction::Disconnect` exists but is never emitted. Anonymous
  transport-neighbour legs are outside the ceiling, as above.
- Every peer-loss site goes through `note_handshake_timeout`,
  `note_leg_timeout` or `note_link_dead`, so the drain gate, the connected
  check and the per-round count are applied in one place. A site whose
  failed leg is still registered when it reports passes its link to
  `note_leg_timeout`; one that has already removed it calls
  `note_handshake_timeout`. Calling the reconciler's reflexes directly skips them.
- New unit tests go in `tests/`, not in a source file.
