# crates/fips/src/node/settle/peers

What the node holds of its peers, and the one owner of it, `PeerTable`
(`Node.peers`). The README of the level above says how the settlement core and the
executor use it, and states the rules for every map wrapper.

`PeerTable` is an owner: it only decides. It opens, sends and closes nothing,
reads no clock, logs nothing and does not name `Node`; what needs one of those
is handed to it or left to its caller. `../tests/owners.rs` scans every file
here for that. The scan goes by names, so it does not see two exceptions. Some
methods of the active peer read the peer clock themselves
(`crates/fips/src/peer/active.rs`). And the connected UDP sockets are closed
here: each is held in the slot of the path it sends on, with the thread that
reads it, and the methods of `writers.rs` that refuse, clear or release one drop
both, which stops the thread and closes the socket.

The peers are read as the map they are in: `PeerTable` derefs to `PeerMap` and
that to the `HashMap`, and `&table` iterates. There is no `DerefMut`.

`Node` declares `peers` after its runtime, so that a node dropped without a stop
drops its transports before the peers with their connected sockets;
`../tests/census.rs` holds it there.

## Files

- `mod.rs`: `PeerTable`, its reads, `install` and `take`, `get_mut`, which hands
  out a peer for the few changes that have no method yet, and the links' numbers
  (`next_link_id`).
- `writers.rs`: the changes of a held peer's record, each named for what
  happened. Of the link: a frame sent, used up unsent, authenticated or failed, a
  path charged with a failure, the two measurement reports taken, a heartbeat
  tried or sent, a handshake line counted, a session frame noted. Of its session:
  a counter taken with its key (`seal`, `seal_prompt`), a cutover, the notes of a
  setup, of a redial and of an answer sent off the link, and what a change of the
  transition table resets (`settle`). And the connected UDP sockets, seated on a
  path and closed.
- `routing.rs`: what the routing parts keep in a peer's record, which is their
  state and is filed here because it goes with the peer: its place in the tree,
  when it was last sent a tree announce and whether it is owed one, and its
  filter. `carry_tree` and `carried_tree` serve a break of the mutation lane.
- `step.rs`: the settlement core (`core`, `Table` of `fips-core`, with its link
  records, handshake legs and restart gates) and every change of it. `step` hands
  it one input, `poll` runs the legs' timers and `reap_leg` one leg's reap;
  `hear` tells it of a frame and copies the instant it holds onto the peer;
  `pathed` and `released` make it follow what a link's bundle decided; `take_leg`
  takes a leg off a link, and `count_refused` and `take_refused` keep the count of
  refused msg1s. Each but `hear` and the two counts, which change no link or leg,
  rebuilds the caches of its state before it returns: the lookup by pair in
  `links.rs` and the pending redials in `maps.rs`. The writers of the links that
  take the core beside them are offered here without it (`open_link`,
  `bind_link`, `close_link`, `forget_link`, `hold_link`, `follow_link`,
  `claim_path`, and `turn_link` and `link_connected`; `link_mut` is the public
  `Node::get_link_mut`'s), and so are the two questions asked of both (`used`,
  `placement`). `core`, `links` and `redials` are to read.
  For the tests, `resync` writes into the core what a test wrote past the
  writers, at the head of every step, and `seen` counts the inputs by kind.
- `handshakes.rs`: the handshakes in flight: each one's entry (`handshakes` to
  read, `handshake_mut`, `add_handshake`, `ensure_handshake`, `drop_entry`);
  `lease_handshake`, the one way an index lease gets into an entry, which gives
  back the one it replaces; `drop_handshake`, which drops an entry and its link
  together; `admit_msg1`, the limiter of msg1s, at a time it is given; and
  `file_record` and `take_record`, the replay records of closed links.
- `connects.rs`: the dials whose connection is not open yet (`PendingConnect`),
  on a transport that has to connect first: `connects` to read, in the order they
  asked, `connect_out`, `take_connect` once the connection opened or failed, and
  `forget_connect` for a dial that is given up.
- `machines.rs`: the session indices, and the steps of a peer's machines that
  draw them or give them back. `bind` and `unbind` say which peer an index names
  (`by_index` to read), and `worker_took` and `worker_dropped` whether a decrypt
  worker holds its session (`on_worker`). `lease` draws one and `free_lease`, the only way
  back, takes one. `step_link` and `link_frame` step a held peer's rekey machine,
  `with_session` builds a new peer's machines for the executor to install, and
  `adopt_dial` moves a held peer onto another session, each lending the machines
  the allocator for the call, and `step_link` and `link_frame` the buffer a frame
  is opened into. The caller lends the rest (`Lent`), which is the
  node's: its keys, its parameters, the facts of its transports.
- `links.rs`: `LinkTable`, the node's links and the reverse lookup from a
  `(transport, address)` pair to the link at it, each writer taking the
  settlement core, whose records it reads and never writes outside a
  test: `bind` and `open` add a link the core numbered or opened, which its
  caller has stamped with its creation time (`stamped` in `../exec/links.rs`),
  `close`
  and `forget` drop one the core retired, `held`, the path driver's
  `follow`, `claimed` and `unclaimed`, and `stepped` rebuild the lookup
  after a step of the core; `turned` gives a link the direction the core's
  record of it took (`Output::Turned`, at a peer's adoption of a rekey
  answer sent on its msg1's connection); `get_mut`; `index` for reads of
  the lookup, and under `cfg(test)` `raw_index`, and `hold`, `claim`,
  `unclaim` and `mirror` for a test that drives the table alone, writing
  the records as the core would. Its doc carries the warning about the
  lookup's key form. `used` is the node's close rule,
  asked of the core's records (`Links::in_use`): whether a live link other
  than the one closing uses a pair, a held link by the Live or acknowledged
  paths of its record and a handshake leg by its setup pair. `Node::in_use`
  asks it for every close site, the connect's and the drain's, and
  `Node::close_unused` closes a link's setup pair only when it answers no;
  `Node::close_pair` asks the same with another link excepted, for a
  move's close of its dial's own connection with the link it left excepted
  (`Node::close_setup`), for a msg1, a redial's among them, that the late
  ACL or index exhaustion refuses after the answer is asked for, and for a
  dial whose answer the restart gates refuse, with the dial's own link
  excepted.
  The lookup is
  derived from the settlement core's record of each link (`Links`), kept
  under the core's number for it (`no`): opened and retired with the link,
  held for a promoted peer (`held`, from `../exec/install.rs` and
  `../exec/cross.rs`), and fed what the link's bundle reports by a step of the
  core (`pathed_core` in `../exec/links.rs`), after which `stepped` rebuilds
  it. The node's handshake legs (the core's `Legs`, keyed by
  the same numbers) are run at the peers' timers by `Node::core_tick` in
  `../decide.rs`, which `../../handlers/timeout.rs` calls from `run_legs` under
  `drive_peer_timers`: the resends due, and each leg past its deadline
  reaped, its record retired by the close rule, which names the connections
  to close, and the index rebuilt after. `Node::reap` is the same reap of
  one leg, which the stale-connection sweep (`check_timeouts`, through
  `reap_answers`) asks of each answer's leg. It names each live link at its setup
  pair, unless the bundle released the path there, and at each Live or
  acknowledged path of its record, the newest link where several use a pair.
  The table keeps it as a cache that every writer rebuilds; `derived`
  computes it afresh for the audit. `placement` reads where a msg1 from a
  pair stands among the core's records (`Links::placement`), which answers
  the node's attribution questions: whether a link owns the pair
  (`is_established_link_msg1`, the msg1 rate limiter's class and the
  admission of a transport that accepts no new handshakes), the identity a
  waived msg1 is to prove (`msg1_waiver`), and whether a msg1 or a rekey
  msg2 is on a held peer's link (`link_arrival`); `id` gives the link the
  core numbers, for the identity a handshake leg expects. Under
  `cfg(test)` it carries the node's
  audit count; `raw_index`, whose entries are put back at every rebuild
  until their link closes, and which every rebuild also names in the
  core's records (`Links::name`), so the records answer for the lookup the
  test wrote; `plant_entry` and `plant_path`, writes past
  the table, to its lookup and to a core record, that do not mark it, for
  the tests that the audit catches each; and `resync`, which writes into the
  core's records what a test changed past the writers: a record for each
  link a test put in the map itself, for each index entry a test wrote
  naming a link with no record, and for the link of each peer a test
  planted on a link the map lacks, at the pair the peer is at; and each
  named peer's bundle paths and whether its bundle found it capable.
  `PeerTable::resync`
  calls it at the head of each msg1 and msg2 and before each read of the
  close rule, so a test that changes a bundle and then drives the node needs
  no call of its own. `recorded` gives the paths a peer's bundle holds as the
  feed tells them, which the resync writes.
- `paths.rs`: the links' path machines. Each is its peer's own; `step_path` steps
  one and hands back what it decided, joined with what the settlement core is told
  of it: `pathed` runs the outputs of a step through the core's join, each
  followed by the core input it stands for (`PathSteps`), and
  `../../handlers/path.rs` carries them out. Beside them, in `PathDriver` (`paths`
  to read): the connections they wait for (`wait_for`, `take_waiting`,
  `forget_waiting`) and those their released paths left to close (`close_later`,
  `take_closing`), each list taken whole, so what is added while it is worked
  through waits for the next pass; the earliest instant
  at which one has work (`wake_paths`, `paths_due`, `rewake_paths`), which, with
  the two lists, says whether the path tick runs (`armed`); and the carrier last
  read for each link on each transport it has a use for (`carrier_uses`,
  `carrier_read`, `wants_carrier`, `move_carrier`). The lists of the next file are
  changed through methods here too (`list_pair` and the others named `pair`).
- `listings.rs`: `Listings`, in the path driver: the addresses each source of the
  node (`Feed`) lists for each linked peer, and the `Candidate` and `Unlisted`
  inputs a report gives the peer's path machine. A feed's repeat of an address it
  lists offers nothing, so an address a peer comes back to is offered again only
  because the listing learned that it had gone: from the mDNS browser
  (`withdraw`), or, for an address the peer is heard from, from the end or the
  move of the link's path there (`left`). Both are limited in how often they
  offer one address.
- `maps.rs`: the maps the table holds: `HandshakeMap`, the entries for the
  handshakes in flight, each one's Noise crypto and the bookkeeping the core's
  leg does not hold (`add`, `ensure`, `drop`, `get_mut`), an entry dropped when
  its handshake is promoted, given up or reaped; `PeerMap`,
  the authenticated peers (`install`, `take`, and `get_mut`, `values_mut`
  and `iter_mut` for a change to a peer that leaves the map as it is); and
  `BindMap`, our session indices and the peer each names (`bind`, `unbind`).
- `RedialMap`, in `maps.rs`: a cache of the settlement core's pending
  redials, one per held identity at most, each naming the inbound link its
  leg runs on and the index its msg2 named, for the dataplane's lookup by
  index and the tests. `PeerTable` rebuilds it from the core after
  every step; nothing else writes it. The memory of the msg1 ephemerals
  that armed a redial is the core's restart gates'. The `redial-leg` clause
  holds each entry to an answer leg for that identity and index, an index
  no peer is bound to, on an open link whose handshake entry still holds
  its crypto for the msg1 this node answered.

## Rules for this level

- A field of `PeerTable` is private, and has a line in the census.
- The index allocator, the core, the link table and the map of handshakes are
  handed out to be written to nothing but a test.
- A new change of the core is a new method in `step.rs` that rebuilds the caches.
  `../tests/scans.rs` finds a step of the core anywhere else, and a call of the
  methods there that step it (`step`, `poll`, `reap_leg`, `hear`, `pathed`,
  `released`) from a place that is not on its list.
- Every other method that changes the table has a line in `../tests/writers.rs`
  with the functions that call it. So does `get_mut`, which hands out a peer to
  change in place: each of its callers is there with the reason it has no method,
  and a new change of a peer is a method in `writers.rs` or `routing.rs` instead.
  A function of `Node` that only passes such a change on, as `Node::remove_link`
  does, is listed there too, with the functions that call it. The list stops at
  those: who calls a function that does more is not on it. Both scans find a call
  by the name `peers`, so that test also finds the whole table taken to write:
  lent out, taken from the node by a pattern, or replaced.
- A way past the writers is for tests only: it is named `raw` or `raw_*` and is
  compiled under `cfg(test)`, for which
  `crates/fips/src/node/tests/survivors.rs` scans. A map's own `raw` marks the map
  planted, and the live audit then skips the node; the table's `raw_links`,
  `raw_core`, `raw_parts`, `raw_indices`, `raw_handshakes`, `raw_by_index`,
  `raw_limiter` and `raw_paths` mark nothing themselves.
- The unit tests are in `../tests/`.
