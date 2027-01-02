# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Breaking

Wire-format breaking changes for v1.0.0. All nodes in a mesh must
run the same major version — these changes are not backward compatible
with v0.6.x or earlier peers.

### Changed

#### Noise XX Handshake (FMP and FSP)

- FMP link handshake switched from Noise IK (2 messages) to Noise XX
  (3 messages). Neither side requires prior knowledge of the peer's
  static key. Responder identity revealed in msg2, initiator in msg3.
  FMP wire version incremented to 1.
- FSP session handshake switched from Noise XK to Noise XX. Same
  3-message flow with post-handshake identity verification using
  x-only key comparison (parity-independent for npub compatibility).
- Protocol negotiation payload added to XX msg2/msg3 for both layers:
  format byte, packed version min/max, 64-bit feature bitfield, and
  forward-compatible TLV extensions. Enables rolling protocol upgrades
  in future releases.
- FMP msg1 reduced from 106 to 33 bytes (ephemeral key only, no
  encrypted static key or DH products).
- A rekey is now declared explicitly in msg3, by a negotiation TLV naming
  the session it replaces, instead of being inferred from session age. A
  rekey and a fresh dial both arrive as a new msg1 on a new link, and the
  fact that separates them is internal to the initiator, so nothing on the
  wire carried it: a message-count-triggered rekey fires on a young
  session, so a real rekey landed below the age floor, was resolved as a
  cross-connection, and left the two ends of the link on different session
  indices. The marker uses the index the receiver allocated, so the
  receiver can match it against its own, and the shell resolves it to
  none, matching or mismatched. A mismatched marker resends msg2 rather
  than rejecting, because the initiator has already installed its pending
  session and will cut over on its own timer while the reject path sends
  nothing back. The age floor and the session-age snapshot are gone.

#### FMP Node Profiles

- Node profile enum (Full, NonRouting, Leaf) advertised in FMP feature
  bitfield bits 0-2. At least one side of a link must be Full.
- MMP report flow gated by wants/provides bits (bits 3-6): reports
  only sent when the sender can provide and the receiver wants them.
- Non-routing nodes receive bloom filters (one-way) but do not send
  them; the full peer inserts their identity as a leaf dependent.
- Leaf nodes enforce single-peer constraint with no tree, bloom, or
  transit participation.

#### MMP Report Format

- Spin bit removed. Reclaims FMP flags bit 2 and FSP inner flags
  bit 0. Superseded by MMP receiver report timestamp echo for RTT.
- SenderReport reduced from 48 to 20 bytes (3 fields: interval
  packets/bytes sent, cumulative packets sent).
- ReceiverReport reduced from 68 to 54 bytes (10 fields retained;
  removed max/mean burst loss and interval recv counters).
- Both report types use extensibility header: `[format_version:1]
  [total_length:2 LE]` replacing reserved bytes. Decoders skip
  unknown trailing bytes for forward compatibility.

#### Discovery Wire Format

- Dropped `origin_coords` from LookupRequest (saves 2 + 16*depth
  bytes per request). Reverse-path routing via `recent_requests` is
  the primary response mechanism.
- `min_mtu` field wired up in LookupRequest: transit nodes skip peers
  whose link MTU is below the request's minimum.
- TLV extension section added to LookupRequest and LookupResponse
  after fixed fields. Transit nodes forward TLV bytes verbatim.

#### Nostr-Discovery Advert Namespace

- Default Nostr-discovery advert namespace bumped from
  `fips-overlay-v1` to `fips-overlay-v1-next` on the `next` branch.
  Master continues to publish under `fips-overlay-v1`. Effect: a
  stock `next`-branch daemon's open-discovery sweep no longer
  discovers `master` peers, and vice versa — eliminating the
  cross-version retraversal storms that arise when both sides
  punched a UDP socket via Nostr but cannot complete an FMP
  handshake. Operators who genuinely want cross-branch reach (e.g.
  during a coordinated rolling upgrade) can override per-daemon
  via `node.discovery.nostr.app` in `fips.yaml`. The
  `protocol_mismatch_cooldown_secs` defense-in-depth on master is
  the safety net against any peer that bypasses this default
  (config override, future fork, static-peer config).

#### Shared-Media Beacons

- Ethernet frame header unified to 4 bytes `[type][flags][length:2
  LE]` for all frame types. Beacons reduced from 34 to 5 bytes
  (pubkey stripped — identity learned from XX handshake).
- BLE pre-handshake pubkey exchange removed, and with it the
  cross-probe tie-breaker that chose between two raced channels by the
  exchanged keys. Raced channels are now settled once the XX handshake
  names the peer (see Fixed).

#### Bloom Filter Wire Format

- FilterAnnounce gains flags byte (delta bit), `base_seq` field, and
  RLE-compressed payload for XOR-diff delta compression.
- New FilterNack message type (0x21) for out-of-sequence delta
  recovery (triggers full retransmit).
- Filter size decoupled from FMP negotiation: announced dynamically in
  filter updates. Bit 7 and TLV field 1 removed from handshake.
- Variable filter sizes (512 bytes to 32 KB) with adaptive sizing
  based on outgoing fill ratio (step-up at 20%, step-down at 5%).

## [Unreleased]

### Added

#### Health

- A node now notices when a transport stops listening while it runs, because
  the task that takes its packets or connections has ended. It logs
  `Transport stopped listening: its task ended` once, with the transport, and
  reports `degraded`, or the new state `faulted` when no other transport is
  left. Before, it went on reporting `running`. A `faulted` node takes no new
  session, but still sends. It keeps a session over a TCP, Tor or Bluetooth
  connection, and one with a UDP peer that has a connected socket of its own,
  as on Linux and macOS; it hears nothing more on any other, as over Ethernet,
  and drops that peer after `node.link_dead_timeout_secs`. It can be stopped as
  usual, and a restart clears the state. A transport that waits for its
  interface is not counted. `faulted` is a new value of `state` in
  `fipsctl show status`, and `NodeState::Faulted` a new variant for a program
  that embeds the node, so a `match` that lists every state needs an arm for
  it.

#### Control tools

- The receive-path `RejectReason` classification (shipped in 0.4.0) is
  additionally wired into the Noise XX handshake cluster
  (msg1/msg2/msg3) and the rekey-initiator outbound sites on `next`.
- `fipsctl bloom find` tells which of the Bloom filters a running node holds
  contain given nodes. Name up to 4,096 of them, as npubs or hex node
  addresses, on the command line or in a file with `--file` (`-` for standard
  input). For each peer it covers the latest filter received from it, the last
  honest one kept for a child that gives this node's own filter back, and the
  one last sent to it, and says which of these the node merges into what it
  sends on. An answer can be a false positive, so each filter comes with its
  size and set bits, from which the rate follows. The control socket's command
  is `bloom_find`, and that socket now takes requests of up to 290,816 bytes
  in place of 4,096.

### Changed

#### Library surface and internals

- **Source-breaking for consumers of the library crate**:
  `fips::nostr::classify_datagram` is gone. A UDP transport with no
  classifier already discards the punch packets of a NAT traversal, so a
  caller that gave that function to `UdpTransport::set_classifier` needs
  nothing in its place. A classifier of your own still decides alone, and can
  test for those packets with `fips::is_punch_packet`.

- **Source-breaking for consumers of the library crate**: the node keeps the
  record of the UDP sockets it takes over from NAT traversals privately, and
  no longer in the Nostr driver. `fips::nostr::BootstrapPeer` and
  `fips::nostr::MismatchEvidence` are gone, and so are these methods of
  `fips::nostr::RendezvousDriver`: `is_bootstrap_transport`,
  `bootstrap_transport_npub`, `bootstrap_peer`, `insert_bootstrap_transport`,
  `mismatch_evidence`, `note_linked_bootstraps`, `unused_bootstraps` and
  `remove_bootstrap_transport`. Nothing replaces them.
  `Node::adopt_established_traversal` is unchanged.

- **Source-breaking for consumers of the library crate**: what `Node::stats`
  returns no longer has the field `session`. The node's sessions keep those
  counts themselves, and the library has nothing in its place. They are still
  in the `session` object of the control socket's `show_metrics`, which
  `fipsctl stats metrics` prints. The embedder migration guide,
  [docs/how-to/migrate-an-embedder-to-v0.7.md](docs/how-to/migrate-an-embedder-to-v0.7.md),
  says so too.

- **Changed for consumers of the library crate**: sending on a TCP, Tor or Nym
  transport no longer opens a connection. `TransportHandle::send`, and
  `send_async` on `TcpTransport`, `TorTransport` and `NymTransport`, answer
  `TransportError::NotConnected` at once when there is no connection to the
  address. Before, they dialled it and held the caller until the dial ended.
  Call `connect` first and wait until `connection_state` answers `Connected`;
  the embedder migration guide,
  [docs/how-to/migrate-an-embedder-to-v0.7.md](docs/how-to/migrate-an-embedder-to-v0.7.md),
  shows how. The daemon already worked this way, so a node behaves as before.

- **Changed for consumers of the library crate**: a TCP, Tor or Nym connection
  counts as open from the moment it opens. A send uses it then, a frame from
  the far end is delivered and `close_connection` closes it, without a call to
  `connection_state` first. A
  connection that nobody asks about with `connection_state` or sends on is
  closed after 30 s, or after the connect timeout if that is longer (by default
  120 s on Tor and 300 s on Nym), by the next call to the transport, and a
  failure nobody asks about is forgotten then. A send on a connection that is
  being torn down answers `NotConnected`. The embedder migration guide has the
  details.

- **Source-breaking for consumers of the library crate**: on the Noise XX line,
  `has_connection` is no longer public, neither on `TransportHandle` nor on
  `TcpTransport`, `TorTransport`, `NymTransport` and `BleTransport`. The node on
  this line does not ask it. Ask `connection_state` in its place, or
  `connection_state_sync` on one of those four: either answers `Connected` for a
  connection that is open. On Bluetooth, either can for a moment answer as if an
  open connection were not there, while the transport is busy with its
  connections, where `has_connection` waited: ask again before you take one for
  closed.

- **Source-breaking for consumers of the library crate**: `TcpStats` and
  `TorStats` no longer have `record_pool_inbound_added`,
  `record_pool_inbound_removed`, `record_pool_outbound_added` and
  `record_pool_outbound_removed`, nor has their `pool` the four methods behind
  them. The transports set these counts from the connections they hold. Reading
  them is unchanged.

#### Identity and config

- Five more settings now run at a bound that other nodes depend on, with a
  warning at start naming the key, the configured value and the value used.
  `node.session.idle_timeout_secs` from 1 to 89 runs at 90: a shorter one
  discarded a session the other end still used, whose traffic was then lost
  until it rekeyed. `0` still turns the discard off.
  `node.lookup.recent_expiry_secs` below 10 runs at 10: a shorter one
  dropped lookup answers that came back slowly.
  `node.lookup.forward_min_interval_secs` above 2 runs at 2: a longer one
  refused other nodes' lookup retries. A value below 2 is kept, with a
  warning. `node.bloom.child_echo_threshold` below 0.8 runs at 0.8, which
  has the same effect as any other value below 1.0 now (see "Routing and
  discovery" below). The `mtu` of any transport below 256 runs at 256: with a
  smaller one, links might not form, or form and carry no traffic. The
  defaults are not affected.

#### Multipath

- On the Noise XX line, multipath differs from 0.6.0's in the ways
  `docs/design/fips-multi-path-switchover.md` lists. After a crossed handshake
  moves a link, the address the link left names no link, so the first
  anonymous beacon there from a peer not known to implement multipath, which
  is every peer with multipath off, is dialed, and settles as another crossing
  on the one peering.

#### Peer and link state

- On the XX FMP handshake, an over-cap inbound connection is rejected
  solely by the late `promote_connection` check, and the resulting
  `MaxPeersExceeded` rejection is logged at debug rather than warn so a
  saturated node under sustained inbound pressure does not emit WARN
  spam for these expected policy rejections. There is no early cap gate:
  on XX the peer's identity is not known until the third handshake
  message, by which point Msg1, Msg2, and Msg3 have all crossed the
  wire, so an early gate would save no wire bytes and would govern
  exactly the same net-new-peer set as the late check. The known-peer /
  cross-connection bypass — which also covers peers the node is itself
  dialing, e.g. configured `auto_connect` peers — is handled by that
  late check, since those peers return earlier via the cross-connection
  paths and are not subject to the cap.
- A dial that names a peer now requires that peer to answer. Under Noise XX
  the responder's static key arrives during the handshake instead of being
  pinned before it, so a cryptographically valid msg2 proves only that
  somebody answered, not that the peer we asked for did. The initiator holds
  the dial-time identity in its own field and compares it against the
  identity msg2 carried, dropping the leg on a mismatch. Two situations that
  used to end in a connection no longer do, both of them intended.

#### Sessions and rekey

- On the Noise XX line, a node that resolves a cross-connection at the peer's
  msg3, by moving the peer onto the session of the peer's dial, starts its
  link rekey state again on that session, as 0.6.0 does when it moves the peer
  onto its own dial's session.
- On the Noise XX line, each link's rekeys run on the link's rekey machine.
  The initiator reads the peer's msg2, sends msg3 and moves to the new
  session 2 seconds later, or after the handshake's round trip when that is
  longer, rather than at the next tick; it keeps the msg3 and resends it at
  1, 3, 7 and 15 seconds until it hears the peer under the new session, and
  starts no further rekey meanwhile. The responder answers the msg1 on a
  fresh inbound handshake, which reads the msg3 and hands a declared rekey
  to the link's rekey machine; the machine holds the new session until the
  initiator's first frame under it, and settles two rekeys that cross by
  address order. A declaration naming the session the responder is still
  draining is taken as a rekey too, so a rekey the peer starts after this
  node moved on with its msg3 lost converges instead of splitting the link.
  Each inbound handshake holds its session index from msg1 and gives it back
  at every exit; an index named only by a message header is never freed. A
  copy of a rekey msg3 that arrives after the rekey was taken is dropped
  without counting `unknown_connection`. A rekey msg1 the transport refuses
  is counted as lost and the rekey stays in flight, instead of ending it and
  counting `bad_state`. A second dial to a peer whose link this node dialed
  is resolved by address order, as every crossing dial is. No message format
  changes.
- On the Noise XX line, each end-to-end session's first handshake and
  rekeys run on the session's rekey machine. The initiator of a rekey keeps
  its current session until the peer shows it holds the new one, the
  responder moves to the new session when it reads msg3 and prompts the
  peer at once, a responder holds a bounded number of answered setups, and
  a session that carried data but heard nothing back starts a rekey. The
  negotiation payload rides the first handshake's ack and msg3 as before,
  and no rekey's ack or msg3; a msg3 with a payload completes a rekey too.
  No message format changes.
- Rekey timer jitter is enabled on next's XX FMP rekey path
  (`REKEY_JITTER_SECS = 15` at `crates/fips/src/node/mod.rs`), matching the
  IK-line behavior on maint/master. It had been temporarily set to
  `0` on next because variable-interval rekeys exposed three XX
  rekey-path defects that left the two endpoints on divergent Noise
  sessions; those defects are fixed (see `### Fixed`), so the
  per-session signed jitter over `[-15, +15]` seconds is restored.
  `node.rekey.after_secs` is the nominal interval rather than a floor;
  mean is preserved.

#### Routing and discovery

- The guard against tree children that send this node's own filter back
  reports differently, because such a filter is no longer refused (see
  "Fixed"). `bloom.child_role_rejected` is now always 0: move an alert on it
  to the new `bloom.child_returns`, which counts the returned filters. They
  are stored and are in `bloom.accepted` too, so do not add them to the
  dropped ones. `bloom.child_pauses` counts the times the node held back for
  some seconds what such children bring. `fipsctl show bloom` has a new field
  `returns` for each peer: `doubted`, `looped` or `elsewhere` for such a
  child, else `null`. The warning `FilterAnnounce from a tree child returns
  the filter we sent it, kept its previous filter` is replaced by `A tree
  child returns the filter we sent it`, with the fields `was` and `now`; it
  comes at most once in five minutes for each child. Values of
  `node.bloom.child_echo_threshold` below 1.0 no longer differ from each
  other, and 1.0 or above still turns the guard off.

#### Control tools

- In the `handshake` counters of `show_metrics` (`fipsctl stats metrics`),
  `max_peers` counts the inbound handshakes refused at the peer cap. The
  fields `rekey_pending`, `rekey_tiebreak`, `answered_before` and `off_link`
  are served, and stay at zero on the Noise XX line, which has no refusal of
  those kinds.

- On a host with no `fips` group, only the daemon's own user and root can
  now open the local sockets. The control, IPv6 adapter status, gateway,
  native API and macOS BLE agent sockets are created with mode `0700`, and
  get `0770` only once their group is `fips`. Before, they had `0770` under
  the daemon's own primary group where there was no `fips` group or it could
  not be set, so that group's members could control the node. The packages
  create the group, except on OpenWrt. After `cargo install`, a source build
  or `nix build`, to run `fipsctl` as another user, create the group
  (`sudo groupadd --system fips` on Linux), add the user to it, log in again
  and restart the daemon.

#### Logging

- On the Noise XX line, the debug lines for handshake msg1 and msg2 handling,
  link promotion and cross-connection resolution carry fewer fields than in
  0.6.0. The duplicate-msg1 resend lines name the pending link (`link_id`), and
  "Connection promoted to active peer" and "Cross-connection: swapped to
  outbound session" carry the msg1's sender index (`msg1_sidx`) and digest
  (`msg1_dg`). The `same_path`, `stored_ridx`, `answers_it` and `held_dg`
  fields are not logged.
- On the Noise XX line, the handshake outcomes whose repeated debug lines are
  withheld are those reached at msg3: a resend of the stored msg2 for a
  duplicate handshake, an epoch change dropped by the restart interval, and a
  handshake refused during the silent-session back-off. `prior_refused` counts
  handshakes rather than msg1s.

- The accept warnings of the TCP, Tor and Bluetooth transports now read
  `TCP transport:N accept failed`, `Onion service transport:N accept failed`
  and `BLE transport:N accept failed`, in place of `TCP accept error`,
  `Onion service accept error` and `BLE accept error`. The TCP and Tor lines
  no longer have a `transport_id` field, since the message names the
  transport. These lines, and the `accept failed` lines of the IPv6 adapter
  status socket and the `fips-gateway` control socket, now have the log
  target `fips::utils::accept` in place of their own module's. Update any log
  filter that matches the old texts or targets.

### Fixed

#### Identity and config

- A key file that cannot be written in full, on a full disk for example, no
  longer stops later starts or destroys an existing key. Before, the first
  start of a node with `node.identity.persistent: true` could leave an empty
  or partial `fips.key`, and every later start was refused until it was
  deleted; `fipsctl keygen --force` could lose the old key the same way. The
  key is now written to `fips.key.tmp` beside it and renamed into place, so
  a failed write leaves the old key, or no key file, and the next start
  saves one. `keygen --force` therefore needs write permission on the
  directory. On Windows, saving a key now refuses a symlink at the key path,
  as it already did elsewhere.

#### Multipath

- A backup path over TCP, Tor or Nym is opened again after its connection
  closes. Before, the node went on probing the closed connection: the path
  went Dead, was discarded after ten minutes, and the link had no backup
  from then on. If its other path then failed, the link came back only by
  the link-dead timeout and a redial, about 37 s. The node now marks the
  path Suspect and opens a new connection at once, where the address is
  configured, advertised, discovered or was given with `fipsctl connect`. A
  connection that keeps dropping soon after it opens is retried at gaps of
  one second, doubling to 30 s. A connection the peer opened is left for the
  peer to open again. One that breaks without being closed is found only
  when the operating system gives it up. Bluetooth paths, whose sends
  already opened a new connection, now wait for it instead of probing
  without one. `Path state changed` lines have a new `why=Dropped` for a
  path whose connection was gone, and `why=Connect` now also covers a
  Suspect path whose new connections failed.

- A peer that comes back to an address it had left gets a path there again.
  In three cases the node took the return for a repeat and tried nothing.
  When a peer moved to another address and back within two minutes, the node
  went on sending to the address it had left, until the link timed out after
  30 s and was dialed again. When a peer found by mDNS was away for more
  than ten minutes and returned at the same address, or an Ethernet cable
  was out that long and the link had one path left, traffic stayed on the
  other path. An address the peer is heard from is now tried again at most
  once every five seconds, and one from mDNS at most once a minute. Nothing
  changes on the wire, and a peer without multipath is sent nothing new.

#### Peer and link state

- Every XX handshake reject arm now releases the session index and the link it
  holds. The msg2 self-connect drop and the msg3 reject arms disposed of a leg
  without returning what that leg had allocated, so each rejected handshake
  leaked an index and a link entry. One arm is deliberately not fixed like the
  others: its index comes from the receiver field of the incoming header, which
  the peer supplies, so freeing it unconditionally would let a hostile peer
  release an index belonging to an unrelated live session, trading a memory
  leak for a remote session teardown. That arm frees only after a
  transport-blind predicate establishes the index is not claimed elsewhere.
  The outbound ACL-reject arm also regains the reschedule call its dial-gate
  sibling makes, so a configured peer no longer drops off the dial schedule.
- A node that answered a rekey, a crossing dial or a restart from a peer's
  address now returns that address to the peer's link when the inbound
  handshake is finished with. After every completed rekey in which the node
  was the responder, the address was left naming the discarded handshake
  link, so once the peer went away the anonymous-beacon dial never tried that
  neighbour again from this side; other exits removed the address from a peer
  that was still connected, so the dial could try an address that already
  had a peer. The wire format is unchanged.
- A peer that changes address while its node keeps running and dials again
  over a link it had dialed itself is now settled at the redial's msg3
  whichever node has the smaller address: the responder moves the peering
  onto the new link and retires the old one. Before, a redialler with the
  larger address sat on a session the responder did not pair with until the
  responder timed out the old peering (about 40 s at the defaults). A node
  that withdrew a peer and dials it again is settled the same way. Where the
  responder had dialed the old link and the redialler has the larger
  address, the redial is still refused until the old link is declared dead.
  Nothing on the wire changes.
- Crossed dials settled at the peer's msg3 now end on one link at both ends,
  the one the smaller node dialed: the larger node moves onto it and closes
  the connection of its own dial unless a live link uses it, and the smaller
  node closes the other. Before, the larger node took the new session but
  stayed on the link it had dialed, both ends listed their link as outbound,
  the larger node's link record named a connection the smaller node had
  closed, and over TCP each node could keep a second connection open with no
  link on it.
- A handshake refused part-way now closes the transport connection it ran
  on, unless another live link uses it: a msg3 the ACL refuses, a msg1
  refused for want of a session index, a peer refused at the peer cap at the
  dialer's msg2 or the responder's msg3, and a second peer a leaf refuses at
  its msg2 or msg3. Over TCP each such connection stayed open until the
  initiator gave up on it or the handshake timed out, holding a pool entry
  meanwhile. A leaf's dial refused at its msg2 also no longer leaves its
  pending dial naming the removed link.
- The cap on inbound handshakes in flight (`node.limits.max_pending_inbound`)
  now counts an answered handshake until its msg3, a failure or its timeout
  ends it. An answer waits for the initiator's msg3 after its msg2 is sent,
  and that wait was not counted, so the handshakes that stay open longest
  were not bounded by the cap.
- A node that ends a later dial of its own at the msg2 without sending a
  msg3 now resends, byte for byte, the msg3 of the dial that installed the
  session it holds, while nothing has been heard under that session. When
  that first msg3 was lost, the peer held no session for the dialer until
  the link-dead timeout.
- A node whose msg3 a peer refused during the peer's silent-session back-off
  no longer counts the session it promoted at its msg2 toward its own
  back-off for that peer when the link-dead timeout removes it unheard. A
  removed session that carried no frame now counts against a peer only when
  the peer dialed it.
- An anonymous shared-media beacon at the address of a peer's link, or of a
  path the link has proven, is now dialled once that peer has gone quiet past
  its liveness, as a beacon naming the peer is. Before, a beacon at any
  address in the node's link index was skipped, so failover through it waited
  for the quiet peer to be removed. A beacon is now skipped only at the
  address of a handshake in progress or of a peer whose link is live.

- A node now links to a peer over a finished NAT traversal even while it is
  still dialing that peer in another way. Before, the node with the larger
  address dropped the traversal, and with it the only socket on the punched
  path, whenever another handshake with the peer was in flight. With a stale
  direct address configured or advertised this happened in every round of
  dialing, so the two nodes might never link although hole punching worked.
  Only the node with the larger address needs the update. A punched socket
  that ends up unused is now closed: when its dial gets no answer, or, if
  the link moved to another dial, after the link-dead timeout. Before, a
  socket that the link had moved off could stay open until the node stopped.

#### Sessions and rekey

- A session endpoint makes two of its receiver checks as FRC-2501 words them.
  Every bit of `inner_flags` is reserved, so a message that authenticates with
  any of them set takes its replay slot but is not delivered, and writes no
  coordinates. The reserved flags byte of a routing signal is ignored, as
  FRC-2201 Section 6.3 says, where 0.6.0 refuses a signal that sets a reserved
  bit.
- A lost link rekey msg3 is now resent until the responder answers on the new
  session. Once the initiator had cut over, any frame from the responder
  stopped the resend, including one still sent on the old session, which is
  what a responder that never received msg3 sends. The resend then never ran,
  and the link stayed split until the link-dead timeout tore it down. Only a
  frame on the new session now confirms msg3. The wire format is unchanged.
- An unreadable msg3 no longer discards the responder's pending link
  handshake. The responder matches msg3 to its handshake by an index that
  travels in cleartext in msg2, so anyone who saw msg2 could send garbage
  under it, and the genuine msg3 then found no handshake: on a new link the
  two ends stayed split until the link-dead timeout, and a rekey never
  completed. The responder now keeps the handshake, rolled back to its
  pre-read state, without extending its timeout. A msg3 that reads but then
  fails is still refused and torn down. The wire format is unchanged.
- A link handshake left pending at a peer's address, by a replayed msg1 or an
  abandoned attempt, no longer blocks that peer's rekeys and dials until it
  times out. Every new msg1 from the address was answered with the pending
  handshake's msg2, which only the original msg1's sender can read. A
  different msg1 now gets its own handshake, and an identical one, which is
  what a resend sends, is still answered from the stored msg2. Each distinct
  msg1 now costs the responder a handshake, metered by the existing msg1 rate
  limits. The wire format is unchanged.
- A forged rekey msg2 no longer ends the rekey cycle. The initiator matches
  msg2 to the rekey by an index that rekey msg1 carries in cleartext, so anyone
  on the path could answer first, either with a msg2 that does not authenticate
  or with a valid one under another static key, and either one abandoned the
  cycle, so rotation could be suppressed for as long as the forgeries
  continued. The initiator now restores its handshake after such a msg2 and
  keeps the cycle, and the peer's own msg2 completes the rekey. Each forgery
  costs the initiator the msg2 key agreement until the cycle ends; the msg1
  resend budget bounds that. The wire format is unchanged.
- XX FMP rekey no longer diverges under timer jitter, which unblocked
  re-enabling the rekey jitter on next (`REKEY_JITTER_SECS = 15`; see
  `### Changed`). With jitter the two directions of a link rekey close
  together in time, and three defects specific to the XX three-message
  rekey state machine could each leave the endpoints committed to
  different Noise sessions — silent session divergence that starved the
  receiver into ~50% post-rekey ping loss and a 30-second heartbeat
  link-dead teardown (tree parent loss, routing failure) while every
  crypto, transport, and link-state gate stayed green. All three are
  fixed:
  - The K-bit-flip handler promoted whatever pending session existed the
    instant the header bit flipped, which under interleaved rekeys could
    be a stale pending from an earlier epoch. It now trial-decrypts the
    inbound frame against the pending session and promotes only on an
    authenticated decrypt, delivering that plaintext through the
    canonical path and leaving the pending untouched otherwise — the
    same cutover discipline used on FSP.
  - The FMP rekey msg3 was sent once, so a lost datagram left the
    responder without the new session. The msg3 payload is now retained
    and retransmitted over the existing link until a peer frame
    authenticates against the pending or post-cutover current session,
    abandoning after the configured handshake-resend budget. Per-link
    rekeys are also serialized: a new rekey does not start while one
    awaits cutover or is still retransmitting msg3.
  - The `handle_msg3` cross-connection and rekey-responder paths were
    partitioned by a fixed 30-second session-age threshold, but a rekey
    resets the session-age clock, so under jitter a rekey-aged msg3 was
    frequently under 30 seconds and got swallowed by the
    initial-handshake cross-connection branch, which discarded the
    peer's rekey session with no pending slot while the peer cut over to
    it anyway. The cross-connection branch is now bounded by the same
    jitter-aware session-age floor the rekey responder uses, so the two
    paths partition with no overlap. At zero jitter the floor equals the
    previous 30-second constant, so default-cadence behavior is
    unchanged.
- XX rekey dual-initiation race that broke six pair-directions
  post-rekey when both endpoints initiated rekey simultaneously.
  The `handle_msg3` tie-breaker only fired when `rekey_in_progress`
  was still true, but XX's three-message handshake lets both sides
  clear that flag (via `set_pending_session`) before either's msg3
  lands. The drop-on-pending-session guard then silently discarded
  the peer's msg3, each side cut over to its own initiator session,
  and the link broke asymmetrically. The tie-breaker now also fires
  when `pending_new_session().is_some()`, applying the same
  smaller-NodeAddr resolution rule. Mirrored to the FSP rekey msg1
  path for symmetry.

- A session to a peer that was away and restarted carries data again within
  about 38 s of the peer being reachable again, or 44 s at worst, at the
  default settings. Before, it could stay dead for more than two minutes. A
  session rekey attempt that follows an unanswered one now waits a backoff
  of at most 8 s, plus up to 15 s at random, where the backoff grew to
  120 s. A node with data for an absent peer therefore sends it session
  setups more often. A link's rekey attempts are unchanged. (reported in
  [#229](https://github.com/jmcorgan/fips/issues/229) by
  [@Origami74](https://github.com/Origami74))

- On 32-bit builds, the replay window no longer accepts a frame counter 2^32
  or more behind the newest one. Keys are replaced long before that many
  frames are sent, so nothing reached this in ordinary use.

- A node with `node.rate_limit.handshake_timeout_secs` below 30 no longer
  stops answering messages under a session's previous keys too soon after a
  rekey the peer started. It did so after 21 s at a timeout of 10, and a
  peer at the default could then switch to the new keys without having heard
  the node use them. It now answers for at least 41 s, whatever the timeout.

- With `node.rate_limit.handshake_max_resends` at 0, a session whose opening
  handshake loses its last message is repaired after about 30 s. Before,
  everything the node sent on it was lost for as long as it kept sending: no
  rekey started, and the node with the smaller address refused its peer's
  new session setups.

#### Transports

- A failed BLE dial, to a peer that refuses the connect or never answers
  it, holds off the next dial to that address, doubling from 1 s to 60 s,
  as in 0.5.4, but a dial whose connect completes now clears it: there is
  no BLE key exchange after the connect for it to wait on. A peer that
  takes the connect and then closes the link, or whose link our own pool
  refuses because it is full, is still dialed on every send, and the scan
  loop's probes keep their own retry book.
- Two BLE nodes that dial each other at the same moment no longer lose
  both links. Each kept the channel it had dialled and closed the one the
  other dialled, so both were left holding a closed channel and had to
  dial again, often into the same race. A second channel to a linked
  address is now held open until the handshake identifies the peer, and
  both ends then keep the channel the node with the smaller address
  dialled. The other channel finishes sending what it holds before it
  closes. The `duplicates_held` and `duplicates_closed` counters report
  these races. A node that answers its peer's handshake before sending its
  own no longer closes the link while settling the crossed handshakes: that
  close was aimed at its own handshake's connection, and on BLE it took
  every channel at the address, the peer's link and the handshake's last
  message with it.

- A UDP transport bound to `[::]`, as OpenWrt ships it, now dials a peer
  address written as a numeric IPv4 `ip:port`. Before, the address was not
  dialed unless it was written in its IPv4-mapped form,
  `[::ffff:203.0.113.5]:2121`. That form still works, and is how `fipsctl`
  shows such a peer. This needs a dual-stack socket, the default on Linux
  and macOS; where the host makes `[::]` sockets IPv6-only
  (`net.ipv6.bindv6only=1` on Linux), bind an instance to an IPv4 address
  instead. A node that also has a UDP instance on an IPv4 address keeps
  dialing IPv4 peers from that one, unless the peer's address names the
  `[::]` instance as `udp/<instance>`, or the peer's mDNS advert arrived on
  an interface that only the `[::]` instance is bound to. With multipath on,
  such an advert from a peer already linked now adds a path on that
  instance; before, it was offered only to an instance on an IPv4 address.

- An Ethernet transport whose interface goes away while the daemon is
  binding it now waits for the interface and binds when it returns. Before,
  the transport failed to start and stayed down until the daemon was
  restarted. On OpenWrt 25.12 this could leave a router that runs the
  gateway without FIPS on its LAN Ethernet port after an upgrade from
  v0.5.x, so the restart that v0.6.0 asked for after that upgrade is no
  longer needed.

- A link made through NAT traversal is no longer lost when
  `transports.udp.interface` names an interface that does not reach the
  peer. The link came up, but the node then sent its frames by the named
  interface instead of the way the traversal had gone, and dropped the peer
  after about a minute. No link made through NAT traversal is held to the
  interface any more, including where the interface does reach the peer: its
  traffic leaves by whichever interface the routing table gives, as the
  traversal and the handshake always did. Nodes with named UDP instances
  (`transports.udp.<name>`) were not affected.

- When the process is out of file descriptors and a connection is waiting,
  the TCP and Tor transports, the IPv6 adapter's status socket and the
  `fips-gateway` control socket no longer take a CPU core and flood the log.
  Each logs one `accept failed` warning a second and accepts again once a
  descriptor is free, as the control and native API sockets already did.

- The TCP transport no longer loses an inbound slot when a peer's new
  connection takes the place of its last one. Before, a node could run out
  of its `max_inbound_connections` slots (256 by default) with few
  connections open, and then refused every new inbound TCP connection until
  it was restarted.

- A TCP, Tor or Nym connection that has just opened is no longer thrown away
  when the node is busy. Before, the node could close it unused and go on as
  if it were open, or log `no connection attempt found`, and the peer was
  reached only by a later attempt.

- A TCP connection that opens after the node has given up on it is no longer
  kept for good. It is closed after 30 s, or after
  `transports.tcp.connect_timeout_ms` if that is longer, the next time the
  node uses the transport. Before, it stayed until the daemon was stopped, and
  the node's next attempt at that address took it for a new connection
  although the peer had closed it long since, so that attempt was lost. A
  connection that the peer closes before the node has used it, as one does
  with no place left for another, is now logged at once, as
  `Transport connect failed` with
  `reason=connection closed before it was used: remote-closed`, and the
  retry starts from there. Before, the node waited for a handshake on it.

- The same now holds for a Tor or Nym connection. One that opens after the node
  has given up on it is closed after `transports.tor.connect_timeout_ms` or
  `transports.nym.connect_timeout_ms` (120 s and 300 s by default, never less
  than 30 s), the next time the node uses the transport. Before, it stayed until
  the daemon was stopped and stood in for the node's next attempt at that
  address. A connection the far end closes before the node has used it is logged
  at once as `Transport connect failed`.

- The Bluetooth transport no longer stops accepting inbound links after one
  failed accept, which lasted until the next restart. It logs the failure
  and accepts again.

- With several Bluetooth adapters, the one named in a peer's address
  (`hci1/AA:BB:CC:DD:EE:FF`) is now the one the peer is dialed from. Before,
  the node used any of its Bluetooth instances, and on Linux the kernel then
  picked the adapter. A node with one instance still uses it whatever
  adapter the address names. With several, an address that names an adapter
  none of them runs on, or one that failed to start, is no longer dialed.
  The address may also be written in either letter case: one in lower case
  missed the port number the peer advertised.

- A Bluetooth port number (PSM) outside `0x0080` to `0x00FF` that a peer
  advertises is now ignored, and the configured `transports.ble.psm` is
  dialed instead. Before, the node dialed whatever number it was given.

- A node with `transports.ble.accept_connections: false` no longer
  advertises over Bluetooth. Nothing listened there, so every neighbor that
  saw the advertisement dialed, was refused and tried again.

- A Bluetooth connection on which the peer takes fewer than 256 bytes at a
  time is now closed before anything is sent on it, since such a link cannot
  carry the messages the mesh relies on.

- An Ethernet transport on an interface whose MTU is above 65535, such as
  Linux loopback at 65536, now uses 65535 as the interface MTU. Before, the
  value wrapped, to 0 for loopback, and the transport refused every frame it
  was given to send.
  ([#230](https://github.com/jmcorgan/fips/pull/230),
  [@Levi0804](https://github.com/Levi0804))

- An Ethernet interface whose MTU is below 260 is now refused, with a log
  line naming the MTU it needs. Before, the transport came up, but links
  over it might not form, or form and carry no traffic. Raise the
  interface's MTU, and restart the daemon if it was too small when the
  daemon started.

- An inbound TCP or Tor connection now stays open for at least 64 s of
  silence. With `node.rate_limit.handshake_max_resends` below its default of
  5 it could be closed sooner, at 33 s with 0, while the peer still used it.

- On Linux, the Ethernet transport's reads of an interface's MAC address and
  MTU no longer have the kernel write through a shared reference, which is
  undefined behavior in Rust. No wrong value has been seen from it.
  ([#228](https://github.com/jmcorgan/fips/pull/228),
  [@Levi0804](https://github.com/Levi0804))

#### Routing and discovery

- A leaf-profile node no longer self-elects as tree root. A leaf holding the
  smallest node address elected itself, but its peers refuse a non-full node as
  a parent, so it formed an isolated second root and partitioned the mesh: a
  multi-hop session from the leaf to a non-adjacent full node then failed,
  because the far node could not route a handshake reply back into the leaf's
  separate coordinate tree. A leaf now attaches under its full upstream and
  holds that subtree's coordinate for its own routing; it never announces that
  coordinate, reaching peers via the ones carried on its session frames, and
  the upstream already advertises it in the upstream's bloom filter.
  `Node::with_identity` also derives the node profile, leaf-only flag and bloom
  state from the config as `Node::new` does, where it previously hardcoded the
  full profile and silently dropped a configured leaf or non-routing profile.
- A node whose parent goes away no longer takes a non-routing or leaf peer as
  its parent. Choosing a parent from an announce already left such peers out,
  since they do not forward transit, but the recovery after a parent was lost
  considered every peer, so a node could attach under a peer that would not
  carry its traffic and stay there until the topology changed. Recovery now
  leaves out the same peers, and a node with no other candidate makes itself
  root.

- Nodes that left the mesh no longer stay in its bloom filters for good when
  a tree child sends this node's own filter back. A peer does so when it has
  another parent and this node has not learned it, or when a node below it
  holds such a child. v0.6.0 refused the filter only if it held nearly all of
  what the child had been sent. One that held five sixths was passed on, and
  the entries in it went round and never disappeared. Where the check did
  refuse, it kept the child's older filter for as long as the returns went
  on. It also refused an honest child under which a large part of the mesh
  had just moved, and nodes there could then not be looked up. A node now
  stores every filter of a child, and decides only what it passes on. For
  10 s that is the child's last honest filter. After that it is nothing if
  another tree peer claims the child and what was below it, and otherwise
  the child's filter, with a pause of at most 16 s now and then in which the
  entries that only go round disappear. During a pause, nodes behind the
  child cannot be looked up from elsewhere. An honest filter ends all this
  at once. Nothing on the wire changes, and a node that set
  `node.bloom.child_echo_threshold` to 1.0 to avoid refusals can remove the
  setting.

  Some cases remain. Entries go on going round where a node that runs v0.6.0
  is part of the loop and keeps an old filter, where one trip round the loop
  takes more than 16 s, and where no updated node is on the loop. And at a
  node with a single child or a single node above it, a large region that
  has just moved under a child can look like a returned filter by chance, in
  one of 50 cases for a region of 1,000 nodes. Those nodes are then passed on
  only after 18 s, or up to about a minute, and in a mesh near the limit of
  about 2,000 nodes perhaps not until something changes there.

- A node no longer goes missing from what a peer tells the rest of the mesh
  after a short break in their link. When one end had dropped the link and
  the other had not noticed, setting it up again looked like an ordinary
  rekey, or like two crossed dials, to the end that kept it, which did not
  send its tree position and filter again. The link worked, but nodes beyond
  the peer could not look the node up: with a single peer until the tree
  changed or the node got another one, and with more peers usually for a few
  minutes. A node now sends the two again after every link rekey it began,
  and when it takes up a peer's new dial in place of the link it held. At
  the default settings that is about 1.3 KB on each link every two minutes,
  and up to twice that when they have to be resent. The `stale` count of the
  tree metrics now rises on a healthy mesh too.

- Looking up a peer's advert no longer holds up traffic. Each dial of a
  `via_nostr` peer whose advert was not cached waited up to 2 s for the
  relays on the node's event loop, once a peer at start and again at every
  retry, so with a relay down a few such peers could stop all traffic for
  seconds at a time. A dial now uses what is cached and the advert is
  fetched in the background. A new one is dialed within about a second of
  arriving, beside a dial still in flight to the peer's configured address,
  beside the link of a peer that has gone quiet, or by making its retry due
  at once. With `node.retry.max_retries: 0`, where no retry follows, it is
  dialed itself. A peer with no address until its advert is found is no
  longer warned about at its first dial, only when a retry still finds none,
  or at the first when retries are off.

- A Nostr relay that ends one of the node's subscriptions with a CLOSED
  message no longer goes unheard until the daemon restarts. The node logs a
  warning with the relay's reason and subscribes again on that relay alone,
  after 2 s, doubling to 60 s while the relay keeps closing it. A relay that
  goes on refusing repeats the warning about once a minute; remove it from
  `advert_relays` or `dm_relays`. A relay that refuses a subscription with
  only a NOTICE is still not noticed.

- A peer known only by its Nostr advert keeps its address while the node's
  relays are down. When the node cannot reach a peer it fetches the advert
  again, and it took an empty result as proof that the advert was gone, even
  when no relay had answered. It now drops the advert it holds only when at
  least one relay has finished its answer and none has the advert.

- When the node fetches an unreachable peer's Nostr advert again, an
  unusable event no longer hides an older one that is valid and newer than
  the advert the node holds. Before, the node kept dialing the old address.

- Two Nostr adverts the node publishes within one second no longer carry the
  same `created_at`. A relay could keep the older of the two, and peers then
  missed a new address until the next refresh, 30 minutes later by default.
  Each advert is now dated at least a second after the last, and at most
  five seconds ahead of the clock.

- On a node with one UDP instance per interface
  (`transports.udp.<name>.interface`), a new peer found by mDNS is now
  dialed from the instance bound to the interface its advert arrived on.
  Before, it could be dialed from an instance on another interface, and was
  then not reached unless it dialed first.

- LAN discovery skips an mDNS advert that names a protocol version other
  than 1, and reads the advert's key names in any letter case. Every release
  so far advertises version 1 with lowercase names.

#### Native datagram API

- An open native API flow no longer goes silent after one datagram that
  cannot be written to its program. A datagram too long for the flow's
  socket, possible with a low `node.native_api.pending_per_flow` and a
  transport with a jumbo MTU, is dropped by itself and the flow goes on. On
  any other write error the flow ends, and its port and its place under
  `node.native_api.max_flows` are free again. Before, the program received
  nothing more, with no error, and the flow held both until the program
  closed it. A flow whose program has shut down only its reading side now
  ends at the next datagram for it.

- On Linux, closing a native API flow with a received datagram still unread
  no longer loses what the program had just sent on it. In the other
  direction, a program whose daemon goes away now receives the datagrams
  already delivered before `recv` returns `EPIPE`; rebuild a program that
  links the Rust client to get that part. macOS and FreeBSD are unchanged.

#### Node lifecycle

- A program that embeds a node can stop it and start the same `Node` again,
  and the node receives traffic. Before, links came up after the second start,
  but the traffic peers sent over them was lost. A node with a fixed UDP port,
  as the default 2121 is, could also fail to start again, because the port was
  still in use, and the failed node could not be started once more: on Linux
  and macOS if a peer was linked over UDP at the stop, and on any Unix system
  if packets were still being sent when the stop returned. A stop now waits,
  for at most 1 s, until the port is free. On macOS with
  `FIPS_MACOS_ORDERED_SENDER` set the port can still be in use after it. A
  peer that was still linked at the stop can take up to about 35 s to carry
  traffic again. A program that owns the TUN must, as before, call
  `Node::enable_app_owned_tun` again before each start, or the node does not
  take the packets it sends. The daemon starts its node once and was not
  affected, nor was Windows.

#### Control tools

- `fipsctl` no longer panics when the program reading its output closes the
  pipe early, as `fipsctl show status | grep -m1 version` may, with or
  without `2>&1`. It finishes with the exit status the command itself
  earned. Before, it exited 101, which failed a script that sets `pipefail`
  after correct output, and `keygen` could report failure after writing its
  keys.

- The control-socket reference now says what `enforcement_active`,
  `effective_mode` and `default_decision` in `fipsctl acl show` mean. With
  only names in `peers.allow`, the first is `true` and the second
  `allowlist`, yet every peer is still admitted: `default_decision` is the
  field that says whether a peer named in neither file is refused. The mesh
  tutorial no longer gives absence from `peers.allow` alone as a reason for a
  refused handshake.

#### Logging

- With debug logging on, a flood of handshake datagrams from an
  unauthenticated sender no longer writes one line per datagram for a msg1
  over the rate limit, a malformed msg2, a msg2 that names no attempt or
  does not authenticate on a first dial, or a frame of unknown phase. These
  lines share one budget for the node, ten at once and then one a second,
  and each says how many were withheld before it (`suppressed`).

- On the Noise XX line, the budget for those handshake lines also covers a
  msg2 that reads under a key other than the one dialed, which any node that
  saw the msg1 can make, and a msg3 that is malformed, names no pending
  handshake or cannot be read.

- On the Noise XX line, the warning "rekey-msg2 initiator: learned static is
  not the established peer, keeping current session" is on that budget too,
  and says how many handshake lines were withheld before it (`suppressed`).
  Before, a node that saw a link rekey's msg1 could have one written for
  every datagram it sent, at the default log level.

- With debug logging on, a node no longer writes "No operational transport
  for address type" every second for a linked peer that lists an address of
  a transport the node does not run, such as a Tor address in its advert. A
  dial or a `fipsctl connect` to such an address still logs it.

- The debug lines "Malformed SessionSetup" and "Invalid handshake payload
  size in SessionSetup" now name the claimed source and the link peer the
  frame came over (`src`, `link_peer`), and "Ignoring MMP ReceiverReport
  claiming counters not yet sent" names the peer that sent the report
  (`from`).

- The guide to the handshake and rekey logs no longer says that the `epoch`
  field is always the same at both ends of a link. It differs on a working
  link when a handshake message was altered on the way, and the guide now
  says how to match the two nodes' lines then.

#### Linux packages

- A `.deb` upgrade in which a unit does not come up now prints that unit's
  last log lines with its status, so apt's output shows the reason, such as
  a setting the daemon refused. Before, the reason was only in the journal.
  The recovery is the same: fix the cause, then run
  `sudo dpkg --configure -a`.

#### Windows

- `install-service.ps1` now stops a running `fips` service before it changes
  anything, ends its process if it has not exited after 30 seconds, and
  starts it again once the new version is in place, so an upgrade needs no
  separate stop and start commands. Before, an upgrade could fail copying
  `fips.exe` because the old service was still running: the steps in the
  ZIP's `README.txt` did not wait for it to exit, and a v0.5.x service with
  a working TUN may never exit when stopped. A service that was stopped
  stays stopped. If the installer fails after stopping the service, it
  starts it again, unless the old process could not be ended. Close
  `fipstop`, and any `fips.exe` started by hand from the install folder,
  before running it.

#### Package builds

- The library's unit tests no longer fail in a container with its own
  network on a kernel that hides `net.core.rmem_max` there, which stopped
  the `fips` AUR package's build in its test step.

- The file modes in the systemd install tarball no longer depend on the
  builder's umask or on a setgid checkout directory, so builders with
  different ones get the same tarball from one commit. This applies where
  the tarball is made with GNU tar.

- `make deb` leaves the package owned by the user who ran it instead of
  root.

#### Examples

- The Nostr mixnet relay example blocks the direct TCP route to its peer
  when the peer is on port 443, as the shipped one is, so a working link
  shows that its traffic crossed the mixnet. Before, an earlier rule let
  that route through. Take the new `entrypoint.sh` and rebuild the image.

#### Documentation

- The file-descriptor guide describes the `accept failed` warnings, and no
  longer says that maintenance releases open no UDP socket per peer. This
  one does, so the guide's descriptor count per peer applies to it.

- The native API documents, the client's `recv` documentation and the echo
  example no longer size a receive buffer at `max_payload()`. That is what
  this node may send; a peer with a larger limit can send a longer datagram,
  which such a buffer cuts short with no error. If your program does this,
  read into 65535 bytes instead.

- The wire format, mesh operation and MTU documents no longer overstate what
  a lookup gives. A verified answer shows that the target signed its
  coordinates, not that it holds that place in the tree. The path MTU in it
  is measured from the target back to the requester, and is a first estimate
  for the other direction.

### Security

#### Links and transports

- On the Noise XX line, the back-off for an identity whose links end without
  an authenticated frame applies at msg3, since the identity is not known
  before it. During the back-off the identity's msg3s are dropped unanswered
  and its msg1s are still answered, and `silent_backoff` counts the refused
  msg3s. Handshakes on a link the node already holds are handled as before.
- The security reference and the mesh layer design no longer say, as in
  0.5.4, that the peer allowlist is consulted once msg1 is decrypted.
  With the XX handshake the initiator's identity arrives in msg3, so the
  node applies `peers.allow` and `peers.deny` to an inbound initiator only
  after it has rate-limited and processed msg1, given the link a session
  index, sent msg2 and read msg3, and before it promotes the link. A
  refused initiator is sent an encrypted Disconnect, and the msg1 rate
  limit bounds how many handshakes it can open, not the msg3s it sends on
  each.
- A forged msg2 that does not authenticate still costs a dialing node one
  Diffie-Hellman operation, as in 0.5.4, on a first dial and at each link
  rekey, because its encrypted static key fails to decrypt before the
  second. Because the XX msg1 carries no static key, a forger can also
  answer with a msg2 that authenticates under its own key. Reading one of
  those costs two operations, as a genuine msg2 does, and a rekey or a
  dial that names its peer refuses it because the key is not that peer's.
  The number of forged msg2s a node reads during one handshake is still
  not limited.
- The peer static key is verified on both FMP handshake paths, not only at
  rekey. Under Noise XX the static is learned during the handshake rather than
  pinned in advance, and neither path that learns one checked it against what
  we already knew, so an attacker able to observe and inject on path could
  substitute their own identity on a fresh dial and on an established link. On
  a fresh dial we recorded who we meant to reach and then overwrote it with
  whoever answered without comparing the two, so an attacker who raced the real
  peer to msg2 became the peer — promotion, the ACL check and the peer registry
  all ran on the answering identity — and the intended node was never reached.
  On an established link a rekey msg2 was matched to its peer only by the
  session index we had put in the cleartext msg1 header, so anyone who saw that
  header could answer with their own static and take the link over at cutover.
  Both are now compared before anything is committed, with the dial-time
  expectation held in a field that has no setter so the handshake cannot
  overwrite it. Anonymous dials still promote whoever answers, which is what
  shared-media discovery means.

#### Sessions and rekey

- A session rekey now checks that its SessionAck came from the session's peer
  before answering it. Under Noise XX the responder's static key arrives in
  msg2, and the rekey path wrote and sent msg3 and installed the new keys as
  pending without comparing that key to the peer the session was opened with,
  although the first-contact path did. Anyone on the path who saw the rekey
  msg1 could answer it under their own key, receive msg3, and have the
  initiator adopt that session at cutover. The key is now compared, x-only,
  before msg3 is written; a mismatch rolls the handshake back, keeps the rekey
  for the peer's own ack, and is counted as `rekey_key_mismatch`. The wire
  format is unchanged.
- A flood of session setups that are never completed no longer stops a node
  from opening sessions of its own. Such setups may hold at most half of the
  session table. Once they did, the node also refused its own new sessions,
  for an IPv6 packet or native API datagram to a new destination or for
  `fipsctl probe`, although the table had room. Its own sessions are now
  refused only when the table is full, at `node.limits.max_sessions`. A
  refused probe now reports `session not admitted (table full)`, and the
  session counter `half_open_full` counts only setups received from other
  nodes.

#### IPv6 adapter

- An ICMPv6 error from a mesh node now reaches the host only when it is
  about the host's own traffic with that node. Before, the adapter delivered
  every error, and the packaged mesh firewall let it through, so a node that
  knew or guessed the addresses and ports of a flow could make this host
  refuse a UDP flow or an opening TCP connection with another node, or lower
  the path MTU toward it. An error (types 1 to 4) is now dropped unless the
  packet it quotes went from this node to the error's sender, as is a packet
  cut off before it shows whether it is an error. Errors for LAN clients
  behind `fips-gateway` still arrive. Nothing on the wire changes.

#### Routing and discovery

- With Nostr rendezvous enabled, a relay in the node's list can no longer
  make the node hold every event it sends during a lookup of a peer's advert
  or inbox relay list, which could fill the node's memory. The node keeps
  only events that match what it asked for, and the newest four from each
  relay, and still waits for the other relays' answers. A relay that fails
  its part of a lookup is now logged at warn, as
  `Nostr relay failed a fetch`, in place of the Nostr library's error line.

#### Examples

- The firewall rules of the Nostr relay, Nostr mixnet relay and Kubernetes
  examples now admit replies by connection state. Before, they went by
  source port alone, so an IPv4 host that sent from the FIPS port, or in the
  two relay examples from TCP port 443, reached listeners the rules are
  there to block. The Kubernetes example was affected only with
  `FIPS_ISOLATE=true`. If you run a container made from one of these, take
  the new `entrypoint.sh` and rebuild the image. The relay examples' READMEs
  now also say which outbound connections the relay can still make: TCP to
  port 443 on any host, or to any port in the mixnet example's default mode,
  and UDP to port 2121.

## [0.6.0] - 2026-12-22

### Added

#### Multipath

- Multipath: a link can now hold several paths to a peer, across transports
  and addresses of one anonymity class, and move between them with no new
  handshake and one Noise session throughout. Each node proves each path with
  an authenticated probe and its answer, watches every path, and sends on one
  active path, leaving a failed one at once and changing to a better one only
  past a margin and a dwell. A link may mix local and Internet paths: one that
  came up on a local medium (BLE, the LAN) may gain a path to the peer's
  Internet address and move onto it, so a peering that began on the LAN can
  become visible to parties on that Internet path. Either end setting
  `node.path.mix_kinds: false` keeps a link to its first path's kind. The
  anonymity-class rule still holds: a link gains no path over Tor or Nym from
  a clear transport, or the other way round. This implements the FIPS
  multipath version 1 draft at its switchover level (Sections 4, 5, 7 and 8
  and Appendix A, with every `PathAck` field filled as Section 6.5 requires)
  but for one rule: the path that carried the link when it went silent is
  probed every second for 30 s before the gaps between its probes double,
  where Section 5.6 has every path that has stopped answering double its gaps
  from 1 s up to 30 s. Holding a probe's verdict while the peer's session
  datagrams still arrive on its path is within the probe timeout the draft
  leaves to the node. Taking a path's MTU from a smaller size the path has
  proven it carries is not yet described in the draft (Section 5.11), and
  whether FRC-1201's path-MTU rules (Section 3.6) admit it is still open.
  Aggregation is not implemented. The path messages are three new link message
  types, `0x52` to `0x54`, inside the existing encrypted link. A peer without
  multipath discards them, and the pair behaves as before. `node.path.*` sets
  the behavior, each transport's `role` (`never`, `backup`, `normal`,
  `preferred`) ranks its paths, and UDP's and TCP's `kind` (`local`,
  `internet`) overrides the kind the peer's address implies, which a VPN on
  RFC 1918 space needs. `fipsctl path show`, `pin` and `unpin` (control
  commands `path_show`, `path_pin` and `path_unpin`) show a link's paths and
  pin it to a transport or to one path, `show_peers` lists each peer's
  `paths`, and fipstop shows them. See
  `docs/design/fips-multi-path-switchover.md`. (reported in
  [#143](https://github.com/jmcorgan/fips/issues/143))

- A dial to a peer that times out after the peer came up on another link
  leaves its address as a path candidate, as does a dial that loses that race
  or whose msg1 is answered on the peer's established link rather than on the
  pair it came from (as for a peer that restarted without saying goodbye),
  since a discovery feed that reports only changes never offers that address
  again. A dial a transport neighbor's key claim started is left out. Nothing
  on the wire changes. ([#200](https://github.com/jmcorgan/fips/pull/200),
  [@Origami74](https://github.com/Origami74))

- Path probes and acks do not wait in a full transport send queue. BLE, TCP,
  Tor and Nym connections queue frames for a writer and refuse a frame once
  the queue is full (16 frames on BLE, 64 on TCP and through the Tor and Nym
  proxy), so each such connection has a second queue of 8 frames for path
  messages, which its writer sends first, and a probe is not refused behind
  the node's own traffic and counted as unanswered. That queue is bounded, so
  a connection that has stopped draining still refuses its probes and its path
  still fails over.

- A working path under bulk load is not declared failing as the load starts.
  The probe timeout also covers three times the largest round trip in the
  path's recent window, that term capped at 3 s, and a probe is not judged
  missed while the peer's session datagrams have arrived on its path since it
  was sent, up to the same 3 s. On an idle link a failure in the node's own
  direction is found in about a second, and under load within the 3 s cap.
  Nothing on the wire changes.

- A standby path whose round trip is several times the 400 ms floor of the
  probe timeout, such as one across a link delayed 2 s each way, now learns
  its round trip from answers that come back after their probes have timed
  out, so its probe timeout rises to match and, when the active path fails, it
  usually comes back in about 4 s where it could take about 9 s. A path keeps
  its last 32 timed-out probes rather than 4, and gives up one sent more than
  10 s before its answer, so one stale answer cannot set a timeout of minutes.
  The peer's `ACTIVE` flag turning off no longer asks for an early probe on a
  path that is still being discovered: with a peer whose flag kept changing,
  those probes spent the path's eight discovery probes before its first answer
  could arrive, and the path was given up again and again. Nothing on the wire
  changes.

- Load on the active path does not move the link to a path that is slower at
  its best. A path's score comes from its least round trip over about the last
  6.4 s, and each path also keeps its least round trip over the last 60 s: a
  change on score away from the active path waits while the active path is the
  faster of the two over that minute, unless the other path also beats the
  active path's score at its best by the switch margin. A move to a path
  faster at its best is not held, nor is one made because the active path
  failed, for a pin, for the transports' roles or for the FilterAnnounce frame
  size.

- A path across a hop narrower than its link MTU does not show Live while
  every large frame on it is lost. Discovery probes step down from the link
  MTU to three quarters of it, half of it and the smallest size, and the first
  size answered is the size the path is proven to carry. A Live path proven
  below its link MTU searches upward again, to recover a size that ordinary
  loss stepped it down from. The peer's path MTU is the smaller of the link
  MTU and the proven size, and follows the active path's proven size up or
  down; sessions through the peer are lowered to it when it falls. The path
  MTU folded into forwarded and originated datagrams and into lookup
  responses, and whether a path carries the 1,071-byte FilterAnnounce frame,
  use the same value. On TCP, Tor, Nym and BLE, where an oversized probe would
  close the connection, nothing searches upward and the link MTU is kept.

- The path that was carrying the link when it went silent is probed every
  second for 30 s after it went silent, and only then do the gaps between its
  probes double; other silent paths keep the doubling. In a test a path silent
  for 20 s is Live again 400 ms after the outage ends. On TCP, Tor, Nym and
  BLE these probes go at the size the path has proven, so none of them can
  close the connection by its size. This departs from the multipath draft,
  which has every path that has stopped answering keep the doubling.

- A link moved off a failed path returns to it once it is Live again and has
  scored better than the path the link moved to, by any amount, for the switch
  dwell; every other change on score still needs the switch margin. In a test
  a 2 s outage of a loaded fast path returns the link from a BLE-rate standby
  2.24 s after the outage ends.

- A link prefers a cable to Wi-Fi, and Wi-Fi to BLE, among the paths whose
  scores are within the switch margin of the best. A cable and Wi-Fi on one
  LAN score within the margin of each other, so on score alone the link would
  stay on whichever path it was made on unless the cable's transport had
  `role: preferred`. The Ethernet transport now reads its interface's medium
  each time it binds the interface: on Linux from
  `/sys/class/net/<interface>`, and on macOS from the interface's media word,
  a read that has not yet been run on a Mac. A bridge, a VLAN, a veth, a
  tunnel, the loopback interface and anything else those facts do not settle
  stays unknown, as do UDP, TCP, Tor and Nym paths, which may leave by any
  interface; there the score decides as before, and `role: preferred` still
  puts a cable first. The medium ranks after a pin, the transports' role
  tiers, the FilterAnnounce fit and `role: preferred`, a move to a faster
  medium waits for the switch dwell, and a path outside the margin of the best
  never keeps the link for its medium. Under sustained load either move waits
  until the load has lasted 60 s, so the link changes path at most twice a
  minute.

#### Interface binding and presence

- `transports.udp.interface` binds a UDP instance, and the per-peer connected
  sockets under it, to one interface, so two instances bound to two interfaces
  are two distinct routes to a peer reachable over both. Linux binds both
  directions (`SO_BINDTODEVICE`); macOS binds egress only (`IP_BOUND_IF`), so
  inbound on a wildcard `bind_addr` still arrives from any interface there,
  and naming an interface elsewhere is an error at start. An instance whose
  interface is missing at start comes up without a socket, as an Ethernet
  transport does, and the node is Degraded until it binds: it binds when the
  interface appears, drops its socket when the interface goes away or is
  recreated under the same name, and binds again when it returns. A node whose
  only transport it is still starts. The name is checked when the config is
  loaded: an empty name, one over 15 bytes, or one holding `/`, whitespace or
  a control character is refused, for UDP as for Ethernet (an empty name would
  otherwise bind a Linux socket to no interface).
  ([@Origami74](https://github.com/Origami74))

- Dynamic interface binding for the Ethernet transport. An interface-bound
  transport is now a long-lived object that is *sometimes bound*: the
  interface it names need not exist when the daemon starts, may appear minutes
  later, and may vanish and return mid-operation. `start_async` returns `Ok`
  with the transport **absent** rather than failing, and a per-transport
  binder task binds when the interface appears, unbinds when it goes away, and
  rebinds when it returns. Start-time absence and runtime detach are one code
  path. Detection is event-driven where the kernel offers a source (netlink
  `RTNLGRP_LINK` on Linux, `PF_ROUTE` on macOS and FreeBSD), with a 1 s
  `getifaddrs` poll underneath as a backstop. Presence means `IFF_UP` (the
  interface exists and is administratively up), and deliberately not
  `IFF_RUNNING`. Binding needs no carrier and a socket outlives a carrier
  flap, so a bridge with nothing plugged into it (`br-lan` on a wifi-only
  router) is bound and healthy rather than permanently `Degraded`, and starts
  carrying traffic the moment a port comes up. Whether an interface has
  carrier is reported separately as `interface.carrier` in `show_transports`,
  and is not used to gate binding. This closes the OpenWrt boot race (procd
  starts `fips` before wifi has created `fips-mesh0` / `fips-ap0`; both
  transports were skipped for the life of the process while the 802.11s peer
  link formed anyway, so the node looked healthy and reached nothing), the
  intermittent-adapter case, and the mid-operation `wifi reload` that
  destroyed and recreated an interface under a live socket.
  ([#147](https://github.com/jmcorgan/fips/pull/147),
  [@Origami74](https://github.com/Origami74); reported in
  [#125](https://github.com/jmcorgan/fips/issues/125))

- `transports.ethernet.*.optional` (bool, default `false`). Naming an
  interface in configuration is a statement that you expect it, so the default
  is to complain: while a required interface is missing the node reports
  `Degraded` and logs the edge, at a severity that follows how long the
  absence lasts (see below). `optional: true` makes absence silent (`info` on
  the edge, no health impact) for hardware that is legitimately not always
  there. It describes the interface's *presence*, not the transport's
  importance (an optional interface that is present is used exactly as hard as
  any other), and no value of it makes a missing interface fatal at startup.

- The absence edge is not itself an error, and there is exactly one deadline
  after it. An interface missing when the daemon starts logs at `info` (that
  is the boot race the mechanism exists to absorb, not a fault), and a runtime
  detach at `warn`, because a link coming and going is ordinary weather for a
  mesh daemon. Ten seconds is the whole grace: past it, absence is no longer a
  race against a radio or a container, so a **required** interface still
  missing is reported once at `error`. Start-time absence and a runtime detach
  share that one deadline rather than getting one each. An `optional`
  interface never reaches `error`. Node health does not wait for any of it,
  publishing `Degraded` on the first edge either way.

- Rebinds that keep succeeding into a socket that dies moments later are
  damped: consecutive bindings shorter than ten seconds back off on the 1 s →
  30 s curve, and past three of them the binder stops announcing each bind as
  a recovery until one lasts. Without the damping, a persistently broken
  socket behind a healthy interface would produce a log pair and a
  `Degraded`→`Running` health flap every second.

- A bind failure that is **not** absence (no `CAP_NET_RAW`, no readable
  `/dev/bpf*`, a buffer the kernel refused) fails that transport's start, as
  it always has, rather than being waited out. It is a fault, not a state, and
  will not resolve on its own; only a missing interface is retried at start.
  The transport is not started again: the node runs `Degraded` on its other
  transports, and the daemon exits only when no transport came up. A
  non-absence failure during a later rebind still backs off, since the node is
  serving by then.

- The binder cannot outlive its transport, and a teardown that races a bind
  cannot leave a live receive loop on a socket nothing owns. A shared stop flag
  is raised before teardown and checked by the binder after it stores a
  binding, so whichever order the two interleave exactly one of them cleans up;
  `EthernetTransport` gained a `Drop` that raises the flag, aborts the binder
  and releases the socket, for handles dropped without `stop_async`.

- Presence edges are published with `try_send` and retried on the next tick
  rather than awaited. Awaiting a bounded channel could park the binder
  mid-publish (a health channel able to deadlock the machine whose health it
  carries), freezing the interface in whatever state it held.

- `TransportHandle::is_bound()` joins `is_operational()`: the latter means the
  transport was *started*, which for an interface-bound transport does not
  imply a live socket. `Node::transport_mtu` filters on the former, so an
  interface that has never existed does not clamp the whole node's IPv6 MTU to
  a number derived from absent hardware.

- The link-event watcher distinguishes a genuine receive error from
  `WouldBlock`. `try_io` clears readiness only on the latter, so a persistent
  error (`ENOBUFS` after a burst of link events overflows the socket buffer)
  would spin a core with nothing logged; errors are counted, logged once,
  backed off, and after five the source is abandoned for the presence poll.

- Presence probes are coalesced to at most ten a second. Linux netlink is
  filtered to `RTNLGRP_LINK`, but `PF_ROUTE` has no group filter, so the macOS
  source delivers every routing message on the host (route churn, ARP, DHCP
  renewals, a VPN going up and down), and each would otherwise drive a full
  `getifaddrs` walk.

- Interface presence state ignores lock poisoning. Treating a poisoned lock as
  a failure meant reading "no socket, tasks dead", which is the destructive
  direction: a transport reporting itself present while every send fails, or a
  binder tearing down and rebinding every second while teardown silently
  declined to abort anything.

- `fipsctl show transports` reports interface presence per transport under a new
  `interface` block: `name`, `presence` (`absent` / `binding` / `present`),
  `carrier`, `policy` (`required` / `optional`), `since_secs`, `binds` and
  `failed_attempts`. The original boot-race bug was expensive precisely because
  nothing an operator could see said the node was deaf.

- `fipstop`'s transports view carries the same interface presence. The State
  column shows an interface-bound transport's presence rather than its
  lifecycle state (`up` is true from the moment the transport starts and stays
  true while its interface is missing, which is precisely the wrong answer in
  the one case someone is scanning that column for), and an optional interface
  is marked by "(optional)" after the instance name, with an absent required
  interface red and an absent optional one yellow: the same split the daemon
  makes between staying `Full` and reporting `Degraded`. The instance name and
  the thing a transport is bound to are now separate columns, so netdev names
  line up down the list instead of trailing ragged inside a packed label. The
  detail pane gains an Interface block: netdev, presence and how long it has
  been held, carrier, what the absence policy means rather than which key sets
  it, bind count (flagged once it has rebound) and failed binds when there are
  any. The table fits an 80-column terminal (the OpenWrt serial console and
  the xterm and tmux default), dropping the byte counters below 100 columns
  and stacking the detail pane below 110, rather than shrinking every column
  until none of them can be read.

#### Network change detection

- Transport-medium change detection, controlled by the new `node.netmon.*`
  block (on by default). For each peer whose transport address is a numeric IP
  endpoint, the node asks the kernel which local address it would use to reach
  *that peer* (a `connect(2)` on a UDP socket, which resolves the route and
  sends nothing) and reports a change once some peer held across two
  consecutive samples is reached from a different local address, or has
  stopped being reachable at all. Asking the question per peer rather than
  about the host is what keeps it quiet: a container bridge, a VPN, a `veth`
  pair or a tunnel appearing is not the route to any peer and cannot move the
  fingerprint, while a peer on the same LAN (reached by its subnet route, not
  the default route) is covered, as is a more specific route moving under a
  single peer. Peers joining and leaving are ignored on their own, being
  ordinary node behavior rather than a statement about the medium, except that
  a peer seen for the first time is checked against its own `connect()`-ed
  socket, and reported if that socket is pinned to a source the routing table
  would no longer choose, so a medium change in the window between a peer
  authenticating and the next sample is not adopted silently while that peer
  sits stranded on the old path. A peer addressed by MAC, by `.onion` or Nym
  recipient, by a scoped IPv6 literal, or by a hostname it has not yet been
  heard from on, has no route to ask about and contributes nothing; a node
  with no peers detects nothing, having nothing bound to the old path to
  repair. The peer table is read through the node's existing lock-free entity
  snapshot, so the detector stays a detached task holding no node state. A
  handover is not atomic (the route goes, briefly there is none, the new one
  arrives), so a short debounce coalesces the burst into one event and a
  fingerprint that settles back where it started reports nothing. Linux
  subscribes to `NETLINK_ROUTE` multicast (the groups `ip monitor` uses) and
  macOS and FreeBSD to a `PF_ROUTE` socket, both reacting to the kernel event
  in milliseconds; every other platform samples on a timer at
  `node.netmon.poll_interval_secs`, which also runs underneath the kernel
  sources as a backstop, since a netlink socket drops messages under memory
  pressure and the subscription can be refused in a restricted sandbox. A
  backend only decides *when to look* (the fingerprint comparison, the
  debounce and the settled-back suppression are shared), so the remaining
  backends (`NotifyIpInterfaceChange` on Windows, an embedder push on iOS)
  land behind the same seam without touching the reaction. Android takes the
  netlink source, and falls back to the timer where policy refuses the group
  bind. What the node does with the signal is the connected-socket rebind
  described under Transports in Fixed. Bluetooth is not covered: an adapter's
  state is not an IP attachment and is invisible to this detector. **Upgrade
  note: this couples a new key to one that has already shipped.** A handover
  is ridden out for up to eight settling rounds of `node.netmon.debounce_ms`
  before a change is reported, and if that worst case reaches
  `node.link_dead_timeout_secs` the reaper tears the peering down before the
  change is ever acted on, so the node refuses to start rather than run in
  that shape. At the shipped defaults the margin is wide (8 × 250ms = 2s
  against 30s). A `node.link_dead_timeout_secs` below 30 now runs at 30, with
  a warning (see Identity and config under Changed), so the check is reached
  only when eight rounds of `node.netmon.debounce_ms` reach the timeout, which
  at the 30 s floor takes a `debounce_ms` of 3750 or more. Such a node is
  refused at startup, naming a `node.netmon.*` key. Lower `debounce_ms` so
  eight rounds stay under the timeout, raise the timeout, or set
  `node.netmon.enabled: false`. A `node.link_dead_timeout_secs` of 0 runs at
  30 like any other value below it.
  ([#148](https://github.com/jmcorgan/fips/pull/148),
  [@fr34aky](https://github.com/fr34aky); reported in
  [#145](https://github.com/jmcorgan/fips/issues/145))

- `Node::netmon_trigger()` and `NetmonTrigger::poke()`, an embedder push into
  the medium-change detector
  ([#146](https://github.com/jmcorgan/fips/issues/146);
  [#164](https://github.com/jmcorgan/fips/pull/164),
  [@fr34aky](https://github.com/fr34aky)). The detector's channel was private
  end to end, so an embedder whose platform announces a network change had
  nowhere to put it. That is Android's position: the netlink group bind is
  refused to an app there, which leaves detection on the poll timer, while the
  app's `ConnectivityManager` callback knows the moment the default network
  moved. `poke()` is a bare wake-up with no payload: the detector still
  samples, and the fingerprint comparison, the debounce, the settled-back
  suppression and the minimum spacing between reports apply to a pushed
  wake-up exactly as they do to a kernel event, so a spurious callback costs
  two samples at the default debounce rather than a socket rebind. It is
  synchronous and callable from any thread, before or after `start()`; a poke
  that lands while the detector is sampling is held rather than lost, and a
  burst in that window coalesces into the one held wake-up (a burst that finds
  the detector waiting costs two: the one that woke it and the one held). A
  platform callback is not ordered against the routing table it reports on, so
  a pushed wake-up whose sample shows nothing moved looks once more after
  `node.netmon.debounce_ms` instead of leaving the change to the timer;
  wake-ups from the kernel and the timer are unchanged. The push is selected
  beside the platform's own source and the timer backstop, never instead of
  them. The platform wiring (`registerNetworkCallback`, or `NWPathMonitor` on
  iOS) stays with the embedder, since the crate has no JNI layer.

#### Transports

- A CoreBluetooth backend for the BLE transport, so macOS can peer over BLE
  with Linux, Android and other Macs. So far only Mac ↔ Android has been
  verified on hardware; Mac ↔ Linux and Mac ↔ Mac are untested. It reuses the
  radio-bridge machinery the Android backend introduced, now platform-neutral
  in `ble/io_radio.rs` (the `io_android` names remain as aliases, so the
  embedder API is unchanged): `MacRadio` drives CoreBluetooth from a private
  dispatch queue and installs a fresh bridge each time Bluetooth comes up, so
  toggling Bluetooth needs no restart, and nothing claims the main thread's
  run loop. macOS assigns the listener PSM and cannot advertise it, so a Mac
  serves its PSM over GATT (Apple's L2CAP PSM characteristic, specified in
  `ble/psm.rs`) and reads a peer's there when its advert carried none, the
  path Mac ↔ Mac needs. Linux and Android cannot dial a Mac; the Mac's own
  dial forms the link, so the Mac needs `auto_connect: true` to peer with
  either. The `fips` binary embeds an `Info.plist` with a Bluetooth usage
  description, which CoreBluetooth requires; the daemon needs Bluetooth
  permission. Configured `hci0/AA:…` peers are not dialable from a Mac, only
  scan-discovered ones, because CoreBluetooth hides link addresses; a BLE peer
  address naming any adapter but `ble0` is a config error there. macOS never
  grants Bluetooth to a root launchd daemon (CoreBluetooth answers
  `Unauthorized` whatever the privacy settings say), so the package also
  installs a per-user LaunchAgent, `com.fips.ble-agent`, that runs
  `fips-ble-agent --ble-agent` (a hard link to `fips`, so the two processes
  are told apart in Activity Monitor) in the login session and lends the radio
  to the daemon over `/var/run/fips/ble-agent.sock` (group `fips`). The agent
  uses that path, or the one `--ble-agent-socket` names, and no fallback, and
  serves it only if the socket's peer is root. One agent lends the radio at a
  time: the daemon refuses a second while one is connected, and the refused
  agent backs off. An agent whose radio goes down hangs up, and says hello
  again when it is back. Each channel's outbound bytes are credit-limited, so
  a peer that stops taking bytes stalls only its own channel, not the agent.
  The daemon uses CoreBluetooth directly when it is allowed to (run from a
  terminal), and falls back to waiting for the agent when it is refused. BLE
  works while someone in the `fips` group is logged in; each user's agent logs
  to `~/Library/Logs/fips/ble-agent.log`, rolled like the daemon's log. macOS
  has one radio, so more than one `ble` instance is a config error there.
  ([#178](https://github.com/jmcorgan/fips/pull/178),
  [@Origami74](https://github.com/Origami74))

#### Routing and discovery

- A `publish reached no relay` debug line, with the event's kind, its short
  id and the number of relays asked, when a Nostr advert, inbox relay list or
  traversal signal publish was accepted by the client but taken by none of
  the relays. Such a publish is otherwise treated as sent, as before.

- A `nostr event refused: signature does not verify` debug line, with the
  event's `kind`, the key it `claimed`, its short `event` id and the `total`
  refused so far, for each peer Nostr advert or inbox relay list whose id or
  signature does not verify, and a `nostr events refused for a signature
  that does not verify` warning, with the count as `forged`, each time the
  count reaches a power of two.

#### IPv6 adapter

- The IPv6 adapter answers for its own status on a socket beside the control
  socket, named from the control socket's file name with `-ipv6tun` before
  its extension (`control-ipv6tun.sock` beside `control.sock`; on Windows the
  control port plus 2, 21212 by default), bound only while
  `node.control.enabled` is true. It answers `show_status` with `tun_state`,
  `tun_name`, `effective_ipv6_mtu` and `host_drops` (packets toward the host
  dropped because the host stopped reading) and `show_listening_sockets`, and
  bounds a request at 4 KB as it reads it, as the control socket does. The
  daemon logs one more line at start, `IPv6 adapter status socket listening`.

#### Native datagram API

- `show_routing` reports `pending_native_destinations` and
  `pending_native_datagrams`: the native API datagrams held for destinations
  whose session is not yet up, and how many destinations hold any, beside
  `pending_tun_destinations` and `pending_tun_packets`. The queue is bounded
  per destination and by the number of destinations, and nothing previously
  showed a client filling it toward that cap. These count outbound datagrams,
  unlike `show_native_flows`' per-flow queued count, which covers inbound
  ones.

- `node.native_api.grants` names who may use ports 256 to 1023, the feed of
  routable keys and the learn request: each entry is one `uid` or `gid` with
  its `ports`, `keys` and `learn`. The IPv6 adapter's grant of port 256 is
  built in, so no list drops it. Entries are checked at startup on every
  platform: one principal per entry, something granted, ports from 256 to
  1023, one grantee per port, and no user grant of port 256 while
  `tun.enabled` is true. An app-owned TUN on a node that grants port 256 to a
  user fails `start()` with a configuration error. The native socket reads no
  caller credentials yet, so it still refuses ports 0 to 1023 to every client
  and an entry grants nothing over it.

#### Control tools

- `show_peers` gives each peer's `their_session_index` beside
  `our_session_index`: the peer's index for the current session, the one this
  node sends to it under, in the same eight hex digits and absent, like
  `our_session_index`, while no session is held. Each end of a link lists the
  other's own index as the peer's, so two nodes' listings show whether their
  two ends hold the same session.

- `show_metrics` (`fipsctl stats metrics`) serves five more counter
  families. `dataplane` counts the encrypted frames dropped on the receive
  path before they are authenticated, which nothing counted before:
  `unknown_index`, a frame naming a session index this node has not
  allocated, as the peer of a diverged link produces when it keeps sealing
  for a session this node retired; `orphaned_index`, an index left pointing
  at a removed peer; and `decrypt_queue_full`, a frame dropped because its
  decrypt worker's queue was full, which only a rate-limited warning
  reported. `handshake`, `session`, `mmp` (`decode_error`, `unknown_peer`)
  and `transport` (`inbound_cap_exceeded`, `payload_len_mismatch`) serve
  the handshake, FSP session, MMP report and node-level transport reject
  counters, which were kept but served by no query; they are as of the
  last tick, where the other families are read live. In `handshake`, the
  msg1 refusals that were all counted as `bad_state` now have counters of
  their own: `max_peers`, `rekey_pending`, `rekey_tiebreak`,
  `answered_before` and `off_link`, so `bad_state` keeps only the
  remaining causes.

- `show_status` reports `published_at_ms`: the Unix time, in milliseconds, at
  which the node's main loop last published the state that the control
  socket's read-only queries answer from. Those queries are served off the
  main loop and keep answering if it stalls, so a stalled node used to look
  like a running one whose counters had stopped moving. The value advances
  about once a second while the loop runs, so a `published_at_ms` more than a
  few seconds behind the clock means the loop has stalled or the node is
  shutting down: it also stops advancing once a shutdown's drain ends, until
  the process exits. `fipsctl show status` prints it with the rest of the
  reply.

#### Node lifecycle

- The daemon can own and roll its log file, for supervisors that cannot rotate
  its output. `node.log_file`, or the `--log-file` flag that overrides it,
  sends the log to a file instead of stdout. The file is rolled by size at
  `node.log_max_size_mb` (default 10) and keeps `node.log_max_files` rolled
  files (default 4, at most 100) as `<name>.1` to `<name>.N`; the live file
  keeps its name, so `tail -F` follows it. Unset, logging stays on stdout,
  which journald and syslog already rotate.
  ([#177](https://github.com/jmcorgan/fips/pull/177),
  [@Origami74](https://github.com/Origami74))

#### Packaging

- An RPM package for Fedora and RHEL (`packaging/rpm/`, `make -C packaging
  rpm`), built from the same binaries the `.deb` and the systemd tarball carry
  and attached to each release beside them. The package is named `fips-mesh`,
  not `fips`: Fedora's namespace already has a `fips`, an unrelated OpenGL
  FITS image viewer at 3.4.0, which owns `/usr/bin/fips`, so a `fips` at 0.6.0
  is an older release of that one to every RPM tool, and an ordinary `dnf
  upgrade` replaces a running mesh node with an image viewer. The spec
  declares `Conflicts: fips`, since both ship `/usr/bin/fips`. `make rpm`
  compiles nothing on the host: it builds in the pinned image by way of
  `build-deb-container.sh`, which has already run the glibc floor and Depends
  checks, and packages what that produced; `rpmbuild` itself runs in
  `FIPS_RPM_BUILD_IMAGE` (AlmaLinux 9, pinned by digest), which supplies the
  `systemd-rpm-macros` a build host may lack and writes packages every newer
  rpm can read. `make rpm-host` remains for iteration, as `deb-host` does.
  `testing/check-rpm-floor.sh` reads the glibc requirement rpm derived out of
  the finished package (the table `dnf` enforces at install time) and fails a
  build above the declared floor. Erase keeps `/etc/fips`: rpm has no purge,
  so the code that removes a node's identity keys on a dpkg purge would run on
  an ordinary erase, including the one a distribution upgrade performs.
  ([#165](https://github.com/jmcorgan/fips/pull/165) and
  [#168](https://github.com/jmcorgan/fips/pull/168),
  [@glima](https://github.com/glima))

- A pfSense package (`packaging/pfsense/`, `gmake pfsense`). pfSense is
  FreeBSD underneath, but the FreeBSD package fails there in three silent
  ways: pfSense runs only `/usr/local/etc/rc.d/*.sh` at boot and re-runs them
  on WAN IP changes, so the suffixless rc script never starts; `unbound.conf`
  is generated from `config.xml` with no `conf.d`, so the DNS drop-in is never
  read; and, on a firewall where the default-on "Allow IPv6" has been turned
  off, the responder's `::1` default is unreachable when unbound is then
  generated with `do-ip6: no`, so it binds `127.0.0.1` for robustness. The
  package ships `fips.sh`, wires the `fips.` zone into the DNS Resolver
  through `config.xml`, and binds the responder on `127.0.0.1`. It links
  statically by default, since pfSense runs a FreeBSD base that cannot be
  obtained to link against; aarch64 is refused, where static binaries fault at
  `posix_spawn`. Mechanics shared with the FreeBSD builder live in
  `packaging/common/pkg-lib.sh`, which both source; the FreeBSD package is
  byte-identical before and after. The pfSense package is built and checked in
  its own CI job, then installed in the same VM and run through the boot
  script's start, re-entrant start, a forced `newsyslog` rotation, restart,
  stop and `pkg delete` (`testing/pfsense-install-smoke.sh`, also the first
  thing to run on a real box), and attached to each release next to the
  FreeBSD package, after being run on pfSense Plus 26.03.1 and 26.07 with mesh
  traffic between them. CI produces both Intel packages from that one FreeBSD
  15.1 build: the CE 2.8.1 (`FreeBSD:15:amd64`) package, and the CE 2.9 / Plus
  26.x (`FreeBSD:16:amd64`) package as the same static binaries relabeled,
  which is the direction FreeBSD's binary compatibility supports and has been
  run on pfSense Plus 26.03.1 and 26.07. ARM stays build-it-yourself because
  rustup ships no toolchain for it. See `packaging/pfsense/README.md`.
  ([#153](https://github.com/jmcorgan/fips/pull/153),
  [#159](https://github.com/jmcorgan/fips/pull/159),
  [#160](https://github.com/jmcorgan/fips/pull/160),
  [#161](https://github.com/jmcorgan/fips/pull/161) and
  [#162](https://github.com/jmcorgan/fips/pull/162),
  [@fr34aky](https://github.com/fr34aky);
  [#157](https://github.com/jmcorgan/fips/issues/157))

- Release files are signed. From this release on, its release candidates
  included, every file attached to a GitHub release, the
  `checksums-<platform>.txt` files, the source tarball and its new
  `checksums-source.txt` included, has a detached OpenPGP signature beside
  it, named `<file>.asc`, made with the FIPS release signing key. A good
  signature shows the file is unchanged since the project signed it; the
  signed checksums file ties it to its release.
  [`docs/how-to/verify-downloads.md`](docs/how-to/verify-downloads.md) says
  how to check a download. The `fips` AUR package has `makepkg` refuse a
  source tarball the release key did not sign. Releases before this one stay
  unsigned, as do the OpenWrt packages' Blossom copies and NIP-94 events and
  the `fips-git` AUR package.

- The release signing key is published: fingerprint
  `323C 23DB 0C9D 46DE 5DB8 3B89 5A91 C2E6 B7F7 914C`, user ID
  `The FIPS Project <fips@fips.network>`, in
  `packaging/signing/fips-release-key.asc` and on keys.openpgp.org and
  keyserver.ubuntu.com. v0.6.0, its release candidates included, is the first
  release signed with it; `docs/how-to/verify-downloads.md` shows how to verify
  a download.

- The NixOS module takes its configuration and identity from the NixOS
  configuration. `services.fips.settings` renders `/etc/fips/fips.yaml`,
  merged over the module's defaults for the TUN, the DNS responder, the UDP
  and TCP transports and peers, so only overrides need setting, and a rebuild
  that changes it restarts `fips` and `fips-gateway`. Left unset, the default,
  `fips.yaml` is seeded once from `services.fips.configFile` and is the
  operator's to edit, as before; setting both is an evaluation error.
  `services.fips.persistentIdentity` turns on `node.identity.persistent`, so
  the node keeps one key in `/etc/fips/fips.key` across restarts and
  rebuilds; without `settings` it changes only a freshly seeded `fips.yaml`,
  never one already there. `services.fips.identityKeyFile` names a runtime
  secret path (sops-nix, agenix) holding the node's `nsec` as
  `fipsctl keygen` writes it, and implies persistence. The module installs
  it as `/etc/fips/fips.key`, `0600 root:root`, at every start, so a rotated
  secret takes effect; a key it replaces is kept beside it as
  `fips.key.replaced-<time>`, with a warning in the journal. A missing secret
  fails the start, and so, without `settings`, does a `fips.yaml` that does
  not set `persistent: true`. `node.identity.nsec` in `settings` is an
  evaluation error.
  ([#226](https://github.com/jmcorgan/fips/pull/226),
  [@jurraca](https://github.com/jurraca))

- `services.fips.firewall.enable`, off by default, has the NixOS module load
  the packaged `fips.nft` baseline as `fips-firewall.service`. It polices only
  the `fips0` mesh interface: inbound traffic there is refused except
  established and related traffic, ICMPv6 echo requests and the operator's
  own rules, and outbound is unrestricted.
  `services.fips.firewall.extraRules` adds nftables rule lines to the inbound
  chain (`/etc/fips/fips.d/extra.nft`), and
  `services.fips.firewall.extraForwardRules` to the forward chain that sees
  `fips-gateway` port forwards (`/etc/fips/fips.d/forward/extra.nft`). A
  rebuild that changes them, or the package, reloads the ruleset in place,
  with no moment without it. The NixOS host firewall still applies: open a
  port in both, or set `networking.firewall.trustedInterfaces = [ "fips0" ]`.
  With `networking.nftables.enable`, the baseline loads after
  `nftables.service` and follows its restarts and reloads, whose ruleset
  flush would otherwise remove it.
  ([#226](https://github.com/jmcorgan/fips/pull/226),
  [@jurraca](https://github.com/jurraca))

#### Library surface and internals

- `fips-core`, the `no_std` protocol core, is published on crates.io beside
  `fips-mesh`, at the same version, and `fips-mesh` requires exactly that
  version of it. Its first version is 0.6.0. Versions 0.4.65 and below under
  that name were published from a separate code base, and 0.6.0 is not
  semver-compatible with them, so a `fips-core = "0.4"` requirement never
  selects it. Its `ring` feature seals and opens transport messages with
  `ring` instead of RustCrypto's ChaCha20-Poly1305; `fips-mesh` turns it on,
  and a bare-metal build leaves it off. Add it with no other features:
  `test-hooks` and `slow-tests` exist for the project's own tests and carry no
  stability promise.

- `TransportError::InterfaceUnavailable { interface }`. A missing interface and
  a typo'd interface name were previously the same flat
  `StartFailed(String)`; nothing downstream could branch on absence.

#### Documentation

- A tutorial on keeping peers while a node moves between networks
  (`docs/tutorials/roam-between-networks.md`), and how-tos for binding
  transports to interfaces (`docs/how-to/bind-transports-to-interfaces.md`),
  configuring multipath (`docs/how-to/configure-multipath.md`) and diagnosing
  path switching (`docs/how-to/diagnose-path-switching.md`).

- An upgrade guide for operators moving a node from v0.5.x
  (`docs/how-to/upgrade-a-node-to-v0.6.md`), and a migration guide for
  embedders of the library (`docs/how-to/migrate-an-embedder-to-v0.6.md`).

- A metrics reference for `show_metrics` (`docs/reference/metrics.md`), a
  package reference giving, for each package format, how it upgrades, its
  install and remove commands and its installed paths
  (`docs/reference/packages.md`), and the multipath design
  (`docs/design/fips-multi-path-switchover.md`) with the path messages in
  the wire formats reference. The configuration, CLI, control socket,
  native API and security references and the Bluetooth and reachability
  how-tos cover the features of this release, and the `--log-file` flag is
  in the `fips` CLI reference.

### Changed

#### Library surface and internals

- **Source-breaking for consumers of the library crate**: code written against
  v0.5.3's library API needs changes to build against v0.6.0, and some of it
  behaves differently. The embedder migration guide,
  [docs/how-to/migrate-an-embedder-to-v0.6.md](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/migrate-an-embedder-to-v0.6.md),
  covers the library changes in v0.6.0, starting with the moved import paths,
  with what to do for each. The changed signatures and fields of the gateway,
  BLE pool and bloom items, shared with v0.5.4, are listed in the 0.5.4
  section below; in v0.6.0, `BloomState` is
  `fips_core::proto::bloom::BloomState`, outside fips-core's semver promise.

- **Changed for consumers of the library crate**: the daemon builds its
  node with `Node::with_identity` from the identity it resolved, rather than
  writing the key into the config for `Node::new` to read back.
  `Node::new(config)` now runs as a new identity on every start, since the
  config holds no key, and `Node::with_identity` reads every setting from
  the config: before, it built a node that was never leaf-only, whatever
  `node.leaf_only` said, and ignored the lookup backoff and forward interval
  settings. `fipsctl show status` and the control socket's `show_status`
  now report `persistent` as configured; before, every daemon reported
  `persistent: true`, ephemeral ones included.

- **Source-breaking for consumers of the library crate**: public enums
  gained variants, and none is `#[non_exhaustive]`, so a `match` on one
  without a wildcard arm stops building: `fips::ConfigError`
  (`RemovedNsec`, `EphemeralKeyPresent`, `NotRootOwned`, `Writable`),
  `fips::NodeError` (`IdentityHeld`, `SendUnavailable`),
  `fips::TransportError` (`InterfaceUnavailable`, `Unreachable`),
  `fips::nostr::OverlayTransportKind` (`Unknown`), the native API's
  `DropReason` and `DropCause` (`PeerShare`),
  `fips::ipv6tun::tun::TunError` on Windows (`ShutDown`),
  `fips_core::identity::IdentityError` (`NonCanonicalNpub`) and
  `fips_core::proto::link::LinkMessageType` (`PathProbe`, `PathAck`,
  `PathClose`). Add an arm for each new variant, or a wildcard arm.

- **Source-breaking for consumers of the library crate**:
  `fips::ipv6tun::tun::TunError::Ipv6Disabled` carries the reason as a
  `String`; match it as `Ipv6Disabled(_)`.

- **Source-breaking for consumers of the library crate**:
  `fips::SessionFlags` no longer has the `request_ack` and `bidirectional`
  fields, or `with_ack()` and `bidirectional()`. FRC-1501 reserves the
  SessionSetup flags byte with no named bits, and nothing used them. The type
  now carries the byte as it arrived.

- **Source-breaking for consumers of the library crate**:
  `fips::utils::onlink::OnLinkPrefixes::read_system()` is now the free
  function `fips::utils::onlink::read_system()`. The prefix set moved to
  `fips-core`, where nothing may read the system, and is
  `fips_core::utils::onlink::OnLinkPrefixes`, with `read_suspect` beside it
  and no re-export at the old path; the read stays in `fips`, and Rust
  allows no inherent method on another crate's type. The read, its result
  and its log lines are unchanged.

- **Source-breaking for consumers of the library crate**: the Nostr
  rendezvous handle's advert methods change. `fips::nostr::NostrRendezvous`
  loses `update_local_advert`, `learn_public_udp_addr` and
  `maintain_advert_cache`: the engine keeps its advert cache, learns its
  public UDP address and prunes the cache itself. It gains `set_transports`,
  which hands the engine the node's advertisable transports without
  waiting, and `assemble_advert`, which waits until the advert is assembled
  from them. `cached_endpoints` is now `async`, as is
  `RendezvousDriver::cached_addresses`; `RendezvousDriver` gains
  `publish_initial_advert`, and its `refresh_overlay_advert` takes
  `&mut self`. `AdvertTransportSnapshot` derives `Debug`, `Clone`,
  `PartialEq` and `Eq`.

- **Source-breaking for consumers of the library crate**: the Nostr
  rendezvous handle's traversal methods change. `record_traversal_failure`
  is `async`, takes no time, and returns a `fips::nostr::FailureReply`: the
  decision and the Unix time in milliseconds it was computed at, from which
  the caller measures the cooldown. `note_version_mismatch` replaces
  `record_protocol_mismatch`: it takes the datagram's transport, address
  and versions, and logs the protocol-mismatch warning itself, with the
  receive loop's target, text and fields. `set_capacity` replaces
  `set_outbound_admission`; the node calls it when its capacity changes.
  `record_traversal_success`, which nothing called, is removed: the engine
  records a traversal's success itself when it adopts the socket.

- **Source-breaking for consumers of the library crate**: `fips::HostClock`
  and `fips::HostInstant`, the host's monotonic clock and its instant, are
  public, and the library takes a `HostInstant` where it took Unix
  milliseconds. `fips::CoordCache` is `CoordCache<OsEntropy, HostInstant>`
  and its methods take a `HostInstant`; `fips_core::cache::CacheEntry` is
  generic over the instant. `Node::pending_lookups_iter` yields entries
  whose `initiated_ms` and `last_sent_ms` fields are renamed `initiated`
  and `last_sent` and hold a `HostInstant`. `fips::native::registry::Registry`
  (`connect`, `deliver`, `accept` and `expire`), its `FlowView::at`, and
  `fips::native::link`'s `serve` and `deliver` take or hold a
  `HostInstant`. The core crate's lookup state (`Lookup` and the lookup
  free functions, `LookupBackoff`, `LookupForwardRateLimiter`), its
  routing-error and per-address rate limiters (`Router`,
  `RoutingErrorRateLimiter`, `PerAddrRateLimiter`) and its PathBroken
  quorum (`LinkQuorum`), reached through `fips::fips_core`, are generic
  over the instant they measure time in. Every changed item is in
  [docs/how-to/migrate-an-embedder-to-v0.6.md](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/migrate-an-embedder-to-v0.6.md).

- `fips::ipv6tun::tun::TunTx`, which `Node::tun_tx()` returns, is now a
  struct rather than an alias of `std::sync::mpsc::Sender<Vec<u8>>`, because
  the queue toward the host is now bounded. `send` and `clone` keep their
  signatures, and `send` still fails only when the reader has gone; a packet
  that finds the queue full is dropped and counted, and `send` returns `Ok`.
  `dropped()` reads the count. Code that names the type as an `mpsc::Sender`
  must name `TunTx` instead. `TunDevice::create_writer` takes the TCP MSS
  ceiling as a shared `fips::ipv6tun::tun::MssCeiling` (an `Arc<AtomicU16>`)
  where it took a `u16`, the path MTU map as an
  `Arc<std::sync::RwLock<HashMap<Ipv6Address, u16>>>` keyed by
  `fips_core::identity::Ipv6Address` where it took a `PathMtuLookup`, and the
  queue's capacity as a third argument.

- The source tree is now a Cargo workspace: `fips-mesh` is in `crates/fips`
  and `fips-core` in `crates/fips-core`, under a virtual top-level
  `Cargo.toml`. Building and testing from the top of a checkout work as
  before, and the binaries still land in `target/`. A path dependency on a
  local checkout now names the checkout's `crates/fips` directory, as in
  `fips = { package = "fips-mesh", path = "../fips/crates/fips" }`, and
  `cargo install --path` takes `crates/fips` rather than the top level.
  Installed packages are unchanged.

- Transport address clones share immutable bytes instead of allocating a copy.
  Socket addresses are formatted on the stack so construction still needs only
  one allocation, including scoped IPv6 addresses.
  ([#173](https://github.com/jmcorgan/fips/pull/173),
  [@mmalmi](https://github.com/mmalmi))

#### Identity and config

- **Breaking for configurations layered across several search-path files**:
  run without `--config`, `fips` now layers `tun.enabled`, `dns.enabled` and
  `node.identity.persistent` across the config files on its search path like
  every `node` key: the last file that sets one decides it, and a file that
  does not set it leaves it as an earlier file set it. A later file could not
  turn the TUN or a persistent identity off, and a later file that did not
  mention `dns.enabled` turned the DNS responder back on. Check the files on
  the search path before upgrading: a later `tun.enabled: false` now stops the
  TUN being created; an earlier `dns.enabled: false` now keeps the responder
  off unless a later file sets it true; and a later
  `node.identity.persistent: false` now starts the node with an ephemeral
  identity, or refuses to start when `fips.key` is beside the config (see
  below) or when nothing else in the files configures the node. Services
  started with `--config`, or on Windows with `FIPS_CONFIG` set, are not
  affected.

- **Breaking for nodes run with an ephemeral identity beside a key file**: a
  start with `node.identity.persistent` off now refuses to start when
  `fips.key` is beside the config, naming the key file and
  `node.identity.persistent`, and leaves the key where it is. Before, it
  moved the key aside to `fips.key.unused` with a warning and ran as a new
  identity, so a node that lost `node.identity.persistent: true` from its
  config, or was started on the wrong config, came up under a different
  npub, node address and mesh IPv6 address while its peers still named the
  old one. Set `node.identity.persistent: true` to use the key, or move the
  file away to run ephemeral. A persistent start still warns about a
  `fips.key.unused` an earlier release left, and names its npub.
  **Upgrade note for nodes upgrading from v0.5.1 or earlier**: those
  releases wrote `fips.key` on every ephemeral start, so a node that ran
  ephemeral on them has a stale key file of its own, and its first start on
  v0.6.0 is refused. Delete the stale `fips.key`, or set
  `node.identity.persistent: true` to run as the identity it holds.

- **Breaking for root nodes started without `--config`**: on Unix, `fips`
  or `fips-gateway` running as root without `--config` now reads only root's
  own system config, and never root's user config directory,
  `~/.fips.yaml` or `./fips.yaml` in the directory it was started from.
  Another account may be able to write those files, and a config there can
  set anything, the node identity included. It names each such file it
  finds, and does not read, in a warning that points at `--config`. It
  refuses to start when a config file at the system path is not owned by
  root, naming the file and its owner, or when root owns it but its group or
  every user can write it, naming the file and its mode; remove the write
  bit with `chmod 600` or `chmod 640`, or pass `--config`. A file named with
  `--config` is read as given, so the packaged services, which pass it, are
  not affected, and a start that is not root searches as before. To start a
  root node by hand from another file, pass `--config` with the file to use.

- A configuration value below a protocol floor now runs at the floor, with
  a warning at start naming the key, the configured value and the value
  used: `node.link_dead_timeout_secs` at least 30,
  `node.cache.coord_ttl_secs` at least 300, and under
  `node.rendezvous.nostr`, `signal_ttl_secs` at least 120,
  `attempt_timeout_secs` at least 10, `max_concurrent_incoming_offers` at
  least 16 and `max_concurrent_offers_per_npub` at least 4. Before, each
  was used as configured, and a `max_concurrent_offers_per_npub` of 0
  stopped the node starting. The start-up check that
  `node.rendezvous.nostr.replay_window_secs` exceeds the signal lifetime
  plus 60 s of clock-skew grace on each side now uses the lifetime the node
  runs with, so a configuration that passed it only because its
  `signal_ttl_secs` was below 120 is now refused: set `replay_window_secs`
  above 240.

- A handshake to a node this node is not configured to dial, at an address
  an mDNS advert gave, now resends its msg1 at most 5 times, six msg1 in
  all, whatever `node.rate_limit.handshake_max_resends` says, and a value
  above 5 logs a warning at start. Dials to configured peers keep the
  configured count. A link rekey attempt now ends within 30 s: above 30,
  every link rekey timer derived from
  `node.rate_limit.handshake_timeout_secs` runs at its 30 s value, except
  the hold kept for a peer's pending rekey, and a warning at start says so.
  Initial link handshakes and session handshakes still use the configured
  timeout. Before, a node configured with more resends or a longer timeout
  went past the limits the protocol sets for both.

#### Multipath

- Multipath is on by default (`node.path.enabled: true`). A node with two
  paths to a peer that also has it keeps both and moves between them. Set
  `node.path.enabled: false` to keep every link on one path. Such a node
  discards path messages unanswered, and its peers treat it as a node without
  multipath.

- `connect` to a live peer that has shown it implements multipath no longer
  dials: the address is held as a path candidate, and the response carries
  `refreshed: false` and `detail: "peer live, address held as a path
  candidate"`, or `"peer live, not dialled"` when it is already a path. For a
  peer not known to implement multipath the reply is unchanged, and the held
  address starts capability probing, so small probes now reach that peer on
  the link's path where nothing did before: the first at once, then at most
  twelve in the first hour of probing and six in each hour after, while the
  address is held.

- With multipath on, a link that holds a path other than its original no
  longer follows a change of the peer's source address. The new address becomes
  a candidate and the link's paths keep working, so the link can stay on the
  old address until that path fails or the new one proves better. A link
  holding only its original path still follows the peer to a new source address
  within that path's own transport on any frame but a path message, whether or
  not the peer has multipath.

- A frame that fails to authenticate now counts only against the path it
  arrived on, and only if that is the link's original path or a path the peer
  has acked. One from any other transport or address counts toward nothing, on
  a link of one path as well, so a stranger who has seen a session index cannot
  run the count up. Past the limit a path is marked Dead while another path can
  carry the link, and a link's last path is warned about and kept. A frame
  that does authenticate under a link's session but arrives on a transport
  other than the link's, such as a second UDP instance or BLE adapter, used to
  be dropped as naming an unknown session index. With multipath off as well,
  it is now delivered and counted in the link's statistics, but does not move
  the link to that transport or address.

#### Interface binding and presence

- `Degraded` is now a level rather than a latch. The supervisor's reason set
  was monotonic, which was correct while no child could recover; with recovery
  it would have meant "something broke at some point since boot" rather than
  "something is broken now". Interface absence is tracked in its own reversible
  set and node health is recomputed on every transition **in both directions**,
  so plugging the WAN back in clears `Degraded` without a restart. A transport
  whose interface is absent still counts as up, so a single-interface node that
  boots before its wifi degrades rather than exiting on "no transports".

- The Ethernet receive loop backs off and exits on a dead socket instead of
  spinning on `Err` with a `warn!` per iteration, and the ad-hoc ENXIO
  socket-reopen in the beacon sender is gone. Both hand recovery to the
  presence machine: one mechanism for every cause rather than one hack per
  symptom. Beacons pause while an interface is absent.

- Two Ethernet transports that name the same interface are refused when the
  config is loaded, whatever their `ethertype`, where v0.5.x accepted the
  config. The error names both transports and the interface. Give each
  interface one transport.

#### Peer and link state

- Runtime peer updates (`update_peers`) and `fipsctl connect` no longer dial a
  new address for a peer whose link is live, matching discovery. Such a dial
  did not move the link: it re-keyed it, or left the peer holding a session the
  dialer never adopted, which blocked the dialer's own rekeys until that
  session was retired. A peer quiet for longer than
  `node.heartbeat_interval_secs` is still dialed on the new address, so
  failover is unchanged. `fipsctl connect` to a live peer succeeds with
  `refreshed: false` and a new `detail: "peer live, not dialled"` field.

#### Sessions and rekey

- Each link's rekeys are now decided by the link's rekey machine, which holds
  its sessions: it starts this node's rekeys, resends their msg1, answers the
  peer's, completes on its msg2, cuts over, ends the drain and retires a
  pending session the peer never adopted. The timings and acceptance rules a
  peer sees stay as they were, with these differences. A rekey msg1 or msg2
  the transport fails to send now counts as lost, as one the network drops
  would: the rekey starts or stays in flight and its msg1 goes again at the
  next resend, and the node that answered keeps the session its msg2 armed, so
  the peer's resend of the msg1 draws the same msg2. Before, a msg1 that
  failed to send started no rekey, a resend that failed was not counted, and a
  msg2 that failed to send stored no session.
  `handshake_resend_interval_ms` and `handshake_resend_backoff` no longer
  shape the msg1's resends, nor the inbound idle deadline of TCP and Tor
  connections, which allows for them. A frame that names
  the index of a pending session and does not authenticate under it is no
  longer tried under the current and previous sessions. On links,
  `node.rekey.after_secs` below 45 seconds (the 15 seconds of jitter plus the
  30-second link age at which a peer answers a rekey) is taken as 45, with a
  warning; the thresholds are read when the link comes up. The profiling
  feature's tick steps `resend_pending_rekeys` and `check_rekey` are one step,
  `poll_link_rekeys`. Decryption-failure lines report `trial` as `run-index`
  when the frame named the pending session's index, `not-run-other-index` when
  it named another, and `not-run-no-pending`; a late or duplicate rekey msg2
  logs "Rekey msg2 for no attempt in flight, dropping". No message format
  changes.

- A link rekey that has had no answer is now given up 30 seconds after its
  first msg1, the handshake timeout that ends every other handshake
  attempt, instead of one tick after its last resend: at the default
  settings the fifth resend, 31 seconds after the first copy, is no longer
  sent, since an answer to it could arrive only within a tick of the rekey
  being given up. The msg1 is resent at 1, 3, 7 and 15 seconds (as many of
  those as `node.rate_limit.handshake_max_resends` allows); with fewer
  resends configured the rekey is given up one tick after the last, and
  with a shorter `node.rate_limit.handshake_timeout_secs` at that timeout.
  The next rekey no longer starts in the tick that gave the last one up: it
  waits one tick, doubled for each rekey given up in a row (at most 120
  seconds at the defaults), plus up to 15 seconds at random, so a peer that
  never answers no longer draws a new rekey every 32 seconds. A link whose
  peer has gone silent is kept while this node's rekey is in flight, even
  when the transport refuses every copy of its msg1, and removed at the
  first link-dead check after the rekey is given up. No message format
  changes.

- A link now recognizes a copy of a rekey msg1 by the msg1's ephemeral key,
  which its encryption binds, rather than by its bytes, so a copy whose
  unauthenticated sender index was rewritten is refused as answered before
  instead of arming a pending session. It also remembers every msg1 it
  refused (one that met its pending session, lost a simultaneous rekey,
  arrived on another path, or asked to replace a young link), so a peer that
  resends a msg1 this node refused is refused again; the peer's rekey ends at
  its deadline and its next one, with a fresh msg1, is answered, unless this
  node still holds a rekey it answered that the peer has not moved to. It
  then refuses that one too, until the peer moves or the 120 s hold ends, as
  0.5.4 did. A peer that has dropped its side of the link and dials again on
  it can then be refused until this node's link-dead timeout, and traffic
  between the two is lost meanwhile. One replayed msg1 the node has no record
  of can bring either on. The node keeps a closed link's memory under the
  peer's identity and startup epoch, for up to twice as many links as
  `node.limits.max_peers` (256 when that is 0), and hands it to the next link
  with that peer at that epoch, so a msg1 captured before a peering was torn
  down and formed again no longer arms a pending session on the new link. A
  peer's first msg1 that meets a link promoted from a replayed msg1 less than a
  second earlier is refused, and its resend about three seconds later replaces
  that link. This node's own link rekeys, a message-triggered one included, now
  wait until the link is one tick past 30 seconds old and one tick past 30
  seconds since its last cutover, so none reaches a 0.5.0 to 0.5.2 peer inside
  the 30 seconds in which it takes a msg1 for a fresh dial. No message format
  changes.

- A link rekey's initiator now sends a heartbeat under the new session at
  its cutover, and again 1 and 3 seconds later until it hears the peer
  under that session, and the responder sends one heartbeat back when it
  adopts the new session. Before, nothing was sent at either step, so on an
  idle link a responder adopted the new session only on the next
  heartbeat, up to 10 seconds later, and the initiator heard the peer only
  on the old session meanwhile. A peer sees at most four more heartbeats
  per rekey. The initiator's new session now also takes the inverse of the
  key-epoch bit last seen on the peer's frames, including frames a decrypt
  worker opened, instead of the inverse of its own bit. When the two ends'
  bits had fallen out of step (after a peer restart or a cross-connection
  swap), the new session's frames carried the bit the peer already sealed
  under, so a 0.5.0 to 0.5.2 peer, which tries its pending session only on
  a frame whose bit differs from its own, never adopted it, and the link
  split until one end removed it. No message format changes.

- After a link rekey, the previous session is now kept until 10 seconds
  after the peer is first heard under the new one, and at most 120 seconds
  after the cutover, instead of exactly 10 seconds after the cutover, and
  frames the peer still sends under it count for link liveness. Before, a
  peer that had not yet moved to the new session had its frames dropped 10
  seconds after the cutover and was removed at the link-dead timeout, 30
  seconds after the cutover, while it was still sending. Answering the
  peer's rekey no longer ends a drain still in progress; the cutover that
  adopts the answer retires it first, so a link holds at most three
  sessions at once. No message format changes.

- When a node resolves a cross-connection by moving the peer onto its own
  dial's session, its link rekey state now starts again on that session:
  a rekey of its own still in flight is abandoned, a pending session it
  answered and the previous session it was still draining are dropped,
  and their session indices are freed at once, and the new session is
  handed to the decrypt workers. Before, all of them were left in place,
  holding their indices until they ended by their own timers, and the new
  session was decrypted only on the node's own path. The moved session
  keeps the replaced session's key-epoch bit and start, the link's age,
  the key-epoch bit last seen from the peer and the record of the msg1s
  the link answered or refused, as before. No message format changes.

- The anti-replay window of every link and session is 8192 frames wide, up
  from 2048, and each window takes 768 bytes more memory. Under load a link whose
  frames arrive on two of the receiver's UDP sockets is reordered by the
  receiver's own queues: a path probe on the idle socket is read ahead of
  the bulk stream queued on the other, moved the window, and the queued
  frames were refused as replays. The new width covers a full default
  receive buffer of the smallest frames plus the sender's encrypt queue. A
  node configured with a larger `recv_buf_size` can still queue more than
  the window covers. The width is the receiver's own choice, so nothing
  changes on the wire, and a peer that keeps 2048 interoperates unchanged.

#### Routing and discovery

- **Breaking for Nostr traversal configured on one side only**: under
  `node.rendezvous.nostr.policy` `configured_only`, the default, and under
  `disabled`, a node now answers an inbound traversal offer only from a
  configured peer that uses Nostr traversal (`via_nostr: true`, or a `udp`
  address of `nat`). An offer from any other npub is dropped before it
  takes an admission slot, is answered or is punched, with a warning at
  most once a minute naming the sender and the number held back. Before, a
  node answered a traversal offer from any npub under every policy, sending
  its addresses and running the hole punch for a stranger. Nostr traversal
  now needs both nodes to configure each other, or the answering node to
  set `policy: open`, which answers every offer as before. Peers added or
  removed at run time take effect without a restart. The configuration
  reference, the open discovery tutorial, the Nostr how-to and the Nostr
  discovery design say so.

- A FilterAnnounce to a newly connected peer is held until that peer sends its
  first authenticated frame. A peer that completes a handshake and then sends
  nothing no longer draws a filter, or its resends, on every connection; other
  peers get theirs about one round trip later than before.

- The two Nostr advert warnings about a wildcard-bound transport left out of
  the advert (`advert: udp public=true bound to wildcard but STUN observation
  failed …` and `advert: tcp advertise_on_nostr=true bound to wildcard …`)
  are logged each time the advert is assembled, which is when the node's
  transports change or a learned public address ages out, instead of every
  second while the condition holds.

- Nostr relay connections are closed when the Nostr engine shuts down,
  rather than left for the relays to time out.

- A Nostr relay subscription retried after a failed subscribe no longer
  opens a second subscription on a relay that took the first attempt, so
  that relay no longer delivers each matching event twice.

#### IPv6 adapter and TUN

- A TCP flow over `fips0` moves about 1.9 times what it did before this
  change, and about 1.2 times what it moved on v0.5.3, measured with one flow
  between two nodes on one host. Each frame a node receives does less work: the link
  and session rekey state no longer derives the peer's address with a hash
  on every frame, a frame under the current keys is delivered without
  building the full set of rekey actions, decrypts into a buffer the node
  keeps rather than a new one, copies no key material, and takes the
  process-wide epoch lock only when it draws a new epoch, and the session it
  arrives on is updated where it is stored. The IPv6 adapter reuses the
  address of the peer it last delivered from, rebuilds a received packet in
  the buffer it is handed, and looks a datagram's session up once on
  receive and once on send. Nothing on the wire changes.

- **Breaking for programs that read the control socket directly**: the
  daemon's control socket no longer answers `tun_state`, `tun_name` and
  `effective_ipv6_mtu` in `show_status`, nor the `show_listening_sockets`
  command; the IPv6 adapter's status socket answers them (see Added).
  `fipsctl` and `fipstop` output is unchanged. A program that reads the
  control socket directly must ask the adapter's socket for them. Against
  this daemon, a `fipsctl` from before this release omits `tun_state`,
  `tun_name` and `effective_ipv6_mtu` from `show status`, and an older
  `fipstop` shows them as `-` and hides the listening panel.
  `fips::control::queries::show_status` returns the node's keys only. Where
  a transport's MTU is below 110 bytes, too small for any IPv6 packet,
  `effective_ipv6_mtu` now reads 33 rather than the transport MTU less 77.

- `fipsctl` and `fipstop` also read the IPv6 adapter's status socket beside
  the control socket they are given, for `show_status`'s TUN fields when the
  daemon does not give them and for the listening panel; their output is
  unchanged, and against a daemon that has no adapter socket they show what
  the daemon gives.

- The TUN boundary's TCP MSS clamp now tracks the node's egress MTU at runtime
  instead of freezing it at startup. `transport_mtu()` is the minimum across
  *bound* transports, so a transport that binds minutes after start can be the
  narrow one, but the TUN reader and writer were handed a `u16` computed once
  when they spawned, while every other consumer (`show_status`, the
  control-socket snapshot, the session-layer fragmentation check) read it
  live. A node could therefore report one effective IPv6 MTU and clamp to
  another. The ceiling is now shared with those threads and recomputed
  whenever the bound set changes, in both directions: a narrow interface
  appearing tightens it, and its departure releases it. Adopting a
  NAT-traversal transport, and dropping a bootstrap transport nothing uses any
  more, count as such changes, so the clamp agrees with the Packet Too Big
  threshold through hole punching as well. MSS is negotiated per connection,
  so a change applies to connections opened after it; existing ones are not
  disturbed.

- A datagram to the IPv6 port that arrives marked Congestion Experienced is
  counted in `congestion.ce_received` as it arrives, before the IPv6 adapter
  rebuilds its packet, so one whose payload is not a compressed IPv6 packet
  is now counted too; before, only a datagram whose packet was rebuilt was
  counted.

- On Windows the TUN adapter's address, IPv6 MTU and `fd00::/8` route are set
  through the IP Helper API instead of `netsh`, and a failure of any of them now
  fails TUN setup, so the node continues without a TUN as on the other
  platforms instead of reporting an active TUN that lacks its address, route or
  MTU. An address or route already present is recognized by its error code,
  whatever the system's language. Setup waits up to five seconds for a new
  adapter to appear in the IPv6 stack instead of a fixed half second, and a
  failed route removal at stop is logged instead of ignored.

- On macOS and FreeBSD the TUN interface is configured by direct kernel calls
  (interface ioctls, `sysctlbyname` and the routing socket) instead of by
  running `ifconfig`, `route` and `sysctl`, so whether a step failed is decided
  by the kernel's error code, and a failure names the step and carries the
  system's message. A `fd00::/8` route already present through the TUN
  interface itself is accepted on both platforms (macOS used to fail TUN setup
  on it); one already present through a different interface now fails TUN
  setup on both (FreeBSD used to accept it). The MTU is no longer set a second
  time after the `tun` crate has set it.

#### Control tools

- **Breaking for programs that write to the local sockets directly**: a
  request to the daemon's or gateway's control socket, the IPv6 adapter's
  status socket or the native API socket must be one JSON object with
  `command` and `params` each named once, and its `params`, when present and
  not `null`, a JSON object with no member named twice at any depth. A
  top-level array, `params` that are not an object, and a repeated
  `command`, `params` or `params` member are refused with
  `invalid request: ...`; before, an array was read as a request and a
  repeated member took its last value. The native API's `params` also
  refuse a member their command does not name. `fipsctl`, `fipstop` and the
  native client library already send only this form. Unknown top-level
  members are still ignored.

#### Logging

- Tracing targets of the TUN adapter, DNS responder and ICMPv6 code move from
  `fips::upper::*` to `fips::ipv6tun::*`, because the module they log from is
  now `ipv6tun` (for example `fips::upper::tun` becomes `fips::ipv6tun::tun`).
  The TCP MSS clamp's per-destination trace lines ("per_flow_max_mss: ...")
  are the exception: they log as `fips::ipv6tun::mss`, so a filter that named
  `fips::upper::tun` for them now needs `fips::ipv6tun::mss` as well as
  `fips::ipv6tun::tun`.
  The hosts-file loader and reloader log as `fips::hosts` rather than
  `fips::upper::hosts`, since the hosts file is now a top-level module. The
  ICMPv6 Packet Too Big debug lines ("Sending ICMP Packet Too Big", "Rate
  limiting ICMP Packet Too Big") log as `fips::ipv6tun::icmp` rather than
  `fips::node::handlers::session`, so a `fips::node=debug` filter no longer
  shows them. All logging from TUN and DNS start and stop (for example "TUN
  device active", "Shutting down TUN interface" and "DNS responder started",
  with their failure warnings), and the error logged when a TUN thread or the
  DNS responder panics ("Supervised child panicked; reporting its exit"), logs
  as `fips::ipv6tun::lifecycle` rather than `fips::node::lifecycle`, so a
  filter on `fips::node::lifecycle` or `fips::node` no longer selects it. An
  existing `RUST_LOG` filter naming an old target still parses and simply
  stops matching, so the symptom is missing log lines rather than an error.
  Update `RUST_LOG` filters, journal-watch recipes and any log-scraping alert
  accordingly.

- The debug lines for handshake msg1 and msg2 handling, link promotion,
  cross-connection resolution and the rekey responder now say where a message
  came from and which handshake it belongs to. They carry the transport and
  address the message arrived on (`transport_id`, `remote_addr`), the peer's
  established link (`link_tid`, `link_addr`) and whether the two are the same
  path (`same_path`), the msg1's sender index (`msg1_sidx`) and the first four
  bytes of its SHA-256 digest (`msg1_dg`), the session age the rekey
  classification compared (`age_s`), and the first four bytes of the
  resulting session's handshake hash (`epoch`). Both ends of a link derive the
  same digest and hash, so their logs can be joined on these fields, including
  after a simultaneous dial. "Connection promoted to active peer" also logs
  `direction`; the same-epoch duplicate resend logs the receiver index of the
  msg2 it resends (`stored_ridx`) and whether that answers the msg1 just
  received (`answers_it`); a rekey msg1 refused while a pending session is held
  logs the digest of the msg1 that armed it (`held_dg`) and how long it has
  been held (`pending_age_s`). Message texts and levels are unchanged.

- A peer that keeps sending msg1s the node has already answered or refused no
  longer draws one debug line per msg1. Each such outcome (a resend of the
  stored msg2 or of a held rekey msg2, a rekey msg1 refused while a pending
  session is held or already answered, a msg1 off the established link, one
  dropped by the restart and replacement interval, and one refused during the
  silent-session back-off) is logged three times per peer and session, then
  once as "Suppressing repeated handshake lines for this peer" with its
  `kind`, and after that only counted. "Suppressed repeated handshake lines"
  reports by kind how many lines were not logged, with the first repeated
  line after a session change and when the peer is removed, and for back-off
  refusals when a frame from the peer first authenticates. The line that
  starts a back-off refusal now carries the number of msg1s the previous
  refusal refused (`prior_refused`). Nothing sent, decided or counted in the
  handshake statistics changes.

- Decryption-failure lines now say which of the peer's sessions a failing
  frame named and what key state each end held. "Decryption failed" and
  "Worker FMP AEAD decryption failed" carry the frame's receiver index
  (`receiver_idx`), the transport and address it arrived on (`transport_id`,
  `remote_addr`), its K-bit and ours (`kbit_frame`, `kbit_ours`), the session
  slot its index names (`slot`), and the tags of the current, previous and
  pending sessions (`epoch`, `prev_epoch`, `pending_epoch`); the first also
  says whether the pending session was tried (`trial`); a run of failures on
  one peer logs at most twenty of either, until a frame from it authenticates.
  "Excessive decryption failures, peer kept" carries the same key state for
  the last failing index, with how long the pending session has been held
  (`pending_age_s`) and the time since the last cutover (`since_cutover_ms`).
  The rekey completion, both cutover lines and the rekey answer log the new
  session's tag (`epoch`) and this node's K-bit after the change
  (`kbit_ours`). "Removing peer: link dead timeout" says whether the silence
  was measured from the last received frame or from the session start
  (`basis`, `basis_age_ms`), the time since the last cutover, the K-bit, how
  many frames arrived on the previous session since then (`prev_slot_frames`),
  and the peer's link (`link_tid`, `link_addr`). "Unknown session index,
  dropping" is now logged at debug rather than trace, with the sender's
  address, under one node-wide budget of 10 lines and then one a second; each
  line reports how many were withheld before it (`suppressed`). Message texts
  are unchanged except the excessive-failures warning, which said "removing
  peer" before the peer was kept.

- "Unknown FMP version, dropping" and "FMP payload_len disagrees with frame
  length, dropping" now name the sender's address and the frame's first 8
  bytes (`remote_addr`, `head`), and "Unknown link message type" names the
  peer (`peer`). Each of the three is limited by its own node-wide budget of
  10 lines and then one a second, and reports how many lines were withheld
  before it (`suppressed`). "Accepted inbound TCP connection" says how many
  inbound connections its source holds, counting an IPv6 source by its /64
  (`open_from_source`), and how many the pool holds (`open_total`). A new
  debug line, "Closed TCP connection", gives each connection's lifetime, the
  frames received on it, whether this node wrote a msg2 on it, and why it
  ended (`lifetime_s`, `frames`, `msg2_sent`, `reason`). "Sent FilterAnnounce"
  and "Received FilterAnnounce" carry an 8-byte digest of the filter bits
  (`digest`); a received one also gives the peer's tree role (`tree_role`)
  and, from a tree peer, the share of the filter last sent to that peer that
  the new one contains (`overlap`). "Forwarding LookupRequest" names the
  sender, origin and recipients and says whether the request went back to
  its sender (`from`, `origin`, `to`, `to_sender`). A dedup eviction logs the
  evicted entry's age and whether a response had already gone back on it
  (`evicted_age_ms`, `evicted_forwarded`), and an unsolicited LookupResponse
  says whether its request was among the recently evicted ones
  (`evicted_recently`). `show_bloom` peer rows carry `tree_role` (`parent`,
  `child` or `none`). Message texts are unchanged.

#### Gateway

- **Breaking for programs that read the gateway control socket directly**:
  `show_mappings` no longer carries `node_addr`. The gateway knows a node
  only by its mesh address, which holds the first 15 bytes of the node
  address, so the field was those bytes with a zero last byte and did not
  match the daemon's value for the node in 255 of 256 cases. Use
  `mesh_addr`. fipstop's gateway view no longer shows a Node Addr line.

#### Package builds

- The FreeBSD and pfSense package builders and the RPM builder also take the
  binaries from cargo's target directory, honoring `CARGO_TARGET_DIR` and
  `build.target-dir`. Before, they copied from `target/` under the project
  root, so when the target directory was moved, a build packaged whatever
  binaries an older build had left there. `build-rpm.sh --bin-dir` still
  packages the binaries in the directory it names.

#### Linux packages

- The glibc floor is 2.34, one step below the 2.35 Ubuntu 22.04 sets. Both
  families ship the same binaries, so the project-wide floor is the lowest
  supported member of either, and that is RHEL 9 and its rebuilds.
  `packaging/build-floor.env` now records the RPM family alongside the Debian
  one, and records RHEL 8 as a deliberate exclusion: its glibc is 2.28, and
  reaching it means a second build image and a second floor. `FIPS_BUILD_IMAGE`
  is still the oldest Debian-family distribution, which is no longer the oldest
  distribution outright.

#### OpenWrt

- The OpenWrt package ships the `mesh0`/`mesh1` and `ap0`/`ap1` Ethernet
  transports **enabled** with `optional: true`, instead of commented out.
  `fips-mesh-setup` and `fips-ap-setup` no longer comment-toggle blocks in
  `fips.yaml`, and no longer tell the operator to restart the daemon after
  creating an interface: the daemon binds it on its own. `phy0-sta0` (`wwan`)
  is marked `optional: true` for the same reason: it only exists while a radio
  is in station mode. **Upgrade note: an edited `/etc/fips/fips.yaml` is
  preserved and does not gain the new key.** It is a package conffile, so on a
  router where `fips-mesh-setup` or `fips-ap-setup` had already uncommented a
  block, that block stays as it was, with no `optional` key, and `optional`
  defaults to false. Such a block is therefore `required`, so an absent
  `fips-mesh0` keeps the node `Degraded` and is reported once at `error` ten
  seconds in, where the same block in the shipped file is silent. The same
  holds for the `wwan` block, which every v0.5.x package shipped enabled. Add
  `optional: true` to the `wwan` block and to each block a setup script
  uncommented, to match what the package now ships.

- `fips-gateway` no longer gives the LAN the address `2001:2:f1b5::1/64`
  unless `gateway.global_prefix: true` is in `fips.yaml`. With upstream IPv6,
  LAN clients picked that unrouted address as the source for many global
  destinations and those connections failed. An upgrade without the key
  removes the address: from v0.5.3 the first start does, with one network
  reload, and waits 15 seconds so that odhcpd can advertise it as withdrawn;
  from v0.5.0 to v0.5.2 the old package's own stop does, during the upgrade,
  with no wait. A LAN client can keep an address in `2001:2:f1b5::/64` after
  that. One with a DHCPv6 lease keeps choosing it even when it hears the
  withdrawal: `dhcpcd`, the only client tried, kept it through a renewal the
  router refused, inferred to last until the lease ends, about 12 hours at
  OpenWrt's default lease time. On OpenWrt 23.05 and 22.03, one that formed
  the address itself and missed the withdrawal keeps it until its link drops.
  So that such a client's connections from the address fail at once, as they
  did before the upgrade, rather than hang, the first start after an upgrade
  from v0.5.x without the key adds two IPv6 routes for the prefix
  (`network.fips_old_prefix` and `network.fips_old_prefix_src`), whichever way
  the address went, and so does any later start that removes it. They are
  removed at the first start seven days later, when the key is set, and when
  the gateway is turned off, and can be deleted by hand once devices have
  renewed their addresses. The gateway still advertises an IPv6 default route
  with or without the key, because on an IPv4-only uplink that route is how
  LAN clients reach the gateway's pool; there, a LAN client's connection to a
  global IPv6 address fails at once with an unreachable error from the router.
  On an IPv4-only uplink, set the key if Android or Chrome clients use the
  gateway: they send AAAA queries only with a global-scope address.

- `fips-gateway` no longer writes a `dhcp` `route6` section for its address
  pool, which odhcpd never read, and removes the one an older package left.
  LAN clients reach the pool by the advertised default route, as before.

- The `fips-gateway` init script reads `gateway.enabled`,
  `gateway.global_prefix` and `gateway.pool` in `fips.yaml` the way the daemon
  does. A trailing comment, or a comment line inside the `gateway:` block, no
  longer stops the gateway from starting or breaks the pool's route. `True` and
  `TRUE` now turn a setting on, and `yes`, `on` or a quoted `"true"`, which the
  daemon refuses, leave it off.

- When the gateway serves an interface other than `lan`, the address
  `2001:2:f1b5::1/64` an older package left on `network.lan` is removed, so
  the same prefix is no longer on two interfaces.

- OpenWrt `.apk` packages are announced on Nostr relays on a release, as the
  `.ipk` packages already were, in a NIP-94 event whose URL is the `.apk` on
  the GitHub release page and whose hash is that of the file GitHub serves.
  The Blossom server the release uploads to refuses `.apk` files, so no
  `.apk` was announced before; the `.ipk` keeps its Blossom copy.

#### Windows

- **Breaking for Windows nodes with files in `\etc\fips`**: a Windows node
  no longer reads anything under `\etc\fips` on the current drive, where any
  local user can create files. The config search probes only
  `C:\ProgramData\fips`, as v0.5.3 announced when it deprecated the
  `\etc\fips\fips.yaml` probe, and the peer ACL reads `peers.allow` and
  `peers.deny` only from `C:\ProgramData\fips`. Before, a peer list left in
  `\etc\fips` was still enforced while the file was missing from
  `C:\ProgramData\fips`. The start-up warning about files left in
  `\etc\fips` now names `peers.allow` and `peers.deny` as well as
  `fips.yaml` and `fips.key`, and says none of them is read.
  `install-service.ps1` still stops when a peer list is in `\etc\fips` and
  not in `C:\ProgramData\fips`, and now says its entries would stop
  applying. Move the files the node needs into `C:\ProgramData\fips`.

- The Windows service log is rolled at `node.log_max_size_mb` and keeps
  `node.log_max_files` old files. The defaults are the 10 MiB and four files it
  used before.

#### NixOS

- The NixOS module now stores `fips.yaml`, `fips.key` and `fips.pub` in
  `/etc/fips/` instead of `/var/lib/fips/`, matching the Debian, RPM, AUR and
  tarball layout and `fipsctl`'s default directory. `/etc/fips` and
  `/etc/fips/fips.d` are now created `0755 root:root` (tightened on upgrade
  from the earlier `0775 root:fips`), and `fips.yaml` is seeded `0600
  root:root`. Existing NixOS installs are not migrated automatically; the
  service refuses to start while `/var/lib/fips/fips.key` is present without
  `/etc/fips/fips.key`, or, when `services.fips.settings` is unset, while
  `/var/lib/fips/fips.yaml` is present without `/etc/fips/fips.yaml`. Stop
  `fips`, copy `fips.yaml`, `fips.key` and `fips.pub` from `/var/lib/fips/`
  into `/etc/fips/` with `install -m 0600 -o root -g root` (`-m 0644` for
  `fips.pub`), and start `fips` again (see
  `docs/how-to/upgrade-a-node-to-v0.6.md`). At start, a `/etc/fips/fips.yaml`
  left `0664 root:fips` by the earlier seed, and a `/etc/fips/fips.key` owned
  `root:fips` with any group or other permission bit set, as a copy that kept
  the old permissions can leave it, are both tightened to `0600 root:root`.
  The key the daemon writes itself, `0600 root:fips`, is left alone.
  ([#226](https://github.com/jmcorgan/fips/pull/226),
  [@jurraca](https://github.com/jurraca))

- **Breaking for NixOS hosts that relied on the module to run
  systemd-resolved**: the module no longer turns systemd-resolved on or sets
  `services.resolved` options in the host's configuration. With
  `services.fips.dns.enable`, on by default, it installs a drop-in that routes
  `.fips` to the responder on `[::1]:5354`: on systemd 258 and later a
  `dns-delegate` drop-in, which scopes the responder to the `fips` domain and
  leaves the global `DNS=` alone, and before that a `resolved.conf.d` drop-in.
  When systemd-resolved is enabled, a rebuild that adds, changes or removes
  the drop-in restarts it. Evaluation warns while `services.fips.dns.enable`
  is on and `services.resolved.enable` is off. Set
  `services.resolved.enable = true` if the host relied on the module to turn
  it on, or forward the `fips` zone to `[::1]:5354` in your own resolver and
  set `services.fips.dns.enable = false`.
  ([#226](https://github.com/jmcorgan/fips/pull/226),
  [@jurraca](https://github.com/jurraca))

- The flake's `nixosModules.default` sets `services.fips.package` to the
  flake's own build, so it no longer needs `overlays.default` or an explicit
  `services.fips.package`; an explicit setting still takes precedence.
  Importing `packaging/nixos` directly still needs one of the two. The module
  also puts the package's binaries, `fipsctl` and `fipstop` among them, on
  `PATH`.
  ([#226](https://github.com/jmcorgan/fips/pull/226),
  [@jurraca](https://github.com/jurraca))

#### Dependencies

- `serde`, `serde_core` and `serde_derive` move to 1.0.230, off 1.0.229, which
  crates.io has yanked. This is not a security fix.

### Removed

#### Configuration

- The `node.rekey.enabled` setting, deprecated in v0.5.3. No setting now
  stops a node answering its established peers' rekeys, on links or
  sessions, and the `node.rekey.after_secs` and `node.rekey.after_messages`
  thresholds alone decide when it starts one of its own. The replaced
  session is retired when the drain window ends. With the setting off, a
  node used to treat each link rekey its peer started as a duplicate dial
  and refuse it, so that link's keys never rotated, whatever the peer was
  configured to do.
  **Upgrade note: a node configured with `node.rekey.enabled: false` now
  rekeys, which its peers can see.** It sends rekey handshakes on its links
  and sessions every `node.rekey.after_secs` (120 s by default) and answers
  its peers' link rekeys instead of refusing them. The config still loads:
  the key is ignored and the daemon logs a warning naming it at each start,
  so delete it from the config. Nothing on the wire changes, and peers on any
  earlier release complete these rekeys as they do with a node that never
  set the key. **Source-breaking for consumers of the library crate**:
  `RekeyConfig::enabled` is gone.

- The `node.tick_interval_secs` setting. The maintenance tick now runs
  once a second on every node. A longer tick made a link rekey initiator
  cut over later than the protocol allows, and 0 made the receive loop
  panic as it started. A config that still sets the key loads: the key is
  ignored and the daemon logs a warning naming it at each start, so delete
  it from the config. **Source-breaking for consumers of the library
  crate**: `NodeConfig::tick_interval_secs` is gone.

- The `node.identity.nsec` setting. The node's key now lives only in the
  key file, `fips.key` beside the config. A config file that still sets
  `node.identity.nsec` is refused at start, by `fips` and by
  `fips-gateway`, with an error naming the file and the key file the node
  would read; ignoring the key would start the node as a new identity. A
  null `nsec:` sets no key and is still accepted.
  **Upgrade note: move the key into the key file before upgrading.** Put
  the nsec alone on one line in `fips.key` beside the config, mode 0600,
  set `node.identity.persistent: true`, and delete the `nsec:` line. On
  Linux, for example, in a root shell run
  `(umask 077; cat > /etc/fips/fips.key)`, paste the nsec, press Enter and
  then Ctrl-D, and edit `/etc/fips/fips.yaml`.
  The shipped default configs and the documentation drop the inline key.
  **Source-breaking for consumers of the library crate**:
  `IdentityConfig::nsec`, `Config::has_identity` and
  `IdentitySource::Config` are gone, and `Config::create_identity` always
  generates a new identity.

- The `gateway.conntrack` settings (`tcp_established`, `udp_timeout`,
  `udp_assured`, `icmp_timeout`), deprecated in v0.5.4. They never had an
  effect: the gateway does not change the host's conntrack timeouts.
  **Upgrade note:** a config that still sets the section loads, the section
  is ignored and is not written back by `Config::to_yaml`, and the gateway
  warns at start naming each key set. Set the host's
  `net.netfilter.nf_conntrack_*` sysctls to change a timeout.
  **Source-breaking for consumers of the library crate**:
  `fips::config::ConntrackConfig` and `GatewayConfig`'s `conntrack` field
  are gone, and `GatewayConfig` can no longer be built with a struct
  literal outside the crate; deserialize it instead.

#### Logging

- The `nostr notification channel lagged; advert events dropped` warning is
  no longer logged. The Nostr client the daemon now uses skips past what it
  missed without reporting it. The warning for the traversal signals'
  own channel, `nostr signal channel lagged; traversal signals dropped`, is
  kept.

- The default log filter no longer names `nostr_relay_pool`, a crate the
  Nostr client no longer uses. The `nostr` and `nostr_sdk` targets are still
  held to `info` below the `trace` level.

#### Library surface and internals

- **Source-breaking for consumers of the library crate**: `ActivePeer`'s
  session-slot and rekey methods are no longer public. The methods that read
  or change its Noise sessions and their indices, the K-bit, the session
  time base, the stored link-setup msg2, the peer's startup epoch and the
  rekey cycle are private to the crate, among them `with_session`,
  `noise_session`, `our_index` and `current_k_bit`. Others are gone,
  among them `replace_session`, `set_pending_session`,
  `cutover_to_new_session`, `abandon_rekey` and `complete_rekey_msg2`, as
  are `set_their_index`, `clear_handshake_msg2`, `set_rekey_in_progress` and
  `set_msg1_next_resend`, which nothing called. Calling them from outside
  could leave a peer's sessions out of step with the node's index tables,
  and keeping them private lets later rekey work change them without
  another library break. The full lists, and what an embedder reads
  instead, are in `docs/how-to/migrate-an-embedder-to-v0.6.md`. The daemon,
  the control socket and the wire are unchanged.

- **Source-breaking for consumers of the library crate**: `ActivePeer` no
  longer stores a connectivity state. `ActivePeer::connectivity`, `can_send`,
  `is_healthy`, `mark_stale`, `mark_reconnecting`, `mark_disconnected` and
  `mark_connected` are gone. `ConnectivityState` stays public with only
  `Connected` and `Stale`, the values `show_peers` reports, and loses
  `can_send` and `is_healthy`. The accessors whose results this made
  constant are removed too (see below). Nothing in the daemon changed the
  stored state after a peer was promoted, so every removed check was
  already true and the shipped binaries behave as before. The peer wire and
  the control-socket response shape are unchanged.

- **Source-breaking for consumers of the library crate**: the `fips::upper`
  module path is gone. The TUN, DNS and ICMPv6 items it named are under
  `fips::ipv6tun` (for example `fips::ipv6tun::tun::TunState`), the hosts file
  is `fips::hosts`, and `FIPS_OVERHEAD`, `MIN_ACTIONABLE_PATH_MTU` and
  `MIN_REACTIVE_PATH_MTU` are `fips_core::proto::framing::FIPS_OVERHEAD`
  and `fips_core::proto::mmp::MIN_ACTIONABLE_PATH_MTU` and
  `MIN_REACTIVE_PATH_MTU`, with no re-export at the crate root.
  `PathMtuEntry`, `PathMtuLookup` and `run_tun_reader` are no longer public.
  `fipsctl` and the daemon behave as before.

- **Source-breaking for consumers of the library crate**: `fips-core`
  types are no longer re-exported at their old paths, at the crate root
  (`fips::NodeAddr`, `fips::TreeCoordinate`, `fips::TransportId`,
  `fips::Error`, `fips::BloomFilter`, `fips::FIPS_OVERHEAD` and the other
  protocol wire types) or in the `fips` modules
  (`fips::identity::NodeAddr`, `fips::transport::LinkId`,
  `fips::cache::CacheEntry`, `fips::noise::NoiseSession`,
  `fips::peer::PathState`, `fips::utils::index::SessionIndex`,
  `fips::utils::onlink::OnLinkPrefixes` and the rest). Each core type has
  one public home, its `fips_core` path. The crate root re-exports
  `fips_core`, so an embedder writes `fips::fips_core::identity::NodeAddr`
  with no second dependency. `fips::Identity`, `fips::cache::CoordCache`,
  `fips::noise::HandshakeState` and `fips::utils::index::IndexAllocator`
  are unchanged. Every removed path
  and its replacement is in
  [docs/how-to/migrate-an-embedder-to-v0.6.md](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/migrate-an-embedder-to-v0.6.md).

- **Source-breaking for consumers of the library crate**: `fips-core`'s
  public surface, which the crate root re-exports as `fips::fips_core`, is
  narrowed to the interface a driver of the core needs. Some paths v0.5.3
  published go with no replacement: `fips::AuthChallenge` and
  `fips::AuthResponse` and their `fips::identity` paths, with
  `Identity::sign_challenge` (nothing in FIPS used the challenge-response;
  `Identity::sign` and `PeerIdentity::verify` remain);
  `fips::noise::CipherState` and `NoisePattern`; and `fips::CacheError`
  and `fips::cache::CacheError`. Earlier development builds kept
  `fips::AuthChallenge` and gave `fips_core::identity::AuthResponse` as the
  replacement for `fips::AuthResponse`; both are gone. Some methods of
  types v0.5.3 published at the crate root are no longer public, among
  them `CacheEntry`'s constructors and mutators. Mechanism a driver may
  need but whose shape may still change (the rekey, settlement, lookup,
  MMP, probe and path machines, the FMP and FSP lifecycle cores, and the
  spanning-tree and bloom state) is hidden from its documentation, and it
  and the `test-hooks` feature are outside its semver promise; the
  Stability section of
  [crates/fips-core/README.md](https://github.com/jmcorgan/fips/blob/v0.6.0/crates/fips-core/README.md#stability)
  says which items that covers. The wire messages and their codecs stay public.
  Every removed path is listed in
  [docs/how-to/migrate-an-embedder-to-v0.6.md](https://github.com/jmcorgan/fips/blob/v0.6.0/docs/how-to/migrate-an-embedder-to-v0.6.md).

- **Source-breaking for consumers of the library crate**: the names
  `FipsAddress`, at `fips::FipsAddress` and `fips::identity::FipsAddress`,
  and `fips::identity::FIPS_ADDRESS_PREFIX`. The type is renamed to
  `Ipv6Address`, following the crate's casing for acronyms, and the
  constant to `IPV6_ADDRESS_PREFIX`; use `fips_core::identity::Ipv6Address`
  and `fips_core::identity::IPV6_ADDRESS_PREFIX`. Earlier development builds
  kept the old names as deprecated aliases. The type's `Debug` output reads
  `Ipv6Address(...)`; its methods, its `Display` output, the control socket
  and the wire are unchanged.

- **Source-breaking for consumers of the library crate**:
  `Node::sendable_peers` and `Node::sendable_peer_count`, which returned
  the same as `Node::peers` and `Node::peer_count`, and
  `ConnectivityState::is_terminal` and `ActivePeer::is_disconnected`,
  which always returned `false`. Call `peers` and `peer_count`, and drop
  the other two checks.

### Fixed

#### Identity and config

- The hosts file (`/etc/fips/hosts` on Linux) no longer drops its names when
  it cannot be read, for example after an edit saved a byte that is not UTF-8
  or the file was written with a mode the daemon cannot read. The DNS
  responder and the names in log lines keep the names last read, and the file
  is read again at the next query or tick, so a permission fix takes effect
  without a restart. One warning is logged when reads start failing and an
  info line when the file reads again. Removing the file still removes its
  names.

#### Windows

- Stopping the TUN no longer hangs on a quiet adapter. The reader waits in the
  Wintun session's blocking receive, which only a packet or the session's
  shutdown ends, and nothing shut the session down, so with no host traffic the
  stop never returned. That froze the daemon's runtime, and the Windows service
  never reported Stopped. The stop now shuts the session down first, and logs
  no TUN read error for it.

#### FreeBSD

- `service fips restart`, the step the package prints after an upgrade, no
  longer leaves the daemon stopped. The rc script's stop could return while
  the daemon was still exiting, and the start that followed then found it
  still listed, reported it as already running and started nothing. Stop now
  waits until the daemon is gone, for at most ten seconds.

#### macOS

- Upgrading with the macOS package no longer leaves the daemon without UDP.
  The preinstall's `launchctl bootout` returns while the daemon is still
  shutting down, so the package wrote the new binary over the running one and
  bootstrapped the new daemon before the old process had gone. The new
  daemon's UDP bind failed with "Address already in use", and the old socket
  stayed bound after the old process was gone, so every later start failed too
  until a reboot or a port change. Both package scripts now wait for the old
  daemon's process to exit, and kill it after 30 s, before going on. The BLE
  agent, which runs the same file, is waited for the same way.
  ([#199](https://github.com/jmcorgan/fips/pull/199),
  [@Origami74](https://github.com/Origami74))

- The macOS daemon's log, `/usr/local/var/log/fips/fips.log`, no longer grows
  without bound (717 MB on a node at debug level). launchd appends stdout to a
  file forever and gives the daemon no way to reopen one rotated away, so the
  launchd plist now passes `--log-file` and the daemon rolls the log itself;
  an upgrade needs no config edit. The existing file rolls to `fips.log.1` on
  the first write and ages out with the rest. stderr goes to
  `fips.stderr.log` and carries only what fails before the log opens. The
  package makes the log directory root-owned, and the daemon refuses to open
  the log through a symlink.

#### Node lifecycle

- A node's local sockets now end with it. The accept loops of the control
  socket, the IPv6 adapter's status socket and the native API socket ran
  until the runtime ended, so in a process that stopped one node and started
  another on the same runtime (an app embedding the node), the old loops kept
  answering for the stopped node and the new node logged `Failed to bind IPv6
  adapter status socket … already in use`. The receive loop now holds them
  and ends them when it returns, waiting until each listener is dropped and
  its socket file removed. On the daemon this means the control and status
  sockets stop answering once the drain ends, before the final teardown,
  where they used to answer until the process exited; `fipsctl` during that
  last moment of a shutdown finds no socket. Connections a socket had
  already accepted, such as a native API client's, still last until the
  client hangs up. ([#211](https://github.com/jmcorgan/fips/pull/211),
  [@Origami74](https://github.com/Origami74))

- A step of the system clock (an NTP correction, a manual set, a resume from
  suspend) no longer moves the timers of links, peerings and end-to-end
  sessions, which now read the monotonic clock. Nothing on the wire changes.
  Link rekey msg1 resends: the resend schedule was read from the wall clock,
  so a forward step resent a msg1 at once, and a backward step held every
  resend back by the size of the step, leaving the rekey to stall until its
  handshake timed out. The schedule is now read on the monotonic clock, as the
  other link and session rekey timers already were. Link handshakes: a step no
  longer times out a handshake started just now, resends its msg1 early, or
  keeps a stalled inbound handshake past its timeout. The handshake timers
  read the wall clock, so a forward step ended a fresh dial, and a backward
  step held a stalled handshake for as long as the step. They now read the
  monotonic clock. The start and idle times `fipsctl` shows for a pending
  handshake are read as before. Restarts: a forward step no longer lets a
  peer's new msg1 replace a peering heard from just now. The restart gate
  measured the peering's quiet time on the wall clock; it now uses the
  monotonic clock, as does the memory of the msg1s that promoted a peering not
  yet heard from, which a forward step emptied. The promotion and last-seen
  times shown for a peer are unchanged. Tree announces: a backward step no
  longer holds a peer's spanning-tree announces for as long as the step. The
  per-peer announce limit now reads the monotonic clock. End-to-end sessions:
  a step no longer purges, rekeys or holds sessions. The session table
  measured its handshake, idle and rekey timers on the wall clock, so a
  forward step past the idle timeout purged every established session at the
  next tick and started the time-based rekey of every session at once, and a
  backward step held the idle purge, the handshake timeout, the time-based
  rekey and the replaced keys' drain ceiling back by the size of the step.
  They now read the monotonic clock. The session timestamp a node sends in its
  session messages also no longer wraps to a value near 2^32 when the clock
  reads behind the session's start, which a peer took as a round-trip sample
  of about 49 days. `show_sessions` still reports `last_activity_ms` and
  `session_start_ms` as Unix milliseconds. Redials: the peering retry schedule
  ran on the wall clock, so a backward step held each retry until the wall
  clock caught up again (an hour's step, an hour's hold) and a forward step
  fired them at once, ahead of their backoff. It now runs on the monotonic
  clock, and the control socket reports `retry_after_ms` as Unix milliseconds
  as before.

- A crypto worker thread that exits now shows: the node reports `Degraded`,
  and a warning names the pool and how many of its workers are still live,
  logged again each time another one goes. A worker thread that cannot be
  started is logged and leaves the node degraded instead of stopping start-up.
  Losing workers never fails the node. Outbound packets for a lost encrypt
  worker are sent from the main loop. Inbound packets for a session held by a
  lost decrypt worker are still dropped, now with a rate-limited warning,
  until the session rekeys or the link is re-established; a session that would
  be placed on the lost worker after the loss is decrypted on the main loop
  instead. On every Unix platform, a packet whose encrypt worker thread has
  exited is now encrypted and sent from the main loop. It was dropped, while
  the link statistics counted it as sent, so every peer whose traffic went to
  that worker was cut off until the daemon restarted. The packet keeps the
  counters reserved for it, so the receiver sees no gap. Each such packet is
  counted and logged at WARN, rate-limited, in place of a debug line. This
  includes macOS, where the 0.5.3 fix for an exited sending thread dropped
  these packets; only packets already queued to the exited worker are lost.
  With the macOS ordered sender, a packet sent this way can arrive out of
  order with the rest of its flow.

- A node's decrypt workers, one per CPU by default, hold about 2 MiB of
  memory each from startup, down from about 27 MiB in 0.5.3 (about 0.31 GiB
  on a 12-CPU host). Each worker's queue, allocated in full when the node
  starts, now holds 16,384 packets instead of 32,768, and a session handed to
  a worker no longer sets the size of every queue slot.

- A frame the decrypt workers refuse as a replay is now counted. Only the
  inline receive path counted one, so a worker's refusal left no trace.
  `show_peers` gives the count under `replay_suppressed` as before, and a new
  `replay_suppressed_total` gives it for the peer's life, since each session
  reset clears the other.

- The receive loop now gives the runtime thread back once per round of its
  select. A busy data path could hold off every other task, socket readers
  among them, for a whole scheduler budget, long enough for a frame on a slower
  path to fall behind the replay window and be dropped.

- The `fips` daemon's log now carries the warnings raised while its config
  loads, such as the one naming a deprecated `node.discovery` block. The
  daemon loads its config before it sets up its log, because the config
  chooses the log level and file, so those warnings reached nothing and were
  lost. They are now held and written once the log is open, after the
  `Loaded config file` lines. `fips-gateway` sets up its log first and
  already logged them.

#### Peer and link state

- A peer that changes address while its node keeps running and dials again is
  answered at once. The responder keeps the old peering until the peer's first
  frame on the new session, then moves the peering to the new address, keeping
  the peer's tree and filter state and re-opening the end-to-end session;
  before, the dial was refused until the old peering timed out (about 45 s at
  the defaults). A dial to a second address of a peer whose link has gone
  quiet now moves the peering to that address the same way instead of being
  refused, and crossed TCP dials whose second msg1 reaches the larger node on
  its own connection now settle both ends on the smaller node's dial. Where
  the peer dials two addresses at once, the second dial waits for the first to
  be proven, whether the first set up the peering or was read as a redial or
  as a rekey of the link, and is answered at its resend about three seconds
  later if it is not. With multipath on, a node that still holds the peer
  takes a msg1 from either address for one on the link, so where the first
  dial was read as a rekey the second is refused instead, until the peer moves
  to the first answer or the link-dead timeout removes the link. A replayed
  handshake message cannot end or move a peering: the responder answers it
  once, to the address it came from, and discards that pending state after the
  handshake timeout. Nothing on the wire changes. (reported in
  [#130](https://github.com/jmcorgan/fips/issues/130) by
  [@Origami74](https://github.com/Origami74))

- A peer whose redials keep replacing its peering while its end-to-end session
  stays unreadable is now disconnected and refused for a while, instead of
  being re-peered every 20 s for as long as both nodes run. A peer that moved
  its link to its other transport at the same startup epoch and kept its old
  end-to-end session drove such a loop: each redial was swapped in and the
  session closed and opened again, the peer never adopted the new session, and
  none of its traffic could be read. The node now counts, for each peer, the
  session frames from it that authenticated and those that came over its own
  link and that no session could read, so a transit node cannot forge the
  evidence. A swap after which nothing from the peer was readable, and an
  unreadable frame arrived more than 5 s after the peering came up, extends a
  chain; the fourth such swap within 10 minutes is not made. The node tells
  the peer Disconnect, removes it, and bars its identity: its handshakes, this
  node's dials to it and the answers to them are refused for 30 minutes,
  doubling for each bar within 24 hours of the last one's end, up to 8 hours.
  A configured peer is dialled again the moment its bar ends, and neither
  discovery nor the auto-connect floor dials a barred peer. Bars are kept in
  memory only. The trip is logged at warn and counted as `redial_loops` in the
  handshake counters, and each refusal as `barred`. `show_acl` (`fipsctl acl
  show`) lists the barred peers under `barred[]`, with the time each bar has
  left and the bars counted within 24 hours, and `fipsctl acl unbar <peer>`
  (control command `unbar`) clears a bar. This first trigger never bars a peer
  that fails over or roams with its own traffic, since such a peer heals within
  one session handshake. A peer whose redials keep moving its link to the other
  transport while none of its end-to-end traffic reaches the node at all is
  caught by a second trigger: a redial swapped in from a transport the replaced
  link was not on, within 10 minutes of the last, extends a chain at one startup
  epoch, and the sixth such swap in a row is not made, with the same disconnect
  and bar. A redial on the link's own transport, or an adoption onto the held
  link, starts that chain again, and either trigger's bar clears both chains.
  This second trigger counts swaps whatever the session traffic showed, so a
  peer that fails over between transports a sixth time in a row, each within 10
  minutes of the last, is barred even when its own traffic is read, and so is a
  link that really flaps between two transports this fast. Five such failovers
  never bar. The warn line names the trigger as `rule=split-session` or
  `rule=alternating-transports`, and the handshake counters count each trigger's
  trips as `split_loops` and `alternating_loops` beside `redial_loops`. Nothing
  on the wire changes.

- Losing an interface no longer leaves its peers in the routing table. The
  peers stayed in the registry, the routes through them stayed selectable, and
  the node kept advertising reachability it no longer had, so transit traffic
  was dropped in silence and other nodes kept routing toward this one for
  those destinations, until the liveness reaper noticed up to
  `node.link_dead_timeout_secs` later. Measured on real hardware, a detached
  dongle took the node's parent with it and no new parent was chosen for
  twenty-seven seconds, with four alternative peers available the whole time.
  A transport's detach edge now withdraws every peer whose active link runs
  over it, on the same path the liveness reaper uses, so sessions, path MTU,
  session indices, the link, the control machine, tree cleanup and
  re-announce, and bloom withdrawal unwind exactly as they already did. It is
  not filtered by `optional`: whether an interface's absence is normal is a
  statement about node health, and says nothing about whether the routes over
  it still work. The trade is that an absence shorter than the dead timeout
  that then recovers now costs a re-peer where it previously cost nothing,
  accepted because black-holing is silent, poisons other nodes' routing and
  takes the full timeout to clear, where a re-peer is bounded, visible and
  self-healing.

- A local interface flap during a handshake is no longer charged to the remote.
  A msg2 send refused because the interface is absent or mid-rebind was treated
  as a failed handshake: the link was removed, the reverse-address entry
  dropped, the session index freed, the control machine torn down, and the
  whole thing recorded under the reject reason that means "the remote sent
  something invalid", which is what an operator reading the rejects would have
  concluded. The initiator meanwhile resent msg1 into a link that no longer
  existed and had to rebuild from nothing. A transport error the daemon is
  already working to clear now leaves the half-built link exactly where it is
  for that resend to land on; only a terminal error still tears down, and a
  link nobody resends to is reaped at `node.rate_limit.handshake_timeout_secs`
  like every other abandoned handshake. The rekey msg1 send site keeps its
  teardown, which was already benign, and stops reporting a local self-clearing
  condition at `warn`.

- A peer reachable over two interfaces is no longer re-dialed on the path it
  is not using. Beacon discovery skipped only a candidate naming the peer's
  *current* path, which is the one case that could not churn anything, so the
  alternate path was dialed every discovery tick; each dial that completed
  promoted and displaced a healthy incumbent, tore down the session, and, when
  that peer was the parent, switched parents and re-announced mesh-wide.
  Measured on real hardware, seventeen dials to one peer in fifteen minutes,
  alternating wifi and cable, displacing a link reporting etx 1.0 and loss 0.0.
  Discovery now asks whether the link it already holds is answering rather than
  which path the candidate names. Failover is unchanged: a peer that goes quiet
  for longer than `node.heartbeat_interval_secs` is dialed again on every
  path, alternate included. **One behavior goes with it.** A peer held on an
  adopted NAT-traversal transport that is *also* reachable by Ethernet or BLE
  beacon used to drift onto the local path on the next discovery tick, and now
  stays on the traversed path for as long as that path answers. A runtime peer
  update or `fipsctl connect` does not move it either (see Changed), and a
  traversed link that goes quiet still releases the peer to every path.

- A peer's restart is recognized when this node's rekey or dial reveals it. A
  peer restart that this node's link rekey reveals (the restarted peer answers
  the rekey as a new link) now resets everything the node held about the
  peer's previous run, not only the end-to-end session with it. The node used
  to keep the peer's spanning-tree declaration and filter, so it refused the
  restarted peer's tree and filter announces as stale until their sequence
  numbers, which began again with the restart, passed the old ones, and it
  sent the peer nothing of its own, leaving routing toward and through that
  peer wrong for that time. It now forgets both, sends the peer its tree and
  filter again under the new session, and also releases the path MTU clamp
  entry the closed end-to-end session had tightened. The old link session is
  retired at the cutover instead of drained, since the restarted peer can no
  longer send under it. No message format changes. A dial that completes for a
  node this node already holds through another link, with a startup epoch in
  its msg2 other than the one on record, is now treated as the peer's restart
  rather than as two crossed dials. The address tie-break used to decide it
  whatever the epoch: when this node had the larger address it kept the
  session of the process that had gone, so the link carried nothing until the
  link-dead timeout removed it, and when it had the smaller address it moved
  to the new session but kept the epoch on record, its end-to-end session with
  the peer and the peer's previous tree and filter state. It now removes the
  stale peer as an inbound restart does and installs the peer from its own
  dial in either case. No message format changes.

- A node that dials one peer over two paths at once no longer splits the
  link when the second dial reaches the peer more than a second after the
  first. The peer replaces the peering the first dial set up with the
  second, which it does once that peering is a second old and has carried
  no frame, and answers it; a dialer with the larger node address then kept
  the first dial's session by the cross-connection rule, so neither end
  could decrypt the other until the link-dead check removed the link. A
  dialer whose second dial is answered while it holds the peer from its own
  first dial now moves to the second dial's session at either address. The
  address rule still decides a crossing with the peer's own dial. Two cases
  still split the link. Where the two dials run over different transports,
  the link splits as it did for the dialer with the smaller address. Where
  the answer to the first dial reaches the dialer after the answer to the
  second, which needs a first path slower than the second by more than a
  second, the dialer moves to the first dial's session, which the peer has
  discarded; before this change a dialer with the larger address kept the
  right session there, and one with the smaller address did not. No
  message format changes.

- Crossed and repeated dials between two nodes leave one link, one connection
  and one session. When two nodes dial each other at once, the node with the
  smaller address now holds the peer on the link it dialed and closes the
  inbound one. Before, it ran on its own dial's session and connection but
  kept the inbound link's record and left that link's connection open, and
  since the record said inbound it would not redial the peer when the
  connection dropped. A crossing now leaves one link and one connection, which
  `fipsctl show links` lists as outbound at the smaller node, and that node
  redials its peer if the connection drops. Which session each end runs on is
  unchanged, and nothing on the wire changes. A TCP link both ends dial no
  longer ends with both ends listing it outbound in `show_peers` and
  `show_links` after a link flap. When the end holding the link inbound
  removed the peer and dialed again, the other end, whose connection for the
  link had gone, answered the dial as a rekey on the connection it arrived on
  and kept the link as the one it had dialed, while the redialing end
  installed the answer as a link it dialed. The answering end now holds the
  link as the peer's dial once a frame from the peer authenticates under the
  session that answer set up, so one end lists the link outbound and the other
  inbound. If the answering end later dials the peer again, the node address
  ordering decides which dial the pair keeps, as for crossed dials; before,
  that dial always took over the peering. Nothing on the wire changes. Two
  nodes that already hold each other and both dial again, on a second
  transport or from a second address, now finish on one session. Before, each
  could move onto its own dial at its msg2 and then take the other's dial at
  that dial's first frame, so the two ends held different sessions and stayed
  split until the link-dead timeout. At the first frame the node address
  ordering now decides between the two dials as it does for crossed dials, and
  both ends keep the smaller node's dial. Nothing on the wire changes.

- A node whose first msg2 could not be sent, as when its interface was
  between rebinds, now installs the peer when it answers the dialer's
  resent msg1 with the stored msg2. Before, the dialer completed the link
  but the node never installed it, so the dialer's frames went unanswered
  until its link-dead timeout.

- A peer that drops its side of a link and dials again now gets this
  node's bloom filter on the new session. When the link was old enough to
  rekey, this node answered the dial as a rekey and kept the record of the
  filter it had last sent, which the peer had discarded with the old
  peering, so it sent the peer no filter until its outgoing filter for the
  peer changed or the spanning tree moved. Until then the peer sent no
  lookups through this node and routed nothing by filter toward it. The
  node now sends its filter again after every link rekey it answers. The
  peer that started the rekey receives one extra FilterAnnounce per rekey,
  and any resends of it the existing announce delivery rules make. No
  message format changes.

- The link's MMP receiver reports and the estimates built on them stay
  correct. A link or session MMP receiver report claiming a frame counter this
  node has not yet sent is now refused. Before, it drove ETX to its 100 clamp
  and became the reference for later reports. Every honest report after it was
  then dropped as stale, so round-trip time, loss and ETX stopped updating
  until the send counter passed the claim. A frame counter this node used for
  a frame that never left it, because the send failed locally or an encrypt
  worker dropped or abandoned the frame, no longer counts as path loss.
  Before, each such counter read as a lost frame at the next receiver report,
  raising loss, ETX and link cost, and could make an announce resend on a loss
  that was local. An announce whose own frame never left is still resent.
  `show_mmp` now shows these frames per peer and per session as
  `unsent_frames`. The link spin bit (the SP flag) starts again at each
  rekey, as the session spin bit already does, instead of freezing until the
  new session's frame counter passed the old one. No message format changes,
  and peers take no measurement from it.

#### Sessions and rekey

- A link rekey that completes while the session it replaced last time is
  still draining no longer leaks that session's index. Both the node's own
  cutover and a peer's first frame under the new keys moved the current
  session into the drain over the one already there, without releasing its
  index, which then stayed registered and allocated until the daemon
  restarted, even after the peer was gone. The cutover now retires the
  draining session first, as the node answering a rekey already did before
  taking the new keys. Reaching it takes a rekey within 10 seconds of the
  last one, which at the default settings means about 6,600 frames a second
  on the link. Nothing on the wire changes.

- An end-to-end session no longer loses a direction of traffic when the
  last handshake message of a rekey is lost. The node that started a rekey
  used to move its traffic to the new keys two seconds after the handshake
  completed, whether or not the other end had received that message; when
  every copy was lost, everything it sent was undecryptable at the other
  end until a later rekey. It now keeps sealing under the old keys and
  sends, with each copy of that last message, a coordinate-warming message
  under the new keys, and moves to them only once it hears the other end
  under them. If it hears the other end still on the old keys after its
  last copy, it discards the new keys after about 31 seconds and starts
  again at once; if it hears nothing at all, it moves to the new keys at
  that point, and goes back to the old ones if the other end is then heard
  under them. Meanwhile it sends a coordinate-warming message under the
  old keys at least every 4 seconds, so a peer on an earlier release that
  has already moved keeps the old keys while this node's own traffic is
  paused. The node that answered a rekey now moves to the new keys as soon
  as the last handshake message arrives, and sends a coordinate-warming
  message under them at once, again 1 and 3 seconds later until the other
  end is seen sending under them, and in answer to each message the other
  end sends under the new keys while it waits (at most one a second). So
  a rekey between two nodes of this release completes without data in
  either direction, and the last handshake message is sent once rather
  than resent until the other end happened to send data. That message is
  resent at 1, 3, 7 and 15 seconds at most, and a copy the local transport
  fails to send no longer abandons the rekey. The old keys are now kept
  for 10 seconds after the first message showing the other end uses the
  new ones (at most 120 seconds after the switch), and later messages under
  the old keys no longer extend that, so `show_sessions` reports a session
  as draining for longer on the node that answered a rekey and for a fixed
  10 seconds on the one that started it. The handshake timeout and resend
  count settings (`node.rate_limit.handshake_timeout_secs` and
  `handshake_max_resends`) shape these times, and the resend interval and
  backoff no longer apply to that message; a handshake timeout under 4
  seconds leaves them at their defaults, with a warning in the log. No
  message format changes:
  peers on earlier releases move to the new keys on the first message
  under them, as they always have.

- An end-to-end session's metrics no longer go stale after it rekeys.
  While the replaced keys drain, frames the peer sealed under them are
  still accepted, and they were recorded as if they belonged to the new
  keys: their counters made every later frame count as reordered, and a
  receiver report about this node's traffic under the old keys became the
  reference later reports were judged against, so the session's
  round-trip time and loss could stop updating for up to a rekey interval
  (`show_sessions` and the session metrics log). Such frames are still
  delivered but no longer reach the session's metrics, and such a report
  is dropped. The session spin bit also starts again at each rekey,
  instead of freezing until the new keys' frame counter passed the old
  one. A standalone CoordsWarmup now carries the key-epoch flag of the
  keys it is sealed under, as every other session message does; after an
  odd number of rekeys it was sent with the flag clear. After a rekey this
  node started, its session timestamps under the new keys count from the
  rekey's completion rather than restarting a moment later at its
  cutover. No message format changes, and peers on earlier releases are
  unaffected: they use the key-epoch flag only to choose which keys to try
  first, and take no measurement from the spin bit or from the starting
  point of the timestamps.

- A session rekey whose setup message or its answer was lost no longer
  waits out the 30 second handshake timeout before trying again. The node
  that started the rekey now resends its setup, the same handshake message
  wrapped with the destination's coordinates of the moment, first after
  twice the round trip it has measured (the larger of the last handshake's
  and the session's), at least 1 second and at most a third of the
  handshake timeout less one tick (9 seconds at the defaults), then at
  doubling intervals until the handshake timeout. An answer that follows a
  resend is not taken as a round-trip measurement, since it may answer
  either copy; the node's next rekey instead waits at least twice as long
  as that answer took before its first resend, until an answer to a first
  copy is measured. A node of this release answers a copy of a setup it
  has already answered with the same answer, so a lost answer costs one
  resend interval. A peer on 0.5.3 drops the copy, and the rekey ends at
  the handshake timeout as before. A peer on 0.5.0 to 0.5.2 at the larger
  address of the pair starts its handshake again on the copy and answers
  it, and when its first answer was slower than the first resend the rekey
  fails: if the peer is sending, the node sees it stay on the old keys and
  starts again at its confirmation deadline, with its first resend backed
  off, and no data is lost; if the peer is silent, the node moves to keys
  the peer discarded at that deadline, and its data is lost until the
  peer's own next rekey, which comes within seconds when the peer's rekey
  timer is already due, as it is when this node's rekey was its scheduled
  one. No message format changes.

- An end-to-end session whose peer restarted, or dropped the session, no
  longer carries this node's data into the void until its next scheduled
  rekey, up to about 135 seconds later. A node that has sent data on a
  session and heard nothing from the peer under the session's current keys
  for 30 seconds now starts a rekey, and while the silence lasts waits
  twice as long before the next, up to `node.rekey.after_secs`. A rekey
  whose answer or last handshake message carries a startup epoch other than
  the one the session recorded is now taken as the peer's restart: the old
  keys are discarded at once instead of drained, the node that started the
  rekey moves to the new keys at its last handshake message instead of
  waiting to hear the peer under them, resending that message until the
  peer is heard (at 1, 3, 7, 15 and 31 seconds at the defaults, as
  `node.rate_limit.handshake_max_resends` sets), and the restart is logged
  and counted in the new session counter `peer_restarted`. While that
  message is resent the node starts no rekey of its own and, at the smaller
  address of the pair, refuses a new rekey setup. A peer that restarted and
  stays silent is therefore reached about 30 seconds after it was last
  heard, and one that opens a session itself as soon as that session
  completes. Peers on
  earlier releases answer the extra rekeys as ordinary ones; a peer that is
  legitimately silent while this node sends (session MMP mode Minimal with
  one-way traffic) draws at most one extra rekey each time the wait
  doubles. No message format changes.

- An end-to-end session's first handshake can no longer be held back or
  canceled by a setup message nobody has proven, and a lost last message
  no longer depends on the other end having data to send. A SessionSetup
  authenticates no one, so every setup a node answers is now held beside
  its own handshake and changes nothing else, and the choice between two
  crossing handshakes waits for the first last handshake message that
  authenticates: a node whose own setup is still unanswered gives way, and
  between two completed handshakes the one the smaller address started
  wins. A node that wants a session with an address whose setups it already
  holds, forged or genuine, starts its own handshake at once instead of
  waiting 5 seconds. The node with the smaller address still refuses a
  crossing setup while its own is under 5 seconds old, but no longer gives
  up its own handshake once it has gone unanswered for 5 seconds; the node
  with the larger address keeps its own handshake beside the peer's instead
  of pausing it, holding back only its 1 and 3 second resends while it holds
  the peer's setup. The node that answered a handshake now sends a
  coordinate-warming message under the new keys as soon as the last
  handshake message arrives, which ends the initiator's resends of that
  message even when no data flows; it is resent at 1, 3, 7, 15 and 31
  seconds at most, and if the last copy goes unheard the initiator starts a
  rekey to repair the session instead of only ceasing to resend. A setup
  that arrives while that message still waits for the peer is no longer
  answered with it: the node with the smaller address refuses the setup
  (counted as `rekey_pending`), and the one with the larger answers it as a
  setup it holds (counted as `rekey_armed`). A setup a node answers now
  lives 40 seconds rather than `node.rate_limit.handshake_timeout_secs`,
  each address holds at most two from any one link peer (four in all), and
  a session that holds no answered setup and no handshake of its own,
  because its setups expired or a last message proved one forged, is
  removed at once rather than kept until a handshake timeout. A session's
  first SessionSetup is resent at 1, 3, 7 and 15 seconds whatever
  `handshake_resend_interval_ms` and `handshake_resend_backoff` say, which
  now shape only link handshakes. A node no longer records a session's
  peer key from a session whose handshake has not completed, and logs name
  such a session by its address. No message format changes, and peers on
  earlier releases complete these handshakes as before. When a 0.5.0 to
  0.5.3 peer's handshake crosses this node's, both settle on the same one
  unless the first three copies of the peer's last message are lost, which
  leaves the two ends on different keys until a rekey repairs them.

- The control socket no longer reports a session's peer key before a
  handshake has proven it. `show_sessions` gave every session an `npub`: a
  session opened by a setup message, which proves nothing about its sender,
  reported this node's own key, and a session this node was still opening
  reported the key it dialed, though nothing had answered for it. Each
  session now carries an `identity` field, `proven` or `unproven`, and the
  `npub` field only when it is `proven`. `fipstop` shows the field in the
  session detail and a placeholder for the missing key.
  **Upgrade note: `npub` in a `show_sessions` row is now optional.** A
  script or monitor that reads it must allow it to be absent, and can read
  `identity` to tell why. Established sessions report as before.

- A node now follows a session peer that moves in the tree: the
  coordinates the peer states for itself, in its SessionAck or in an
  authenticated message of the session, replace the ones the node's own
  lookup verified. Before, for up to five minutes after a lookup, datagrams
  to a destination that had moved went toward its former position and were
  lost. The destination of a session message also caches the message's
  coordinates only once it authenticates, and never under its own address.
  Before, any datagram naming a source could place coordinates for that
  source in the destination's cache without a session or a key.

- A session endpoint now makes the checks FRC-1501 Section 5.1 requires, and
  discards what fails them without an answer. A handshake message or routing
  signal is dropped before dispatch if its `payload_len` is not the bytes after
  its prefix or its prefix sets a reserved bit. A SessionSetup, SessionAck or
  SessionMsg3 with a body flag bit set or a byte after its Noise message is
  refused: a setup opens no session and draws no SessionAck, and an ack or msg3
  completes nothing. A routing signal with a reserved flag bit or bytes after
  its body is refused. An established message with a reserved prefix bit, or
  whose `payload_len` is not its ciphertext less the tag, is dropped before any
  key is tried. One that authenticates with a reserved `inner_flags` bit takes
  its replay slot but is not delivered, and writes no coordinates. Before, all
  of these were accepted. A transit node still reads the coordinates of such
  messages, as Section 4.7 allows. FIPS senders already conform, so nothing on
  the wire changes.

#### Transports

- A per-peer `connect()`-ed UDP socket is no longer left pinned to an
  interface the host has moved off. Established UDP peers get their own socket
  for the send fast path; `open_connected_fd` binds the wildcard and then
  calls `connect(2)`, which makes the kernel resolve the route once and
  auto-bind the local source address to whichever interface was carrying it at
  that moment. It never re-evaluates. So after the host changed transport
  medium (a laptop moving between WLAN and LAN, a phone between Wi-Fi and
  cellular), every established peer went on transmitting from an address the
  routing table had abandoned, while the peer, which re-pins to whatever
  address it last heard from, answered somewhere the node was no longer
  sending from. The peering stayed marked connected and carried no traffic
  until the 30s liveness timeout tore it down, roughly 60-90s of black-holed
  traffic per medium change, followed by a full re-handshake and tree
  re-convergence. The node now drops those sockets when the medium-change
  detection (see Network change detection under Added) reports a change: a
  local move is invisible in the data plane, and that detection is the signal
  it lacked. Dropping the sockets is self-healing rather than disruptive: the
  wildcard listen socket resolves a route per packet, so sends keep working
  immediately, and a correctly-bound connected socket is reinstalled on a
  later tick. The reaction is scoped to the peers the change names: only their
  sockets are dropped, and each of those on a connectionless transport is
  heartbeated at once, so the far side re-pins to the new source address
  rather than waiting out its own heartbeat interval. A peer on a
  connection-oriented transport keeps the periodic heartbeat instead. That was
  because such a send awaited an unbounded `write_all` on a stream the medium
  change had very likely just stranded, and this reaction runs on the rx loop;
  the writer-task change (see the entry on a peer that stops reading) removes
  that hazard, so widening the fan-out to those transports is now open work
  rather than something the design forbids. Measured on a live node, a
  WLAN/LAN switch in either direction now costs no reconnection at all: the
  Noise session, tree position and routes survive it. Linux and macOS (the
  platforms with the connected-socket fast path); elsewhere the heartbeat
  alone carries the new address. The mirror-image case is fixed too: a peer
  that rotates its address no longer keeps sending from a socket aimed where
  it used to be. The authenticated-frame path updated the peer's address and
  discarded the flag saying it had changed, so the per-peer `connect()`-ed UDP
  socket stayed pinned to the old 5-tuple; the sibling path already cleared
  it. ([#144](https://github.com/jmcorgan/fips/pull/144),
  [#148](https://github.com/jmcorgan/fips/pull/148),
  [@fr34aky](https://github.com/fr34aky); reported in
  [#142](https://github.com/jmcorgan/fips/issues/142))

- A peer that stops reading can no longer stall the node. TCP, Tor, Nym and
  BLE wrote to their links directly from the caller's task, and a write blocks
  once the peer's receive window and this node's send buffer are both full,
  which is what a peer that has gone away, or whose path has just changed
  medium, produces. The callers are the rx loop's tick handlers, so a single
  unresponsive peer held every other arm of the event loop behind it: other
  peers' liveness, forwarding, and control RPCs. Each connection now has its
  own writer task owning the write half, and sending is an enqueue onto a
  bounded queue, so the only code that can await the wire is a task with
  nothing else to do. A peer that stops draining fills its queue and its sends
  then fail immediately, which is the signal the caller's retry and liveness
  handling already expects. Frames are written whole, and a write error takes
  the connection down with it, so a peer never sees a partial frame it cannot
  resynchronize from. BLE was the worst of the four: it awaited the L2CAP
  write while holding the connection-pool mutex, so one unresponsive peer
  froze every other BLE operation as well: connects, evictions, and each
  receive loop's teardown. On TCP, Tor and Nym, a connection's writer and
  receive loop act only on their own connection: one that outlives its
  connection can no longer tear down a newer connection that has taken the
  same address, and a receive loop that ends stops its writer rather than
  leaving it writing to a peer that has gone. Closing one of their connections
  on purpose, as a control-API disconnect does, now lets the writer finish the
  frames already queued, within five seconds, instead of discarding them, so a
  Disconnect sent just before the close reaches the peer. Stopping the
  transport, or a connection that has failed, still discards them. Closing a
  BLE link no longer discards what was queued on it. A Disconnect sent just
  before a deliberate close was never written, so the peer kept its session
  until link-dead detection. A closed BLE link's writer now finishes its
  queue, for at most five seconds, as on TCP, Tor and Nym, and stopping the
  transport still stops it.
  ([#150](https://github.com/jmcorgan/fips/pull/150),
  [@fr34aky](https://github.com/fr34aky))

- Two BLE nodes that can each reach the other no longer fail to link when only
  one of them can dial. The node with the smaller address stood every inbound
  link down so that its own outbound would win, and when that outbound could
  not succeed (on a platform that assigns listener PSMs, it was dialed at the
  wrong one), it dropped a working link every thirty seconds in favor of one
  it could never build; seen between two Android phones. A lone link is now
  always admitted, whichever side dialed it. Node order only settles a race
  between links whose FIPS session has not yet started: when a second link to
  the same peer, dialed from the other end, completes within one connect
  timeout of the first, both ends keep the one the smaller node dialed, so a
  simultaneous dial cannot leave each side holding the link the other closed.
  Outside that window a second link at the same address no longer overwrites
  the first; whether a second link at another address is kept depends on
  whether the first carries the peer's session (see Security). The
  `tiebreaker_yields` and `tiebreaker_drops` counters are gone;
  `duplicate_link_replacements` counts races settled in the newcomer's favor.
  Every BLE dial now goes to the PSM the peer advertised. Only the scan loop's
  probe used it; a node-initiated dial (an auto-connect, a path probe) went to
  the configured PSM, which a platform that assigns listener PSMs never
  listens on. A learned PSM is forgotten only when a dial to that same PSM is
  refused, not when a dial times out or went out at another value, so an
  unreachable peer keeps the PSM it advertised.
  ([#166](https://github.com/jmcorgan/fips/pull/166),
  [@Origami74](https://github.com/Origami74))

- A BLE channel the scan loop probed with `auto_connect` off is now closed
  once the handshake timeout passes without a handshake, as v0.5.4 already
  closes other channels that never carry one, and is not probed again until
  its address rotates or a new discovery session offers it.

- The Ethernet packet socket and the UDP listen socket now get the buffers they
  ask for. Plain `SO_RCVBUF` and `SO_SNDBUF` are capped at `net.core.rmem_max`
  and `wmem_max`, 416 KB on a default host, which a cable fills in a few
  milliseconds: under load the kernel dropped 5 to 10% of frames before the node
  read them, path probes and acks among them. Both sockets now force the size
  with `CAP_NET_ADMIN` and read back what they were granted, and without the
  capability they take the capped size and warn, naming both remedies.

- The Ethernet transport now reports the frames the kernel dropped at its
  socket. It reads `PACKET_STATISTICS` into a new `kernel_drops` counter in
  its stats, so the "Kernel recv drops first observed" warning covers a cable,
  and a dropping Ethernet transport counts as congestion for ECN marking, as
  UDP does. On macOS the Ethernet transport reports its kernel drops too, read
  from the BPF descriptor with `BIOCGSTATS`. `kernel_drops` was always 0
  there, so a BPF buffer overflowing went unseen, and neither the warning nor
  ECN marking could react to it.
  ([#203](https://github.com/jmcorgan/fips/pull/203),
  [@Origami74](https://github.com/Origami74))

- An Ethernet transport whose interface is deleted and recreated under the
  same name, or on Linux moved to another network namespace and back, binds to
  it again. Both backends bind by device rather than by name, so after a
  recreate the old socket is attached to nothing while the name still
  resolves, and a stale `AF_PACKET` socket never becomes readable, so nothing
  errored and nothing exited. Detection rested entirely on the beacon sender
  failing, which a node with `announce: false` does not have. The bound
  interface index is now captured at bind and compared on every poll, so a
  recreated interface is detected as a detach. An interface moved to another
  namespace and back returns with the index it had, which the transport took
  to mean it was still bound, but the kernel detaches the socket when the
  interface leaves, so the node heard nothing on that interface until it was
  restarted; that case is now detected too.
  (reported in [#125](https://github.com/jmcorgan/fips/issues/125))

- A beacon heard just before an Ethernet interface went away no longer makes the
  node dial that neighbor on the interface it has just lost.

- The buffers for socket control messages in the UDP receive, UDP segmentation
  offload and DNS responder paths are aligned for the header they hold. They
  were byte arrays, so a build with debug assertions could panic with
  "misaligned pointer dereference".
  ([#227](https://github.com/jmcorgan/fips/pull/227),
  [@Levi0804](https://github.com/Levi0804))

#### TUN

- The queue of packets toward the host is bounded, so an embedder that stops
  reading its app-owned TUN's inbound channel no longer lets packets pile up
  in node memory without limit; the same holds for the system TUN's writer
  thread. The queue holds `node.buffers.host_channel` packets, a new setting
  that defaults to 4096 and must be at least 1. No producer waits for room: a
  packet that finds the queue full is dropped and counted in
  `Node::tun_tx().dropped()`, and the node logs "Host not reading; dropping
  packets toward it" at warn, target `fips::ipv6tun::queue`, at the first drop
  and at each doubling of the count.

- The TUN's TCP MSS clamp holds connections to what their path carries. The
  TCP MSS clamp now clamps a SYN or SYN-ACK whose TCP header follows
  Hop-by-Hop, Routing or Destination Options headers, to the same ceiling as
  one without them, so such connections no longer stall once segments reach
  full size. A SYN behind an Authentication, Fragment or ESP header is still
  left alone.

- The first packet to a `.fips` name the node's DNS responder has just
  resolved is no longer answered with ICMPv6 Destination Unreachable when the
  node is busy. The responder hands the resolved key to the node before it
  answers, but the node registered it only after any host packets already
  waiting, so the host's first packet could miss it and a TCP connect could
  fail at once. Every waiting resolution is now registered before each host
  packet is handled.

- The IPv6 adapter's ICMPv6 answers follow RFC 4443 Section 2.4. The IPv6
  adapter no longer answers an ICMPv6 error that follows IPv6 extension
  headers with another ICMPv6 error. Both checks looked only at the header
  straight after the fixed one; they now walk Hop-by-Hop, Routing, Destination
  Options, Authentication and first Fragment headers, as RFC 4443 Section 2.4
  (e.1) requires. The IPv6 adapter no longer answers an ICMPv6 Redirect with
  an ICMPv6 error, with or without extension headers, as RFC 4443 Section 2.4
  (e.2) requires. ICMPv6 Destination Unreachable to the host is now rate
  limited, as RFC 4443 Section 2.4 (f) requires, by one token bucket for the
  adapter: a burst of 10, then 10 a second. A local flood to unreachable or
  off-mesh destinations, or a lookup timeout over many held packets, drew one
  answer per packet before. Packet Too Big to the host is limited by a token
  bucket per source address, a burst of 10 and then 10 a second, as RFC 4443
  Section 2.4 (f) recommends, instead of one answer per 100 ms. The limit is
  per source while the host caches path MTU per destination, so a source that
  sent oversized packets to two destinations in quick succession was told
  about the first only, and its packets to the second were lost until it
  retried. Back-to-back oversized packets are now each answered, and a flood
  from one source is still held to the rate.

- A packet the host sends from an address other than the node's own is no
  longer forwarded into the mesh, where it was lost: the receiver rebuilds the
  header with the node's address as source, and the transport checksum then
  fails. One bound for the mesh is answered with ICMPv6 Destination
  Unreachable code 5 (source address failed ingress/egress policy) and logged
  at debug. This applies to an app-owned TUN too: an embedder must push
  packets sent from the node's address.

- An oversized packet to a destination outside `fd00::/8`, which only an
  embedder that owns the TUN can send, is no longer answered with ICMPv6
  Packet Too Big; for a multicast destination that answer carried the group as
  its source. It is now answered as undeliverable at any size: Destination
  Unreachable for a unicast destination, nothing for a multicast one.

- Packets sent to a destination while its session is being set up are no
  longer dropped without a word when that session ends. When the session's
  setup times out they are answered with ICMPv6 Destination Unreachable, so a
  connect or ping fails at once rather than waiting for its own timeout. When
  the session ends because its peer was removed or restarted, they stay held
  for the next session to that destination, and are answered once nothing can
  reach it. A host packet whose send fails on an established session, as when
  a link change loses the route to its destination, is now held while the node
  looks the route up again and sent once the route is back, instead of being
  dropped with no answer. The rest of a burst held behind a new session is
  held the same way when one of its sends fails. Packets held this way are
  answered with ICMPv6 Destination Unreachable when the lookup fails, at the
  held-packet age bound, or at once when no lookup can run. A packet held
  while its session was set up that is larger than the path the session knows
  by its release, and cannot be sent as IPv6 fragments, is now answered with
  Packet Too Big instead of being sent whole for a transit node to drop.

- The warning that the transports are too small for a 1280-byte IPv6 packet is
  now also given when an interface-bound transport binds after start and
  leaves the node short, once each time the node falls short, rather than only
  when the TUN comes up.

- On Linux, a TUN on which the kernel refuses IPv6 is now reported as "IPv6 is
  disabled", naming the setting to change, instead of failing later with a
  netlink "Permission denied" (when `net.ipv6.conf.default.disable_ipv6` is 1,
  which a new interface takes, or a reopened persistent TUN has its own
  `disable_ipv6` set) or "Operation not supported" (when the kernel was booted
  with `ipv6.disable=1`). The node still continues without a TUN. A TUN is no
  longer refused because `net.ipv6.conf.all.disable_ipv6` is 1 when the
  interface's own setting is 0, which the kernel accepts.

- The `.fips` DNS responder and `fips-gateway` judge whether a name is under
  `fips` by its labels. A single DNS label holding a dot, such as
  `gateway.fips` sent as one label, was answered as the name `gateway.fips`,
  and the gateway mapped a pool address for it; it now gets NXDOMAIN from the
  responder and REFUSED from the gateway. Names that resolvers send for
  `.fips` lookups are not affected.

- On macOS and FreeBSD, a route lookup made while setting up the TUN accepts
  only the kernel's reply to its own request. Every lookup carried the same
  sequence number, and FreeBSD can deliver a routing reply after the request
  has returned, to a routing socket opened since, so a lookup could take the
  reply to an earlier lookup that found no route and report a route that was
  present as missing. Setup then failed on an `fd00::/8` route through another
  interface with the kernel's bare "File exists", instead of naming that
  interface.

#### Routing and discovery

- A node no longer stays its own root beside a peer that offers it a path to
  a root. A path that runs back through the node can never be its parent's,
  but the root it ended at still counted as the smallest one the node knew,
  and when no other peer reached that root the node took none of them. It
  stayed cut off, with the nodes below it, until that path was replaced, or
  its peer was removed and something made the node evaluate its peers again.
  An ordinary failure led to this: when the root left while a child's link
  was silent, the node did not join the next root before the link-dead
  timeout removed the child, and a node that then had one peer left could
  stay apart until that peer next announced a change.
  The node now looks for the smallest root among the paths that do not run
  through it. After the root leaves, a node with many children can change
  parent a few more times while they settle, so flap dampening engages more
  often there; it holds back only changes made for link cost. A node that
  leaves a looping parent for a peer on a larger root counts the move in
  `parent_switches`, where it used to become root and count it in
  `loop_detected`. Nothing on the wire changes.

- With Nostr rendezvous enabled, a NAT traversal that succeeds with this
  node as the responder now clears the peer's failure streak and cooldown,
  and publishes the status change. Before, only a traversal this node began
  cleared them, so a peer that had failed earlier stayed in cooldown, and
  was shown so in the status, although a traversal between the two had
  just worked.

- A step of the system clock (an NTP correction, a manual set, a resume from
  suspend) no longer expires, retries or holds routing state or the native
  datagram API's pending flows, which are now measured on the monotonic clock.
  This covers the coordinate cache, the per-destination limits on the
  CoordsRequired, PathBroken and MtuExceeded signals a transit node sends, the
  PathBroken quorum that demotes a verified route, lookups (their retries,
  timeout, post-failure backoff, transit dedup and per-peer forward limit),
  the path MTUs lookups learn, and flows announced to a native listener and
  not yet accepted. Before, a forward step expired every cached route at once,
  retried and timed out pending lookups early, dropping their queued packets,
  dropped the path MTUs learned with those routes, let a PathBroken report go
  stale before a second link confirmed it, and discarded every pending native
  flow. A backward step kept stale routes and their verified precedence,
  stalled pending lookups, made transit nodes refuse lookups they should
  forward, suppressed routing errors for destinations signaled just before it,
  and let a stuck native flow hold its backlog slot, each for as long as the
  step. `fipsctl show cache`, `show routing` and `show native-flows`, and the
  control socket's `show_cache`, `show_routing` and `show_native_flows`,
  report each entry's age on the monotonic clock, so a step no longer changes
  it; their times are still Unix milliseconds. Nothing on the wire changes. A
  step of the system clock no longer moves the one-shot startup advert sweep
  of Nostr open discovery. The sweep waits
  `node.rendezvous.nostr.startup_sweep_delay_secs` after Nostr discovery
  starts, and that delay was measured on the wall clock, so a forward step (an
  NTP correction after boot) ran the sweep before its delay and a backward
  step held it for as long as the step. The delay is now measured on the
  monotonic clock. The advert-age filter the sweep applies stays on the wall
  clock, since advert timestamps are wall time.

#### Native datagram API

- A native API datagram within the node's payload limit but larger than
  the session's path can carry is now dropped by the sending node and
  counted in `drop_oversize` once the session has learned the narrower
  path, and so is a held datagram over the path known when its session
  comes up. Before, every such datagram was sent and dropped at the narrow
  transit for the life of the flow. The client is still not told of the
  drop.

#### Control tools

- `fipstop` displays its tables whole and keeps its place. `fipstop` keeps its
  selection and any open detail pane on the same entry when a refresh
  reorders, adds or removes rows, on the Peers, Sessions, Transports, Gateway
  and Graphs tabs. Before, the selection was a row number, so when a peer's
  LQI changed or a new session or link appeared, the highlight, the open
  detail pane and the peer Del offers to disconnect moved to whichever entry
  took that row. When the selected entry leaves the list, the selection is
  cleared and the detail pane closes. `fipstop`'s Peers and Transports tables
  show a packet count of a million or more with three significant digits and a
  suffix (`123M`, `4.29G`), so a large count is no longer clipped to its first
  digits. Before, a transport past ten million packets showed `123456789` as
  `1234567`, and a peer past a billion showed `1234567890` as `123456789`. The
  detail panes still show the whole number. The Graphs tab's by-peer list cuts
  a peer name longer than its column, so a long hostname or alias no longer
  pushes the rest of its row to the right. `fipstop` fits an 80-column
  terminal. The Peers, Sessions and Gateway tables keep the columns that fit,
  in priority order, and drop the rest, instead of shrinking every column
  until headers and values were cut mid-word (`establishe`, `Path M`, one-cell
  numeric columns); a wide terminal still shows every column. The Performance
  tab's lines drop ETX where they would run off the pane, rather than losing
  goodput and the path MTU, and the Transports table's first column holds its
  header and a tor transport's label. A name or address longer than its column
  is cut with an ellipsis rather than clipped. `fipstop`'s Performance tab
  keeps a space between each value and the next label. Before, ETX at its cap
  of 100 read as `etx: 100.00lqi:`, and a quality index of ten thousand or
  more ran into `gp:` and `mtu:`. `fipstop`'s Gateway tab shows the selected
  NAT mapping's detail when Enter is pressed on it: every field the gateway
  reports for the mapping, whole. Before, Enter opened a detail view that was
  never drawn. The mapping table shows Last Ref as a duration, where
  `31536000s ago` was cut to `31536000s ag`. `fipstop`'s Peers LQI and
  Sessions SQI columns show a value of 1000 or more rounded to a whole number.
  Before, two decimals did not fit the column and the last was lost without a
  sign, so 2100.75 read as `2100.7`. The detail panes still show two decimals.

- `show_links` reports each link's creation time in `created_at_ms`, and
  fipstop's link detail shows its age. Before, no link was stamped, so every
  link reported 0 and fipstop showed `-`. `show_bloom`'s `non_v1` counter
  counts a FilterAnnounce with a size class other than v1's, including an
  out-of-range one. Such an announce was counted as `decode_error`, so
  `non_v1` saw only a non-v1 hash count. The `invalid` counter stays and is
  always 0: no announce can reach the check it counted.

#### Examples

- The k8s sidecar example and the `sidecar-nostr-relay` example use a
  `fips.yaml` mounted at `/etc/fips/fips.yaml` as it is. Before, their startup
  scripts always wrote that file, so the custom-config recipe both READMEs
  give made the container exit on a read-only mount and replaced the mounted
  file on a writable one.

#### Documentation

- The `dns.bind_addr` entry of the configuration reference now says where a
  DNS reply that a router routes back to the node ends up: it stops at the
  node's TUN unless, on Linux with the wildcard bind, the kernel gave it the
  node's mesh address as its source.

- The design documents now cite each RFC, NIP and paper for what it says,
  credit Yggdrasil and Ironwood for what FIPS inherits from them, and list what
  FIPS changes with the precedent for each. A few internals they misdescribed
  are corrected too.

- Documents that overstated what FIPS does are corrected. Four corrections
  change what an operator should expect: `fips0` is reachable from any node
  that can route to this one, not only from direct peers, and the peer ACL
  decides only which nodes may link directly; direct peers learn a node's
  npub, transit nodes see both ends' node addresses, and Ethernet beacons,
  mDNS, BLE and Nostr adverts expose its key or npub, so FIPS is not an
  anonymity network; a native API flow on a held port is accepted from any
  node with a session, and native datagrams never pass through the TUN, so
  the `fips0` nftables firewall neither filters nor counts them; and
  `node.leaf_only` only marks the node leaf-only in its status and bloom
  reports, leaving forwarding and routing unchanged. The design and
  reference documents no longer list radio, serial or dialup transports as
  available (they are planned), the README says the Ethernet transport runs
  on Wi-Fi in infrastructure mode on Linux and macOS and that BLE is
  experimental, the mesh-operation document no longer says bloom false
  positives cannot cause loops, and the tutorials no longer write every mesh
  address as `fd97:`. `SECURITY.md` now gives <security@fips.network> as the
  address for vulnerability reports.

- The unprivileged-user guide's `ExecStartPre=` line now runs `setcap` as
  root (`ExecStartPre=+/sbin/setcap ...`). As written before, it ran as the
  `fips` user, `setcap` failed, and the service did not start. The packaged
  `torrc.fips` example now shows the Tor transport's `advertised_port`, which
  must equal the onion service's virtual port (8443 in the example) when the
  node advertises on Nostr, and `build-rpm.sh --help` lists its options
  before its environment variables. The Nostr mixnet relay example's
  troubleshooting steps now say that `docker compose down -v`, which they
  give for changing the Nym provider, also deletes the relay's `relay-data`
  volume.

### Security

#### Links and transports

- Inbound TCP connections are now also limited per source, so one host can no
  longer take every inbound slot. By default a single IPv4 address, or a
  single IPv6 /64, may hold 8 at once (`transports.tcp.max_inbound_per_source`;
  a value at or above the transport's inbound cap turns the limit off). A
  refused connection is closed at once and counted in `connections_rejected`
  and in the new `source_rejected` statistic. A node that receives inbound TCP
  through a local proxy (sslh, stunnel, a userland port forwarder) sees every
  peer arrive from the proxy's address and should raise the limit.

- A peer that completes msg1 and then never sends an authenticated frame can
  no longer make the node set up a new link for it on every msg1. Each such
  link cost a msg2, a tree announce and a stale peer entry until the link-dead
  timeout removed it. After three links in a row from one identity end without
  an authenticated frame, at one startup epoch, the node drops that identity's
  msg1s at that epoch unanswered for 30 seconds, doubling with each further
  silent link up to 10 minutes. Any authenticated frame from the identity
  clears the record. A msg1 at a new epoch (a restart) is never refused, a
  resend of the msg1 an existing link was set up from is still answered, and
  the node's own dials to the peer are unaffected. Refused msg1s are counted
  as a new `silent_backoff` handshake reject, apart from `bad_state`, and
  `HandshakeStats` and `HandshakeStatsSnapshot` gain a public `silent_backoff`
  field.

- At a link rekey, the number of forged msg2s a node reads is now limited.
  A rekey msg2 names its rekey by the index the msg1 carries in cleartext,
  so anyone who saw the msg1 could make the node read any number of forged
  msg2s, each costing a Diffie-Hellman operation, from any address. Once a
  link rekey has read and refused 8 msg2s, the node reads a msg2 for it only
  when it arrives on the peer's link, and drops the rest unread, counted in
  the `off_link` handshake statistic. The genuine msg2 from the link is
  always read, so a forger still cannot end the rekey; a peer that changes
  address during a rekey that has refused 8 has its msg2 dropped, and the
  msg1 resend draws the answer again. Each rekey attempt starts its own
  count. A first dial and an end-to-end session's rekey are unchanged, and
  nothing on the wire changes.

- A captured msg1 from a peer's earlier run no longer tears down a live
  peering when it is replayed. A handshake from a held peer at a new
  startup epoch is now answered into a pending restart held beside the
  peering, and replaces the peering, with the restart's resets of the
  tree, the filter and the end-to-end session, only once a frame under its
  session authenticates; the restart dampener is stamped then, not at the
  msg1. There is one exception: when this node's own dial to the peer
  completes at that same new epoch while the restart is pending, and this node
  has the larger node address, the node takes the pending restart at once,
  without a frame under it. The completed dial shows that the peer did
  restart, so a msg1 captured from an earlier run cannot take this path.
  Before, once the peer had been silent for 15 s, as when one or two
  heartbeats are lost, anyone holding such a msg1 could replay it from any
  address: the node tore the peering down, and the dampener it stamped
  refused the genuine peer's restart for the next 15 s. A copy of a
  restart msg1 from the pending restart's own address draws the stored msg2, a
  copy from another address draws nothing, at most eight distinct restart
  msg1s from one peer are answered within 15 s, and a pending restart that no
  frame proves is dropped at the handshake timeout. A second restart msg1 that
  arrives while the first is under 2.5 s old, as from a restarted peer that
  dials two addresses, waits for the first to be proven, and is answered at
  its resend about three seconds later if it is not.
  Nothing on the wire changes.

#### Sessions and rekey

- A forged setup message naming an established end-to-end session's peer
  can no longer hold back the session's key rotation. Such a message
  carries no authenticator, yet it took the session's one rekey slot: it
  stopped the node starting a rekey of its own and refused the peer's own
  setups until it expired 30 seconds later, and at the larger address it
  made the node give up a rekey already in flight, so one forged setup
  every 30 seconds kept a session from ever rotating its keys. A session
  now holds up to four setups it has answered (two from any one link
  peer), each for 40 seconds or until its last handshake message arrives,
  and none of them changes anything else: the node's own rekeys start on
  schedule and are never given up for a setup, and a full set refuses the
  next setup rather than evicting one. Only an authenticated last
  handshake message completes a setup, and when it meets a rekey of the
  node's own, one tie-break that both ends evaluate alike decides which
  survives. A copy of a setup already answered draws the same answer
  again. At the smaller address a setup is still refused while the node's
  own completed rekey waits for the peer, since a peer on an earlier
  release commits to the new keys on the answer. Session rekeys are now
  started by the session's own rekey machine: at the configured
  thresholds, never while a rekey of its own is in flight or waiting for
  the peer, and not within 10 seconds of a cutover or 30 seconds of
  completing a rekey the peer started; a rekey with no answer within the
  handshake timeout is given up, and the next waits one tick, doubled for
  each rekey given up in a row (at most 120 seconds at the defaults),
  plus up to 15 seconds. For sessions, a
  threshold above the largest the rekey timers take is taken as that
  largest value, which never falls due. The session counters keep their
  names: `rekey_armed` counts setups answered, `rekey_held` setups
  refused because the set is full,
  `rekey_pending` setups refused beside a waiting rekey, `rekey_expired`
  answered setups whose last message never came, `rekey_tiebreak` last
  handshake messages dropped because a completed rekey of the node's own
  waiting for the peer kept precedence, `rekey_yielded` those that made
  the node give up a rekey still in flight, and `pending_replaced` those
  that displaced a completed rekey of its own still waiting for the peer.
  No message format changes.

#### Routing and discovery

- A tree child's bloom filter that returns most of a filter this node recently
  sent it is now rejected, and the child's previous filter kept. A child's
  filter is merged into every filter the node sends, including the one to its
  parent, so a child announcing back what it was sent made the node's upward
  filter claim the whole mesh, which the false-positive cap cannot tell apart
  from an honest whole-mesh view. The check compares each announce from a tree
  child with each of the last four distinct filters sent to it, so a child
  whose view lags cannot pass by returning an earlier one, and leaves room for
  a subtree already present in what was sent. An echo of a filter older than
  those four still passes. It applies only when the filter sent has at least
  128 set bits and the child already has a stored filter, so a false rejection
  never drops a child's subtree outright; parents and non-tree peers are not
  checked. Rejections are counted as `child_role_rejected` in `show_bloom`;
  the first from a peer in each five minutes is logged at WARN and the rest at
  DEBUG. The threshold is `node.bloom.child_echo_threshold` (default 0.8; 1.0
  or above turns the check off).

- A node under `node.rendezvous.nostr.policy` `configured_only` or
  `disabled` no longer answers a Nostr traversal offer from an npub it has
  not configured for traversal; see the entry on Nostr traversal configured
  on one side only under Changed.

- With Nostr rendezvous enabled, the node checks the event id and
  signature of every peer advert, and of every inbox relay list it looks
  up for a traversal, itself, rather than relying on the Nostr client
  library to have done so. An event that fails is dropped as if no relay
  had sent it, so a forged newer advert cannot displace a genuine one in a
  lookup, hold back a stale-advert refresh, or redirect a traversal's
  offer.

- With Nostr rendezvous enabled, a peer advert endpoint that names an
  excluded address in another spelling, or a form no FIPS node publishes,
  is now refused:
  - an IPv4-mapped IPv6 address of an excluded range
    (`[::ffff:10.0.0.1]:2121`);
  - an IPv4-compatible (`[::10.0.0.1]`) or IPv4-translated
    (`[::ffff:0:10.0.0.1]`) IPv6 address, and a NAT64 address
    (`[64:ff9b::10.0.0.1]`) of an excluded IPv4 address;
  - a host whose last label is a number (`127.1`, `2130706433`,
    `0x7f000001`, `010.0.0.1`), which the system resolver reads as an IPv4
    address;
  - an IPv6 address with a zone index, `%0` included, or without brackets;
  - a host with white space, brackets that do not hold an IPv6 address,
    or `%`;
  - `localhost` or a name under it;
  - a host that is not ASCII letters, digits, `-` and `_` in labels of up
    to 63 bytes, 253 in all;
  - an address in `0.0.0.0/8`, `240.0.0.0/4` or `2001:db8::/32`;
  - a Tor endpoint that is not a version 3 onion with a port.

  Single-label names are still accepted. An advert left with no usable
  endpoint is refused, as before. The same rule now trims the node's own
  advert before it is published; no FIPS release publishes an endpoint in
  these forms.

- Under `policy: open`, a UDP or TCP host name in the advert of a node this
  node is not configured to dial is resolved before it is dialed, and
  dialed only at a resolved address the advert endpoint rule accepts for an
  IP address; a name that resolves only to loopback, private, link-local or
  another refused address is not dialed. This covers the fallback dial
  after a failed NAT traversal too. A configured peer's addresses and
  `fipsctl connect` are dialed as given.

#### Mesh firewall

- The packaged mesh firewall (`fips.nft`) has a `forward` chain that sees
  fips-gateway's port forwards, which its `input` chain never did. Port
  forwards stay open to the mesh by default; a forward can be restricted to
  chosen mesh addresses with rules in `/etc/fips/fips.d/forward/*.nft`,
  matching its target address and port. A host that kept an edited
  `fips.nft` on upgrade gets the chain only after merging in the packaged
  file.

#### Identity and config

- On Unix, `fips` or `fips-gateway` running as root without `--config` no
  longer reads a config file another account may be able to write; see the
  entry on root nodes started without `--config` under Changed.

#### Packaging

- The OpenWrt `.ipk` now records every file and directory it installs as
  owned by root. Before, each carried the user and group of the account
  that built the package, uid 1001 for the released packages, and opkg
  applies an archive's owners when it extracts, to directories that already
  exist as well. In an OpenWrt 24.10 container, installing the v0.5.4 `.ipk`
  left `/etc`, `/etc/init.d`, `/usr`, `/usr/bin` and `/lib`, and every file
  the package installs, owned by uid 1001, which no account holds on a
  stock install; an account later given that uid could have taken root.
  Installing or upgrading to a root-owned package set all of them back to
  root in the same test. An upgrade leaves alone the directories that only
  an older package carried: `/etc/hotplug.d` and `/etc/hotplug.d/net`
  (v0.5.2 and earlier) and `/etc/dnsmasq.d` (v0.5.1 and earlier) stayed
  owned by uid 1001 after an upgrade from v0.5.1. An edited
  `/etc/fips/fips.yaml`, which opkg keeps, stayed so too. Everything on a router
  from which an earlier `.ipk` was removed, and not reinstalled, keeps
  that owner too. `find / -xdev -user 1001` lists what is left, and
  `chown root:root` corrects each. The `.apk` was not affected.

#### Examples

- The Nostr relay examples' strfry listens on 127.0.0.1 only, behind the
  nginx that mesh peers reach on port 80, where before it listened on
  every interface. Its database is
  capped at 1 GiB, down from 10 GiB. Both examples' READMEs now say that
  the relay accepts writes from any mesh peer, with no allowlist or write
  policy, and that the cap bounds the disk those writes can fill.

- The Nostr relay examples build from pinned inputs. Every base image is
  pinned by digest, including the strfry image `Dockerfile.app` uses by
  default; nak is installed at 0.16.2 and checked against a pinned SHA-256,
  where the images took whatever release was latest; and the Nym client is
  checked against the SHA-256 its release publishes. nak is installed for
  amd64 and arm64 only, so the images no longer build for armhf.

#### Dependencies

- The Nostr client moves to `nostr-sdk` 0.45.7 and `nostr` 0.45.10, from 0.44.
  This clears three advisories against crates only the 0.44 client pulled
  in: RUSTSEC-2026-0243 (`nostr-relay-pool` is unmaintained; 0.45 folds it
  into `nostr-sdk`), RUSTSEC-2024-0384 (`instant` is unmaintained) and
  RUSTSEC-2026-0253 (a use-after-free in `lru` 0.16's `LruCache::pop`). It
  brings in `heapless` 0.8.0, against which `cargo audit` reports nine
  unsoundness advisories; its only user, `faster-hex`, uses it only when
  built without `alloc`, and `nostr` builds it with `alloc`.

- `tokio` moves to 1.54.2, from 1.53.1, and FIPS now requires at least 1.53.3.
  This clears RUSTSEC-2026-0386. Tokio's safe `AsyncFd` constructors could
  register a descriptor the caller does not own, breaking I/O safety. 1.53.3
  deprecates them in favor of the `unsafe` `AsyncFd::register`. FIPS now
  registers its seqpacket, AF_PACKET, UDP and link-watcher sockets through
  `AsyncFd::register`. Each of those sockets owns its descriptor for as long
  as it is registered, so behavior does not change.

- `rustix` moves to 1.1.6, from 1.1.4. This clears RUSTSEC-2026-0486, which
  concerns unsound extended-attribute functions that FIPS does not call.

## [0.5.4] - 2026-12-16

### Added

#### Packaging and Deployment

- Every release now carries `fips-<version>-source.tar.gz`, an archive of
  the tag, and the `fips` AUR package builds from it instead of GitHub's
  generated archive, whose compressed bytes are not promised stable.
- Release files will be signed from the v0.6 series on, v0.6.0's release
  candidates included. Every file attached to a GitHub release from then,
  the `checksums-<platform>.txt` files and the source tarball included,
  will have a detached OpenPGP signature beside it, named `<file>.asc`,
  made with the FIPS release signing key, and the `fips` AUR package will
  have `makepkg` refuse a source tarball the release key did not sign.
  [`docs/how-to/verify-downloads.md`](docs/how-to/verify-downloads.md)
  says how to check a download. This release and every earlier one are
  published without signatures, as are the OpenWrt packages' Blossom copies
  and the `fips-git` AUR package.

### Changed

#### Identity and config

- `node.bloom.update_debounce_ms` below 500 now runs as 500, and
  `node.bloom.max_inbound_fpr` below 0.20, at or above 1.0, or NaN now runs
  as 0.20, the default. Each replacement logs a warning at startup naming
  the key, the configured value and the value used. Before, both were used
  as configured: a debounce under 500 ms could send a peer two filter
  updates closer together than the protocol allows, a cap under 0.20
  discarded conformant peers' filters, and a cap of 1.0 or more turned the
  filter-poisoning check off. A config that still pins the cap at `0.10`,
  as the v0.4.1 release notes suggested during a rolling upgrade, or at
  `0.05`, the default before v0.4.0, now runs at `0.20`.
- An empty `node.lookup.attempt_timeouts_secs` now runs as the default
  `[3, 3, 3, 6]`, and a list longer than 255 entries runs its first 255,
  each with a warning at startup. Before, an empty list made nearly every
  lookup time out at once, and a list over 255 entries ran only its length
  modulo 256 attempts.
- `node.mmp.owd_window_size` and `node.session_mmp.owd_window_size` below 2
  now run as 2, and above 4096 as 4096, each with a warning at startup.
  Before, 0 let the one-way delay window grow with every frame received,
  and a very large value made the node panic at its first link or session.
- `node.native_api.max_flows: 0` is now refused at startup. Before, the node
  started with a native API that refused every client connect and dropped
  every arrival.

#### FreeBSD

- A package upgrade no longer stops the daemon. The running daemon keeps the
  replaced binary, and the package prints a message saying to run
  `service fips restart` (and `service fips_dns restart` if it is used).
  Before, every upgrade left the node with no daemon and without its `.fips`
  resolver drop-in, because `pkg` ended the daemon the new package started.
  An upgrade from 0.5.3 still runs 0.5.3's pre-deinstall, which stops the
  daemon, so it still needs `service fips restart`.

#### Transports

- The UDP transport's default `mtu` is now 1357 bytes, up from 1280, the
  smallest that carries a 1280-byte IPv6 packet. At the old default, IPv6
  packets of 1204 to 1280 bytes other than TCP were dropped, and the
  sending host kept resending them at the same size. A node using the
  default now needs an underlay path that carries 1385-byte IPv4 packets,
  or 1405-byte IPv6 packets; on a narrower path set `transports.udp.mtu`
  to fit. The node now warns at start-up when its transports cannot carry
  a 1280-byte IPv6 packet, naming the `mtu` needed. On a path narrower
  than that, IPv6 packets of up to 1280 bytes are now split into IPv6
  fragments rather than dropped (see TUN under Fixed).

#### Peer and link state

- The `owd_trend` a node reports in its MMP receiver reports, and shows in
  its link and session metrics, is now the one-way delay trend in µs per
  second: zero for a steady path at any send rate. Before, it followed the
  sender's frame spacing rather than the delay, and saturated when frames
  were about two seconds apart. No node acts on the value.

#### Routing and discovery

- A node no longer logs a warning when the bloom filter it sends a peer is
  above its own `node.bloom.max_inbound_fpr`. The receiver's cap alone
  decides whether a filter is kept, as before.
- The coordinate hint refusal reasons in the debug log are now
  `foreign-root` and `over-hint-budget`, like every other log reason, in
  place of `foreign root` and `over link peer's hint budget`.
- The default `node.lookup.attempt_timeouts_secs` is now `[3, 3, 3, 6]`,
  still four attempts in 15 s. With the old `[1, 2, 4, 8]`, attempt 2 left 1
  to 2 s after attempt 1, inside the 2 s `forward_min_interval_secs` of
  every transit that had forwarded attempt 1, so it was dropped there. A
  lookup lost past the first hop then waited for attempt 3. The first retry
  after a lost lookup now comes at 3 s instead of 1 s. A node warns at
  startup when a configured entry other than the last is not longer than its
  `forward_min_interval_secs`. Only the originating node needs the new
  default.

#### Library

- Some public items of the `fips-mesh` library changed in ways that stop a
  crate using them from building, though Cargo treats 0.5.3 to 0.5.4 as a
  compatible update. `IdentityError` gains `NonCanonicalNpub`, returned by
  `decode_npub` for an npub that is not in its NIP-19 form.
  `DropReason` and `DropCause` in `fips::native` gain `PeerShare`, and
  `OverlayTransportKind` in `fips::nostr` gains `Unknown`; none of these
  enums is `#[non_exhaustive]`, so an exhaustive match needs a new arm.
  `BloomState::next_sequence` now takes the peer's `NodeAddr` and a floor.
  On Linux, `fips::gateway::nat::NatManager::new` takes the daemon's TUN
  interface name between the LAN interface and the pool, and
  `fips::gateway::dns::run_dns_resolver` and `fips::gateway::dns::serve`
  take it as a new last parameter, `mesh_if: String`.
  `fips::gateway::nat::NatError` no longer converts from
  `rustables::error::BuilderError` or `rustables::error::QueryError`, since
  the gateway no longer uses `rustables`; code that turns those errors into a
  `NatError` with `?` or `.into()` needs its own conversion.
  `EthernetStats` and `EthernetStatsSnapshot` gain the public field
  `group_drops`, `BleConnection` gains `held_from` and `proven`, and on
  Linux the `MappingCreated` variant of `fips::gateway::pool::PoolEvent`
  gains `ready`, so code that builds one of these with a literal, or
  destructures it without `..`, needs the new fields.

### Deprecated

#### Gateway

- `gateway.conntrack.*` is deprecated and is removed in 0.6.0. The settings
  never had an effect: the gateway does not change the host's conntrack
  timeouts. A config that sets them still loads, and the gateway warns at
  start naming each key set. The library type `ConntrackConfig` is marked
  deprecated.

### Fixed

#### Identity and config

- A start that changes the node's identity now says so in its log, naming
  the old npub as `previous_npub` and the new one as `npub`. An ephemeral
  start that moves `fips.key` aside to `fips.key.unused` warns "Node identity
  changed" and names the npub that key holds. A persistent start that finds
  no key file and generates one while `fips.key.unused` is present warns the
  same way, names that key's npub and says how to return to it, including
  when the new key cannot be saved and the node falls back to an ephemeral
  identity. When only `fips.pub` names another npub, the start logs it at
  info instead, since every ephemeral start writes `fips.pub` and switching
  an ephemeral node to persistent always finds one. Before, the only sign was
  a new npub turning up at the node's peers, where ACL rejections and hosts
  entries that no longer resolved read as an attack or a network fault.
  Anything in `fips.pub` that is not an npub is logged as "unreadable", so
  an nsec put there by mistake does not reach the log. (#187,
  [@Origami74](https://github.com/Origami74))
- A node now takes a peer's npub in any letter case, and only in its NIP-19
  form. A `.fips` name whose npub is in mixed case, as a resolver that
  randomizes query-name case sends it, now resolves instead of getting
  NXDOMAIN. A peer configured by its npub in upper case is now reached
  through Nostr rendezvous, and open discovery recognizes it as configured
  instead of queueing it as an unknown peer. An npub with a bech32m checksum
  or non-zero padding bits used to name the same key; it is now refused
  everywhere a node or `fipsctl` reads an npub.

#### Gateway

- When `fips-gateway` stops, it waits at most one second for its DNS
  resolver and its periodic task to finish, then ends them and goes on to
  remove its routes and NAT state. Before, it waited for them without a
  limit, and a resolver waiting on a silent upstream server held the stop
  for up to five seconds. If the periodic task has to be ended, the gateway
  skips its final state save and keeps the state from the last periodic
  save.
- `fips-gateway` uses the daemon's `tun.name` for its TUN instead of `fips0`.
  With any other name it exited at start saying `fips0` was missing; it now
  finds the TUN, matches its NAT and firewall rules against it, and refuses
  DNS queries arriving on it. The gateway now waits up to 30 seconds for the
  TUN itself, so the packaged systemd units and the NixOS module no longer
  wait for `fips0` before starting it, and the OpenWrt init script waits for
  the configured name.
- `fips-gateway` warns at start when `proxy_ndp` is off for all interfaces
  and for its LAN interface. LAN hosts that reach pool addresses on-link
  need it, and without it they got no answer and no message said why.
- The gateway's start-up check that the daemon's resolver answers accepts
  only an answer to its own query from the configured upstream. A stray
  datagram reaching it while the resolver was down let the gateway start
  instead of exiting to be restarted.
- `fips-gateway` warns at start, naming the forward, when a
  `gateway.port_forwards[]` target is routed out of the daemon's TUN rather
  than a LAN interface. Such a forward loaded and was logged as applied, but
  traffic from the mesh forwarded back into the mesh is dropped, so it never
  carried a connection.
- A gateway start that finds its pool route already present, left by an
  earlier run that crashed or was killed, now takes it over, so its clean
  stop removes it. The gateway also removes proxy NDP entries inside the
  pool left by such a run, at start and at stop. Before, the host kept
  claiming the old pool range after the gateway was stopped.
- The gateway's DNS resolver answers queries side by side, with up to 64
  `.fips` queries waiting on the daemon at once. An upstream that does not
  answer one query no longer delays every other LAN lookup by up to 5 s
  each. A `.fips` query that arrives while 64 are waiting gets `SERVFAIL` at
  once.
- The gateway adds and removes proxy NDP entries off its main loop, at most
  eight at once, so a burst of new `.fips` names no longer holds other
  queries' answers back while the entries are changed. At a stop, changes
  still running after the one-second bound are abandoned and their `ip`
  processes killed before the cleanup.
- The gateway answers a new `.fips` name with its pool address only once the
  address's NAT rules are in place and its proxy NDP entry has been added.
  Before, a client that connected at once could be refused, and while the
  kernel refused NAT rebuilds every new name got an address that did not
  work. A query whose rules are not in place within 2 s gets `SERVFAIL`, and
  a repeat query waits on the same rules. The wait includes the proxy NDP
  add, so where `ip -6 neigh` is slow (about half a second per change) the
  names of a large burst beyond the first 30 or so get `SERVFAIL`, and a
  repeat query answers once their entries are in.
- After a crash restart, a gateway whose free pool addresses all lie past
  its last saved state writes its state as soon as it refuses a new `.fips`
  name for want of that write, so the next new name gets an address. Before,
  new names were refused until the next periodic save, up to 10 s later.
  The name that was refused still gets no address.
- The gateway's periodic conntrack read keeps only entries in its pool
  prefix. Before, it recorded every IPv6 connection on the host every 10 s,
  so on a host that also routes other IPv6 traffic its memory and time grew
  with all of it. The result is unchanged.
- `fips-gateway` no longer depends on the `rustables` crate. The gateway
  encodes the same nftables netlink messages itself and installs the same
  rules. Building from source on Linux no longer needs `libclang`, and the
  AUR packages no longer need `clang` to build.
- A gateway with more than about 2340 distinct mapped mesh addresses now
  installs all of them in its mesh-source set. Before, the set was cut
  short or left empty.

#### Linux packages

- `fips-dns-setup` no longer waits for `fips0`, so on a host whose TUN has
  another name it no longer times out, and upgrading such a host no longer
  leaves the package half-configured with apt exiting 100. Its per-link
  `resolvectl` backend is removed: it could be reached only if
  systemd-resolved started during the script's run, and then pointed
  resolved at an address the daemon does not listen on.
- An upgrade or reinstall no longer re-enables a `fips-dns.service` the
  operator disabled. `fips-dns` is enabled on first install, and on an
  install after a remove only if it was enabled when it was removed.

#### Package builds

- The macOS, FreeBSD and tarball package scripts take the binaries from
  cargo's target directory, honoring `CARGO_TARGET_DIR` and
  `build.target-dir`. Before, they copied from `target/release`, so a moved
  target directory packaged stale binaries or failed.
- Building the AUR package no longer fails in `check()` on a kernel built
  with `HZ=300`, Arch's default. A native API unit test expected a 1.5 s
  socket timeout to read back exactly, and such a kernel rounds it to
  1.503 s. (#197, [@Origami74](https://github.com/Origami74))

#### OpenWrt

- `.apk` packages are now uploaded to Blossom and announced on Nostr relays
  on a release, as `.ipk` packages already were. Every upload had been
  refused for its content type, without failing the release run.
- `fips-gateway` waits up to 30 seconds for the daemon's TUN before it
  starts, so its first start after a package upgrade no longer fails and
  leaves the gateway down until procd restarts it.
- Starting `fips-gateway` no longer replaces an IPv6 address set on the LAN
  (`network.lan.ip6addr`); the gateway's prefix is added only to a LAN with
  none. Stopping it puts back the LAN's `ra_default` as it was, instead of
  deleting it. The pool route and its router advertisement follow
  `gateway.lan_interface`, including a VLAN device such as `br-lan.3`,
  instead of always using `br-lan` and `lan`.
- Turning `fips-gateway` off with `stop` and then `disable` straight after
  it, as on one command line, now deletes the gateway's LAN address
  (`network.lan.ip6addr`), and so does removing the package. Before,
  `disable` found the gateway still exiting, kept the address, and no later
  stop came to delete it. On OpenWrt 23.05 and 24.10 the address usually
  stayed. A `disable` straight after a `stop` now waits up to 10 seconds for
  the gateway to exit. A router an older package left the address on still
  needs it deleted by hand.
- The package's setup now checks its save of `/etc/config/dhcp`, made on
  every install and upgrade to register the `.fips` forwarding with
  dnsmasq, the way it checks its firewall save. On a full overlay
  `uci commit` can exit 0 after cutting the file short, which broke DHCP
  and DNS on the router at the next dnsmasq reload with nothing said. The
  setup now warns and names `/tmp/fips-dhcp.uci`, a copy that restores the
  file, or says the forwarding was not registered when the save failed
  with the changes still staged.
- On OpenWrt 22.03 and 23.05, which have no `/run` on a booted router, the
  init script created `/run/fips` in flash, where it outlived a reboot. The
  init script now mounts a tmpfs at `/run` when `/run` is neither a link nor
  a mount point, so the control socket's directory is in memory on every
  release.
- `fipstop` on an OpenWrt router no longer says every listener on `fips0`
  is exposed. The package filters `fips0` with fw4's `fips` zone rather
  than an `inet fips` table, and the listener panel read only that table.
  A TUN handed to the zone now counts as an active firewall; its listeners
  read `unknown`, since the zone's own rules are not read.

#### Windows

- `fips --install-service`, and so `install-service.ps1`, now repoints an
  existing `fips` service registration at the installed `fips.exe` with
  `--service`, keeping its start type and account, and says "updated".
  Before, a service registered from another folder kept starting that
  folder's `fips.exe` after an install. The service commands it, the script
  and the ZIP README print are now `sc.exe`: in PowerShell a bare `sc` is the
  Set-Content alias.
- A Nostr NAT traversal no longer gives up within milliseconds when one of
  its punch targets answers with an ICMP port-unreachable. The punch attempt
  keeps listening through a failed receive until it adopts an address or
  its timeout passes, and the traversal socket no longer reports a
  port-unreachable as a failed receive. A STUN server whose port is closed
  is now waited out for its timeout before the next one is tried, as on
  other platforms.

#### Examples

- The Kubernetes, Nostr relay and Nostr mixnet relay example images no
  longer fail to build. The first two compiled FIPS without the D-Bus
  headers its Bluetooth LE dependency needs on glibc Linux. The mixnet
  relay's strfry stage could not create the directory it collects strfry's
  libraries in, since the strfry image runs as an unprivileged user; the
  stage now runs as root.

#### Peer and link state

- At `max_peers`, a msg1 from a node this node is itself dialing is dropped,
  as from any other node it does not hold. Before, the node answered it with
  a msg2 and then refused the peer, and the dialer's link went unanswered
  until its link-dead timeout. When the msg1 came from the address being
  dialed, the dial also lost its address mapping.
- When crossed dials move a link onto the other session, the link's MMP
  receive state starts again with the new session, as at a rekey. Before,
  until the new session's frame counter passed the old one, receiver
  reports sent to the peer carried the replaced session's highest counter
  and counted every new frame as reordered.
- The MMP receiver reports' cumulative reorder count now stops at its
  32-bit maximum. Before, it wrapped to a small number, and the peer
  dropped that report and every later one as stale.
- The smoothed ETX and its trend move once per receiver report, as their
  smoothing factors intend. Before, each report moved them twice. Routing
  uses the unsmoothed ETX and is unaffected.
- A configured peer with `auto_reconnect: false` that never connects is now
  given up after `node.retry.max_retries` retry rounds. Before, it was
  redialed every `node.retry.max_backoff_secs` for as long as the node ran,
  because `max_retries` never applied to a configured peer. Retries and
  their backoff now advance once per dial round, however many addresses the
  peer has, so a peer with several addresses backs off at the same pace as
  one with a single address. A peer-list update that changes a peer's
  `auto_reconnect` while a retry is pending applies to that retry. A peer
  with `auto_reconnect: true`, the default, is still retried without limit.
  With `max_retries: 0` a failed dial schedules no retry for any peer, while
  a peer with `auto_reconnect: true` removed as link-dead is still redialed,
  without backoff. (#212, reported by
  [@btcforplebs](https://github.com/btcforplebs))

#### Transports

- A UDP peer configured by hostname is now dialed at the first address the
  resolver returns in the transport socket's own address family, and at the
  resolver's first answer only when none is in that family. Before, the
  transport always took the first answer. On a DNS64/NAT64 network, such as
  an IPv6-only mobile carrier, a name with only an A record resolves with a
  synthesized AAAA first, so a transport bound to `0.0.0.0` failed every
  send to that peer with "Address family not supported by protocol" and
  never linked. The IPv4 address is then reached through the platform's
  464XLAT (CLAT on Android), which is how the fix was confirmed on such a
  carrier. On an IPv6-only network without one an IPv4 socket still cannot
  reach the peer, and the transport has to be bound to `[::]` to link. A send
  from an IPv4 socket to an IPv6 address is now refused with an error that
  names both families and the bind address. (#204,
  [@fr34aky](https://github.com/fr34aky))
- On Linux, macOS and FreeBSD, a frame to a UDP next hop larger than the UDP
  MTU is refused on the encrypt-worker send path as on the inline one. A
  transit node forwarding onto a smaller UDP link now signals `MtuExceeded`
  to the source instead of sending the frame oversize and counting it as
  forwarded. The node's own link messages are held to the UDP `mtu` the
  same way. A frame slightly over it used to get through, so on a UDP
  transport with `mtu` below 1,071 bytes bloom filters (`FilterAnnounce`)
  no longer reach UDP peers; keep `transports.udp.mtu` at 1,071 or above.
- With `transports.udp.mtu` set above 1600 on both ends, frames over 1600
  bytes from a peer now arrive whole once its per-peer connected socket is
  in use. Before, that socket read at most 1600 bytes whatever the MTU, so
  larger frames failed authentication and were lost while the link stayed
  up. On every receive path, a datagram longer than the receive buffer is
  now dropped and counted in the UDP transport's new `recv_truncated`
  counter (`fipsctl show transports`), not passed on cut short and counted
  as a receive. The buffer is the local MTU plus 100 bytes, and at least
  1600 on a connected socket. Peers whose MTUs differ by more than that see
  this counter rise.
- TCP, Tor and Nym links no longer reset or drop on frames they should
  carry. On Linux, a frame above the local MSS but within the configured
  `mtu` used to reset a TCP link, as over WireGuard, Tailscale or an
  MSS-clamping middlebox. Between two peers configured with different `mtu`
  values, every frame between the two values from the larger end used to
  reset a TCP link, and the first such frame was refused and dropped a Tor
  or Nym connection, including a Tor or Nym end that dials a TCP peer. A
  TCP, Tor or Nym receiver now accepts frames up to 65535 bytes whatever its
  own `mtu`, so a peer that upgrades receives frames up to its peer's value.
  The largest frame a peer can make the receiver allocate for rises from
  the local `mtu` (1400 bytes by default) to 64 KiB.
- On Linux, an Ethernet transport whose interface is deleted and recreated,
  as an OpenWrt network or wifi reload does, rebinds to the new interface
  within about five seconds. Before, the node kept beaconing but formed no links
  until it was restarted, and with `announce` off nothing recovered.
- An Ethernet transport now drops frames whose source MAC is a multicast
  or broadcast address, counting them in a new `group_drops` counter, and
  refuses to send to such an address. Before, a forged beacon from one could
  make a node with `auto_connect` send its handshake to the group address.
- On macOS, an Ethernet transport receives through a 512 KiB BPF buffer, the
  kernel's default maximum (`debug.bpf_maxbufsize`), instead of the 4 KiB a
  new BPF descriptor gets. The 4 KiB buffer held two or three full frames, so
  the kernel dropped most of any burst before the transport read it: a peer
  sending to a Mac over Wi-Fi got about 10 Mbit/s through with half of it
  lost, and TCP fell to 3-5 Mbit/s, on a link that carried 69 Mbit/s of plain
  IP. The same link now carries 50 Mbit/s with no loss. Each Ethernet
  transport on macOS takes about 1 MiB more kernel memory and 1.5 MiB more
  process memory. (#202, [@Origami74](https://github.com/Origami74))
- On macOS, an Ethernet transport no longer reads back the frames it sends.
  Each sent frame was parsed, dispatched and counted as received, so on a
  busy link the receive counters showed about the sum of both directions. A
  kernel that refuses the setting gets a warning naming the interface, and
  the transport keeps working.
- On Linux, starting the BLE transport no longer unpairs the host's
  Bluetooth devices. Scan start removed every device BlueZ had cached on
  the adapter, which deletes pairing keys, trust and block settings and
  drops a live connection, so starting a node unpaired keyboards, headsets
  and other devices. It now removes only devices that are not paired,
  trusted, blocked or connected.
- On Linux, a BLE dial uses the address type BlueZ reports for the peer, so
  a peer advertising from a random address (a BlueZ host with privacy
  enabled, or Android) can be dialed. Before, every dial used the LE
  public address type. A peer BlueZ has no record of is still dialed as
  public.
- A BLE peer that refuses the connect, never answers it, or fails or
  stalls the key exchange is no longer dialed on every send to it. Every
  send to an address with no connection started a dial, so a node
  retrying a handshake dialed such a peer about once a second for as
  long as it kept trying; on an Android tablet a run of these ended with
  the Bluetooth controller timing out and Android restarting the
  Bluetooth process. A failed dial now holds off the next one to that
  address, doubling from 1 s to 60 s, and a dial whose key exchange
  completes clears it. An inbound link or a scan probe that reaches the
  address does not clear it, so the next dial there can wait up to 60 s. A
  peer that completes the key exchange and then closes the link, or whose
  link our own pool declines, is still dialed on every send, as before.
  The scan loop's probes keep their own retry book. A send during the key
  exchange no longer starts a second dial to the same address. (#210,
  [@Origami74](https://github.com/Origami74))
- A BLE address whose dial fails at once (an adapter that is off, or a
  Bluetooth stack restarting) is no longer left reading as connecting.
  Before, such an address could be left that way and was then never dialed
  again until the transport restarted.
- A BLE channel whose key exchange completed but that never carries a
  handshake is now closed once the handshake timeout
  (`node.rate_limit.handshake_timeout_secs`, 30 s by default) has passed
  since it was admitted, or since the node last had a handshake or link on
  it. Before, it kept its pool slot and adapter connection until the radio
  link dropped or a newcomer evicted it, so with
  `transports.ble.max_connections` above what the adapter can hold, devices
  in range that never handshake could keep honest peers off BLE. A link on
  which a handshake has completed is kept, as before.
- A BLE link's MTU is now reported as the link's own while a send to that
  peer is waiting on a slow L2CAP write. Before, it was reported as the
  configured `transports.ble.mtu` (2048 by default) for as long as the
  write waited, and the node could advertise a path MTU larger than the BLE
  hop carries, so peers sent frames that were dropped.

#### TUN

- On Linux, the `fd00::/8` IPv6 policy rule is removed when the node stops,
  and is added with `suppress_prefixlength 0`, so a rule left by a crash no
  longer sends other ULA traffic, such as Tailscale's `fd7a:115c:a1e0::/48`,
  out the default route. Startup replaces a rule left by an earlier
  version.
- The first TCP connection to a new destination across a link narrower
  than 1280 bytes no longer stalls. The node clamped the connection's SYN
  for a 1280-byte path before discovery had learned the narrower one, so
  the far end sent segments the narrow link could not carry. A SYN or
  SYN-ACK held until its session is established is now clamped again when
  it is sent, with the path MTU discovery returned, on an app-owned TUN as
  well as a system one.
- IPv6 packets of up to 1280 bytes on a path that cannot carry 1280
  bytes are no longer answered with a Packet Too Big below 1280, which
  hosts ignore, so they are no longer lost for good, including on TCP
  connections a server accepted with SYN cookies. The node that reads
  such a packet from its TUN now splits it into IPv6 fragments that the
  destination host reassembles. When the narrow link is beyond the
  node's own transport, oversized packets sent before the narrow link's
  `MtuExceeded` (or the destination's `PathMtuNotification`) arrives are
  still lost there, as before, and the ones after it are fragmented. No
  other node needs upgrading. A packet over 1280 bytes on such a path
  is now answered with a Packet Too Big reporting 1280.

#### Sessions and rekey

- A lowered path MTU estimate recovers. After a path MTU decrease, a
  destination's later report of the value it had been raising towards is
  accepted again after the usual three reports; before, the estimate stayed
  at the lowered value. An estimate lowered to a new first hop's smaller
  link MTU after an accepted increase rises again when the destination
  reports the higher value; before, it stayed at the lowered value until the
  session was rebuilt.
- The spin-bit round-trip time keeps working after a rekey, on links and
  sessions. Before, it went silent until the new session's frame counter
  passed the old session's highest.
- A destination whose observed path MTU falls below the value it last
  reported now notifies the source at once. Before, it compared against its
  own estimate for the reverse direction, so on an asymmetric path a real
  decrease could wait a full notification interval, and an increase could
  be sent as urgent.
- The TCP MSS clamp for a destination is released when a session a probe
  opened ends and when a peer restart replaces the session. Before, the
  clamp stayed at the lowered path MTU until some later event released it.
- The node a `fipsctl probe` reached can still reach this node over the
  session the probe opened. Before, the probe removed its own end of the
  session when it finished while the other node kept its end, so
  everything that node sent on it was dropped here, its pings were lost
  and its own probes of this node ended `rtt no_report`, until a new
  session replaced it, up to about two minutes later. A session the probe
  opened is now left for the session idle timeout to close on both nodes:
  until then `fipsctl show sessions` lists it, a second probe of the same
  node finds it already up, and the report's `cleanup.left_intact_reason`
  is the new value `idle_timeout`, with
  `cleanup.session_created_and_torn_down` false. A probe whose handshake
  did not complete still removes its session, unless the other node was
  opening a session to this node at the same moment; that session is now
  kept and completes, where before it was dropped here, and the report
  gives `left_intact_reason` `replaced`.
- On the pending-session path, a decrypted frame too short for its inner
  header is dropped, as it already was on the main path. Before, it was
  counted in the link statistics and could move the peer's address.

#### Routing and discovery

- On macOS, a daemon that moves to another network without a restart
  answers LAN mDNS queries again. mdns-sd left the IPv4 mDNS group by the
  old address, which macOS took as a different interface's membership, and
  a join that failed was never retried, so the responder stopped answering
  on the new network until the daemon restarted. mdns-sd 0.22.1 fixes both
  (keepsimple1/mdns-sd#543 and keepsimple1/mdns-sd#523); fips now depends
  on 0.22. (#219, [@Origami74](https://github.com/Origami74))
- The LAN mDNS advert now lists only the address families the advertised
  UDP socket receives: IPv4 for an IPv4 bind, IPv6 for a `[::]` bind with
  `IPV6_V6ONLY` set (the default under `net.ipv6.bindv6only=1`, as on
  FreeBSD and many OpenWrt builds), and both for a dual-stack `[::]` bind.
  Before, it listed every interface address, so a peer could dial an
  address the node never answers on and rotate through them before
  resolving again. `LanRendezvous::start` is unchanged; the new
  `LanRendezvous::start_with_families` and `AdvertFamilies::of_socket`
  take the families (#207, [@Origami74](https://github.com/Origami74)).
  The advert also now names a UDP transport that accepts inbound
  handshakes. Before, the lowest-id UDP transport was advertised even when
  it was `outbound_only` or had `accept_connections: false`, so LAN peers'
  first dials were refused. A node whose UDP transports all refuse inbound
  handshakes now advertises nothing and still browses for LAN peers and
  dials them. `LanRendezvous::start` and `start_with_families` are
  unchanged; the new `LanRendezvous::browse_only` and
  `LanRendezvous::advertised_port` serve this.
- On macOS with a VPN up, the node no longer warns that interface prefixes
  are unreadable and that private traversal candidates and mDNS targets
  will be refused. A VPN `utun` interface's netmask reads as prefix length
  0 and is discarded, while the other interfaces read correctly and nothing
  was refused. The warning now appears only when the read failed or left no
  usable prefix, and a discarded prefix is logged at debug level.
- When no peer with a round-trip measurement reaches the smallest visible
  root, a node now adopts that root through an unmeasured peer, and on
  losing its parent it takes such a peer rather than making itself root.
  Before, a node in MMP mode `minimal` that was the only link between two
  parts of a mesh left them on separate roots, and a newly connected peer
  on a smaller root was not adopted until its first measurement.
- FIPS nodes now read each other's kind 10050 inbox relay lists. FIPS
  publishes `r` tags and the lookup kept only `relay` tags, so every list
  read as empty and peers' inbox lists never took part in signal relay
  selection. The list is now published again every 24 hours, so a node up
  longer than 30 days stays inside its peers' lookup window.
- When a node's parent announces a path to the root that runs back
  through the node, the node now takes a loop-free parent on the same root
  if it has one, instead of making itself root. Before, a parent-switch
  hold-down still in force, or a loop-free peer that did not clear the
  switching margin, left the node root although that parent was available.
  The move counts in `parent_switches`, so `loop_detected` in
  `fipsctl show tree` and `fipstop` now counts only loop drops that leave
  the node root.
- A loop drop that leaves the node root now refreshes the bloom filters it
  sends its peers. Before, its peers kept filters built for the old tree
  until some other change refreshed them.
- A stale or reordered tree announce no longer changes the tree position
  shown for its sender. A parent update that changes only its sequence no
  longer drops the cached coordinates of this node's descendants or clears
  lookup backoff. The parent switch hold-down now runs from the last change
  of parent, so upstream churn no longer keeps a node from moving to a
  better parent.
- A very large `node.lookup.attempt_timeouts_secs` entry no longer
  overflows the lookup retries, the probe's discovery budget or `fipsctl`'s
  probe wait, and a very large `fipsctl probe --timeout` no longer
  overflows either. Before, a debug build panicked and a release build
  gave up at once.
- A FilterAnnounce or TreeAnnounce the link refuses as too large for its
  MTU is now reported once per peering as a warning naming the link MTU and
  the frame size. Before, it was reported only at debug level on every
  retry.
- With Nostr rendezvous enabled, out-of-range timestamps from a responder no
  longer overflow the clock-skew estimate, which panicked the traversal
  task in a debug build. An advert endpoint of a transport kind the node
  does not know is ignored and the rest of the advert used; before, the
  whole advert was rejected.
- The STUN client retransmits a binding request within its deadline, so one
  lost request no longer loses that server for the observation. It offers
  local candidates only in its socket's address family, and reaches a STUN
  server at an address of that family; before, an IPv4 socket offered IPv6
  interface addresses and could try an IPv6 server address first.
- Two nodes that pick each other as parent across a link that has gone
  silent, each on the other's coordinates from before the silence, no
  longer hold that loop, with the nodes below them cut off from the root,
  until the link carries frames again or is declared dead. A new parent
  now has to send a frame within one heartbeat interval plus the longest
  MMP report interval of the switch (15 s at defaults). If it does not, the
  node switches to another candidate, chosen as on parent loss and not
  held back by the parent switch hold-down or flap dampening, and keeps the
  silent peer out of parent candidacy until a frame from it arrives or it
  is removed. A node with no other candidate keeps its parent, and a peer
  kept out is still taken when no other candidate reaches the smallest
  root the node sees, so no node becomes root because of it.
- A transit no longer answers an undeliverable routing signal with another
  routing signal. A CoordsRequired, PathBroken or MtuExceeded it cannot
  route, or cannot fit on the next link, is dropped and counted in the new
  `signal_undeliverable` key under `error_signals` in `fipsctl show
  routing`, the control socket's `show_routing` response and fipstop.
  Before, the transit sent a signal about it to the node that emitted the
  first one, which normally dropped it as unbound.

#### Native datagram API

- `ce_received` now counts congestion-marked datagrams delivered to native
  API ports, not only those for the IPv6 port.
- A native API refusal now echoes at most 512 bytes of the client's text,
  so a long bad command no longer draws a reply so large that a macOS
  local socket splits it and the daemon drops the connection.
- Sessions started by a native API flow toward a new destination now go
  through session admission: the `node.limits.max_sessions` cap, and the
  half-open share (half of it). Before, a client opening flows to many
  reachable destinations could grow the session table past the cap, after
  which the node refused new inbound peers and TUN destinations until the
  extra entries timed out. A datagram refused this way is dropped and
  counted in the new `native` counter `drop_not_admitted`. The session
  counters `table_full` and `half_open_full` say which limit refused.

#### Control tools

- The daemon and gateway control sockets bound a request while reading it,
  so a request over the 4 KB cap is refused as too large as soon as it
  passes the cap. Before, the cap was checked only after a whole line had
  arrived, so a local client sending a long request with no newline had all
  of it held in memory until the read timed out or the client closed the
  connection.
- `fipstop` no longer panics when it shortens a hex field whose cut falls
  on a non-ASCII character.
- `fipsctl probe` reports `sub_millisecond`, not `bad_timestamp_echo`, for a
  path under 1 ms such as loopback, a same-host mesh or a fast LAN. Each end
  truncates its timestamps to whole milliseconds, so such a path can give a
  round-trip sample of -1 ms, which was counted as a failed timestamp echo:
  one such sample among the 0 ms ones turned the verdict into an anomaly,
  and the verdict changed from probe to probe with clock phase. The rtt
  stage's `zero_samples` and `arith_failures` counts in `--json` change the
  same way.
- `show_tree` reports `distance_to_us` as `null` for a peer whose
  coordinates are under another root. Before, it reported
  18446744073709551615, which JSON readers limited to 64-bit signed integers
  (jansson, many `jq` builds) refuse, losing the whole reply during
  convergence and root partitions. `fipstop` shows `-` for it.
- `fipsctl probe` toward a destination that would need a new session now
  fails its session stage with "session not admitted (table full or
  half-open share used up)" when session admission refuses. Before, it
  opened the session anyway, past `node.limits.max_sessions`.

#### Library

- `ReplayWindow::accept` no longer panics on a counter `REPLAY_WINDOW_SIZE`
  or more below the highest it has seen; it leaves the window unchanged, as
  `check` already refuses such a counter.
  `CipherState::decrypt_with_counter` and `decrypt_with_counter_and_aad` now
  refuse a ciphertext larger than `MAX_MESSAGE_SIZE` with `MessageTooLarge`,
  as the encrypt side does. The node itself never reached either; only a
  program using the `fips-mesh` library directly could.
- On musl builds, binding the control, native API or gateway control socket
  no longer uses `getgrnam`, whose unlocked static buffer could be freed
  twice when two binds ran on different threads at once, corrupting the
  heap. A program running several nodes in one process could crash; glibc
  builds were unaffected.

#### Documentation

- Reference and design documents that disagreed with the code are
  corrected: wire sizes, traversal signaling, advert withdrawal, the
  spanning tree, bloom filters, forwarding, path MTU, FSP restart handling
  and how link rekey messages are sent. Four corrections change what an
  operator should expect: a declared UDP instance listens on
  `0.0.0.0:2121` by default unless `outbound_only` is set, the debug
  `inject` command can write into any flow on the node, Tor `control_port`
  mode runs no inbound onion service, and `fipsctl` exits 2, not 1, for a
  usage error its argument parser catches (an unknown command or option, a
  missing or malformed argument).
- The OpenWrt gateway documents and init script comments no longer say the
  gateway advertises its pool through a `route6` entry. LAN clients reach
  the pool by the default route odhcpd advertises, with `ra_default` set to
  2, and the gateway adds a kernel route for the pool on the LAN device.
- The Nostr relay examples no longer suggest `FIPS_UDP_MTU=1280`, at which
  IPv6 packets of 1204 to 1280 bytes have to be split into IPv6 fragments;
  they now say to keep it at 1357 or more, and still default to 1472. Also
  corrected: the address in `fips-dns-setup`'s header, the `dns.ttl`
  advice, the hostname case rule for host aliases, and the FreeBSD README,
  which said the TUN interface is destroyed when the daemon exits (the
  daemon takes it down, and the next start reuses it).
- The native API reference and the guide to writing a client in another
  language now say that pipelining `connect` or `listen` commands on one
  setup connection is not safe on macOS: any reply but the last can lose
  its descriptor before the client reads it. A client sends one setup
  command per connection, as the shipped Rust client does, or reads each
  reply before sending the next command.
- The OpenWrt documents name 25.12, the release OpenWrt currently supports,
  in place of "22.03+". Packages are still built for 22.03 to 24.10,
  best-effort, since OpenWrt no longer supports those releases.
- The gateway how-to names the lines a running gateway logs as DNS-driven
  allocations come and go, `Allocated virtual IP` and
  `Reclaimed virtual IP`, in place of `MappingCreated` and `MappingRemoved`
  lines that are never logged. The troubleshooting guide's search for
  port-forward errors now also matches the
  `Failed to install port-forward rules` line, and the gateway documents no
  longer present the `gateway.conntrack.*` keys as working overrides.

### Security

#### DNS

- The gateway's DNS listener drops queries that arrive on the daemon's TUN
  (`tun.name`, `fips0` by default), including a local resolver forwarding to
  the TUN's address. With `listen: "[::]:53"` and no mesh firewall, any
  mesh node with a session could fill the virtual-IP pool and probe
  host-map aliases.
- The daemon's DNS responder now filters mesh queries with an
  application-supplied TUN and on Windows, where it did not know the mesh
  interface. Under a non-loopback `dns.bind_addr`, a query addressed to the
  node's mesh address from another source is dropped; on Windows, a query
  from any remote `fd00::/8` source is dropped while a TUN is up, so LAN
  clients with ULA addresses go unanswered under such a bind.
- With an application-supplied TUN that carries no IPv6 address and a
  specific non-loopback `dns.bind_addr`, a LAN host forging a mesh source
  address can no longer have the responder's reply sent into the mesh. In
  that setup a ULA client reached through a LAN router is no longer
  answered.
- On a non-loopback `gateway.dns.listen`, the gateway no longer sends the
  reply to a LAN query with a forged mesh (`fd00::/8`) source into the mesh.
  LAN clients with ULA addresses are still answered.

#### TUN

- The daemon no longer deletes (Linux) or brings down (macOS, FreeBSD) an
  existing interface named `tun.name` at startup. A mistyped name, a second
  daemon, or any local user under the `setcap` deployment could delete a
  bridge, a WireGuard link or a NIC, or take the TUN from a running daemon.
  On Linux an existing TUN that no process holds is reused, with the
  previous run's mesh address and route removed first; anything else is
  refused with an error naming it, and the node runs without a TUN.

#### Control tools

- `fipsctl` and `fipstop` check which account serves the control socket
  before sending anything, including a path given with `-s`, and talk only
  to a server running as root, as their own user, or as the `fips`
  account. Membership of group `fips` is not enough. A refusal names the
  path and the server's uid. A client in a user namespace that does not
  map the daemon's uid, such as a rootless container reaching the host's
  socket through a bind mount, sees the overflow uid and refuses the
  daemon; run the client outside the namespace. On Windows the clients
  connect over TCP and make no such check.
- A daemon, `fipsctl` or `fipstop` running as root always uses
  `/run/fips/control.sock`, or `/var/run/fips/control.sock` on macOS and
  FreeBSD when `/run/fips` is absent, and never falls back to
  `$XDG_RUNTIME_DIR` or `/tmp`. The same holds for the native API socket
  and for the gateway socket `fipstop` reads. Before, a root `fipsctl` run
  after the packaged daemon stopped, when systemd had removed `/run/fips`,
  could connect to `/tmp/fips-control.sock`, which any local account could
  have bound first. Runs that are not root keep the XDG and `/tmp`
  fallbacks.
- `fipsctl` prints each control character in the daemon's reply strings
  as U+FFFD, so a reply cannot drive the terminal.

#### Identity and config

- On Unix, `fips` or `fips-gateway` running as root without `-c` now logs
  a warning for each config file it reads from root's user config
  directory, `~/.fips.yaml` or `./fips.yaml`, naming the file and
  `--config`. Another account may be able to write those files, and a
  config there can set anything, the node identity included. The warning
  is logged at ERROR, so a `node.log_level` set in one of those files
  cannot hide it. The search itself is unchanged, and starts that pass
  `-c`, as the packaged services do, see no warning. To start a root node
  by hand, pass `-c` with the config file to use.

#### OpenWrt

- The OpenWrt gateway tutorial no longer says the mesh firewall restricts
  who reaches a port forward. On OpenWrt a port forward is open to every
  mesh peer until fw4 rules with `src fips` refuse the others.
- An opkg upgrade from this release no longer fails when
  `/tmp/fips-prerm-upgrade` cannot be written. The package's pre-removal
  script kept its upgrade marker there, where any local account could occupy
  the name, and when the write failed the script exited before stopping the
  services, so opkg refused the upgrade. The marker now lives in `/var/run`,
  and a failed write no longer ends the script. For the `.apk` package the
  fix covers upgrades to this release and later, because apk runs the
  incoming package's pre-upgrade script. An opkg upgrade from 0.5.2 or 0.5.3
  still runs the old script: if it fails with
  `prerm script for package "fips" failed`, run
  `rm -rf /tmp/fips-prerm-upgrade && touch /tmp/fips-prerm-upgrade` as root
  and try again. A downgrade from this release to 0.5.3 or earlier
  re-enables the gateway service.

#### NixOS

- The NixOS module's service start no longer writes through a symlink
  planted at `/var/lib/fips/fips.yaml` or `/etc/fips/hosts`. Both
  directories are group-writable, so a member of group `fips` could plant
  either name as a link before the first start, and the root `preStart`
  followed it when seeding the file: a link to a root-only device node
  made the device writable by group `fips`, and a link to a directory had
  the directory's mode set to 0664. The seed now takes group and other
  write off the directory while it checks and writes, writes only when
  nothing at all is at the path, and then puts the directory's mode back.
  An existing file or symlink, the operator's included, is left alone.
  This was checked by running the module's start script, not on a NixOS
  system.

#### Examples

- The macOS WireGuard example no longer starts an ssh server or publishes
  port 2222. Its container is built on the `fips-test` image, whose ssh
  server let root log in with an empty password, and the port was
  published on every host interface. For a shell in the container, use
  `docker exec -it wireguard-sidecar bash`. The `fips-test` image no
  longer gives root an empty password, and its ssh server accepts keys
  only. The Nostr relay example images no longer install an ssh server or
  clear root's password.

#### Links and transports

- The security reference and the mesh layer design no longer say the peer
  allowlist is consulted before the handshake. The node rate-limits an
  inbound msg1, does its Diffie-Hellman operations to learn who sent it and
  builds msg2 before it applies `peers.allow` and `peers.deny`, still before
  it registers the link, gives it a session index or sends msg2, so a refused
  initiator costs the responder's handshake computation, msg2 built but not
  sent, within the msg1 rate limit.
  Both now also say that `peers.allow` alone refuses no one: only the listed
  peers are admitted when `peers.deny` holds `ALL`.
- A forged msg2 now costs a dialing node one Diffie-Hellman operation
  instead of two. Anyone who sees the node's msg1 can send msg2s naming its
  handshake, on a first dial and at each link rekey, and the node reads every
  one, because dropping the attempt on a refused msg2 would let a forger end
  the genuine handshake. The wire format and the session keys are unchanged.
  The number of forged msg2s a node reads during one handshake is still not
  limited.
- With Tor cookie authentication, the daemon no longer sends the cookie to
  the control port. It runs Tor's SAFECOOKIE exchange and sends its own
  hash only after the port has shown that it holds the cookie. A port that
  refuses the exchange or answers with the wrong hash fails
  authentication; there is no fallback to sending the cookie. Before,
  whatever answered on `control_addr`, Tor or a process standing in for
  it, received the cookie, as did anyone watching a TCP control
  connection. An active on-path attacker on a TCP control connection that
  crosses a network can still relay the exchange and use the session,
  which the control protocol does not encrypt, so keep the control port on
  the Unix socket or on loopback.
- A `control_auth` password containing a CR or LF is refused at start.
  Before, the line break ended the AUTHENTICATE command and the rest of
  the password ran as a second control command. A password sent over TCP
  to an address that is not loopback now draws a warning, at start and
  whenever the daemon authenticates again, that it crosses the network in
  clear; the config is still accepted. The error for an unrecognized
  `control_auth` value no longer quotes it, since it could hold a
  mistyped password.
- The Tor control client reads replies as bytes, accepts a reply line of
  at most 8 KiB and a reply of at most 64 KiB, and gives up on a connect or
  a reply after 30 s. Before, a reply line with a multi-byte character
  where the status code or separator belongs panicked the daemon, and a
  control port that stopped answering blocked node start for good. In
  `control_port` mode such a port now fails the Tor transport, and the
  node starts DEGRADED without it, as it already did when authentication
  was refused. A monitoring connection that fails part-way through a reply
  is dropped, and the next monitoring round connects and authenticates
  again.
- A captured msg1 from a peer's earlier run no longer ends the live peering
  when it is replayed during a short silence. A handshake from a restarted
  peer now replaces a peering that is still heard from only once the peer
  has been silent for `node.link_dead_timeout_secs` (30 s by default), and
  never less than 15 s. Before, once the peer had been silent for 15 s, as
  when one or two heartbeats are lost, anyone holding such a msg1 could
  replay it from any address: the node tore the peering down and moved it
  to the replayer's address, and the genuine peer was cut off until the two
  re-peered. A peer that really restarted is now re-peered after the
  link-dead timeout, about 30 to 40 s by default, instead of about 15 s.

#### Sessions and rekey

- An `MtuExceeded` from a transit node can only lower the path MTU estimate.
  Reports from anywhere on the mesh could complete or reset a path MTU
  increase, and spent the evidence an honest decrease needed.
- A host can keep sending to an established session peer after the peer's
  key leaves the bounded identity store. Any mesh node could open sessions
  under fresh keys to push the entry out, after which the TUN answered
  traffic to that peer with Destination Unreachable while the peer's own
  traffic still arrived. Registering into a full store also no longer evicts
  the entry just added.

#### Routing and discovery

- A `FilterAnnounce` whose hash count is not 5 is rejected as non-v1. A peer
  could announce a nearly full filter with a large hash count, pass the
  false-positive cap, and have its bits merged into every filter the node
  sends.
- Each peer gets its own `FilterAnnounce` sequence, starting from a random
  offset. A node-wide counter let any direct peer watch the node's announces
  to its other peers and estimate its uptime.
- Accepted filters are merged into the outgoing filters once per tick, not on
  every inbound announce, so one peer can no longer force a full recompute
  per frame.
- The 0.5.3 entry saying one peer repeating lookups for a target no longer
  stops other peers' lookups for it being forwarded is true per link, but the
  forward limiter never sees a lookup's origin, so it separates origins only
  where their lookups arrive over different links. Lookups for one target from
  different origins that arrive over the same link share one limiter entry, at
  any node, the first transit node included when the neighbor there also
  relays others' lookups. So one origin's lookup for a target can still stop
  other origins' lookups for it being forwarded there for the forward
  interval, and repeating it at the interval keeps them mostly stopped. The
  lookup design document now says so. Closing this needs an authenticated
  origin, which changes the wire format.
- The configuration reference, the open discovery tutorial and the Nostr
  discovery design now say that, with Nostr enabled and the node below
  `max_peers`, the node answers a traversal offer from any npub under every
  `policy`, `configured_only` included, and dials the offerer when the hole
  punch succeeds. `accept_connections: false` does not stop that link; only
  the peer ACL does, and the offer is still answered and punched.
- A node sends a newly accepted peer its first `FilterAnnounce` only after
  that peer has sent an authenticated frame. A msg1 under a forged UDP
  source address, replayed or made under a fresh key, made the node send a
  1 KB filter, and possibly a resend of it, to that address, several times
  the size of the msg1. A working peer's filter now waits about one round
  trip.
- With Nostr rendezvous enabled, inbound traversal offers and answers have
  a notification channel of their own. Anyone may publish adverts to the
  advert relays, and a burst of about 2,048 arriving faster than the node
  read them pushed a queued offer or answer out unread, so its traversal
  waited out its timeout.
- With Nostr rendezvous enabled, a traversal offer whose session id or
  nonce is over 128 bytes is refused with a warning, before it is recorded
  or answered. An advert whose content is over 8 KiB, or any of whose
  `endpoints`, `signalRelays` and `stunServers` lists has more than 32
  entries, is refused whole before it is cached. Before, the seen-sessions
  memory kept a peer's session id at any length, the answer copied its
  nonce at any length, and the advert cache kept lists of any length: one
  advert of 1000 Tor endpoints held about 4 MB. A node now publishes at
  most the first 32 entries of each of its own lists, in configured order,
  with a warning when it cuts one, and warns if its advert is still over
  8 KiB. The default configuration's advert is far inside both bounds.
- With Nostr rendezvous enabled, a full seen-sessions memory now refuses a
  new traversal offer instead of forgetting the session ids nearest expiry.
  A forgotten id could be replayed until its offer stopped being fresh. The
  default `node.rendezvous.nostr.seen_sessions_max_entries` rises from 2048
  to 4096, more than the inbound signal rate limit admits in a 300 s replay
  window, so the refusal is not reached at the defaults. A configured value
  is kept as it is.

#### Native datagram API

- Ephemeral ports start from a random port in the range instead of counting
  up from 49152, so a peer can no longer tell from two flows' ports how many
  flows local programs opened in between.
- One peer's inbound flows are limited to a quarter of
  `node.native_api.max_flows` (64 at the default). One peer could fill the
  flow table, after which every native connect failed with EMFILE and every
  other peer's arrivals were dropped. Arrivals over the share are dropped as
  `peer flow limit reached` and counted in `drop_peer_share`.
- One local client of the native API, which is experimental and off by
  default, can no longer use up the daemon's file descriptors. Listeners
  now count against `node.native_api.max_flows` with the flows, and a bind
  or connect past it is refused with EMFILE; an arriving flow is still
  checked against the flows alone. The setup socket serves at most 64
  connections at once, a later one waiting in the socket's backlog, and
  closes a connection that sends no complete command for 30 s. Before, a
  client could bind listeners and open setup connections without limit,
  and the node then could not open sockets or files. The native API's and
  the daemon control socket's accept loops also wait a second after an
  accept error that is not the connection's own, rather than retrying at
  once and spinning while out of descriptors.

#### Dependencies

- The lockfile moves `negentropy` to 0.5.3, `rustls-webpki` to 0.103.17,
  `webpki-roots` to 1.0.12, `serde_json` to 1.0.157, `url` to 2.5.9 (with
  `form_urlencoded` 1.2.3) and `ctutils` to 0.4.8, each clear of the
  RustSec advisories against the version it replaces, and `pin-project-lite`
  to 0.2.19, replacing a yanked release. The updates are within the version
  ranges the dependencies already allowed.

## [0.5.3] - 2026-10-16

### Added

#### Docs & contributor tooling

- [`docs/how-to/diagnose-reachability.md`](docs/how-to/diagnose-reachability.md)
  — an operator how-to for the question "can this node reach that one, by what
  route, and if not, why not?". It starts from `fipsctl probe` and maps each
  failing stage and its reason to the next thing to check: `show sessions`
  rather than `show peers` for nodes reached through a relay, an npub rerolled
  by an ephemeral identity (`persistent: false`, the default), the target's own
  link and the relay ACL that may be refusing it, which unknown nodes an ACL
  lets link (an allowlist alone denies no one, and an accepted inbound link is
  not logged with its npub at `info`), and `.fips` name resolution, including
  the v0.3.0 macOS resolver file that pointed at `127.0.0.1` and a
  `/etc/resolv.conf` that bypasses systemd-resolved. Linked from the how-to
  index and from the `fipsctl probe` reference, whose description of the `path:`
  section now matches the real output.

### Changed

#### Identity and config

- `fips` refuses to start when its config file configures nothing: no
  `node.identity.nsec`, `node.identity.persistent` off, no transports, no peers
  and, on Linux, no `gateway` section. Run without `--config`, the same applies
  to the files found on the search path taken together. This covers an empty
  file, one holding only comments, a byte-order mark, document markers, `{}` or
  an empty `node:` section, and one that sets only other settings such as
  `node.log_level`. Such a config started a node with an ephemeral identity, no
  transports and no peers, which failed with "no operational transports came up"
  and pointed at the network instead of the config. Worse, the ephemeral start
  moved `fips.key` aside to `fips.key.unused`, so once the config was restored
  the persistent start found no key and generated a new identity. `fips-gateway`
  already exited on such a config, and now names the file instead of reporting
  that the configuration has no gateway section. Finding no config file at all
  still starts on the defaults, and a blank file on the search path beside one
  that configures the node is still accepted.

#### Linux packages

- A release-candidate `.deb` is versioned `X.Y.Z~rcN` instead of
  `X.Y.Z-rcN`. dpkg read the old form as a revision of the release and sorted
  it above `X.Y.Z`, so a host that installed a candidate was not upgraded by
  the release. The tarball, artifact and `.deb` file names keep the tag's
  `-rcN`.

#### OpenWrt

- The `fips` and `fips-gateway` procd services now respawn without limit.
  procd stopped respawning either one for good after it exited six times in
  a row, each time within an hour of starting, so a router whose daemon hit a
  run of failures, such as a missing interface at boot, stayed off the mesh
  until someone restarted it by hand. Each exit is still followed by a 5 s
  delay. The old init script comment said procd would reset its count and
  try again, which it does not.
- Release-candidate OpenWrt `.ipk` packages are now versioned `vX.Y.Z~rcN`, so
  opkg sorts them below the final release and the release upgrades a router
  that ran the candidate. The package file name keeps the tag's `-rcN`.
- `fips0` now has its own default-deny firewall zone, `fips`, instead of
  joining `lan`. Router services such as LuCI, SSH and DNS are no longer
  reachable from FIPS peers unless a rule opens them. If you manage the router
  over FIPS, add a `src fips` rule for SSH before upgrading (see the OpenWrt
  package README). Upgrades move `fips0` out of `lan`, remove the old firewall
  include and reload the firewall. If the reload fails or cannot be checked,
  or the firewall configuration cannot be saved, new connections from FIPS
  peers to the router and gateway port forwards are blocked until the firewall
  next reloads, and the upgrade says why and how to clear it. If the firewall
  was not loaded at all, the upgrade says so. Sessions opened over FIPS before
  the upgrade can stay open until they close.
- With `fips0` in the `fips` zone, the gateway's LAN traffic and its port
  forwards are admitted, and port forwards can now be restricted with
  `src fips` rules. If fips-gateway serves a network in a firewall zone other
  than `lan`, add a forwarding from that zone to `fips` (see the OpenWrt
  package README); otherwise its clients lose the mesh after the upgrade. If
  `fips0` is in a firewall zone of your own rather than `fips`, gateway port
  forwards and the gateway's LAN path need rules for that zone, and the
  upgrade says so. On fw3 builds, which the package does not support, port
  forwards are no longer admitted.
- ICMPv6 from the WAN side is no longer forwarded into the mesh; OpenWrt's
  stock Allow-ICMPv6-Forward rule had let it through. Conntrack helpers are no
  longer assigned to traffic from FIPS peers.
- If a full overlay cuts the firewall configuration short when the upgrade
  saves it, the upgrade now notices, blocks new connections from FIPS peers,
  and says how to restore the configuration from `/tmp/fips-firewall.uci`.
- The gateway's init script gives the LAN its global-scope address,
  `2001:2:f1b5::1/64`, when the gateway starts and keeps it across stops and
  restarts. Turning the gateway off deletes it: `service fips-gateway disable`
  and `stop`, in either order, starting with the gateway turned off in
  `fips.yaml`, or removing the package. A gateway disabled while running and
  then rebooted keeps it until `service fips-gateway stop`. Setting and
  deleting it on every start and stop reloaded the network each time, which on
  OpenWrt 25.12 recreates `br-lan` and drops the LAN for a few seconds.
- Development builds of the OpenWrt packages, from branch pushes, pull
  requests and manual runs on a branch, are no longer uploaded to Blossom or
  announced as NIP-94 release events on Nostr relays. Only release tags
  publish there, so anyone following those events stops receiving untagged
  builds.
- OpenWrt 24.10 and 25.12 routers set up with `fips-mesh-setup` now form
  802.11s peerings with each other. Mesh points peer only when they join with
  the same basic rates, and the two releases chose different ones when none
  was set, so each heard the other's beacons and never peered.
  `fips-mesh-setup` now sets `basic_rate '6000 12000 24000'` on every mesh
  interface it creates, and an upgrade sets it on mesh interfaces made by
  older packages, keeping a value you set yourself. The rates apply at the
  next reboot or network reload, which on a router with the gateway enabled
  happens during the upgrade; a router on the new rates stops peering with one
  still on the old, so upgrade routers you reach over the mesh one at a time,
  farthest first. OpenWrt 22.03 and 23.05 cannot set basic rates on a mesh and
  join a 2.4 GHz mesh with 1, 2, 5.5 and 11 Mb/s, so they no longer peer there
  with upgraded 24.10 or later routers; the package README gives the setting
  that keeps them in. `fips-mesh-setup rates` applies the rates by hand after
  a reinstall.

#### Windows

- `install-service.ps1` stops when `\etc\fips\fips.key` exists on the system
  drive and `C:\ProgramData\fips\fips.key` does not. A service that an
  earlier release ran from `\etc\fips` reads only `C:\ProgramData\fips`
  after the installer runs, and came up with a new identity with no warning.
  If the key is this node's, move it to `C:\ProgramData\fips\fips.key`,
  carry the settings you need from `\etc\fips\fips.yaml` into
  `C:\ProgramData\fips\fips.yaml`, including
  `node.identity.persistent: true` (without it the service sets the key
  aside and starts under a new identity), and delete `\etc\fips\fips.yaml`.
  If you did not put the key there, delete it. Then run the installer again.
- The daemon warns when `fips.yaml` or `fips.key` in `\etc\fips` is present
  but not used by the run, since a node that ran from them before an upgrade
  now runs on another config or identity.

#### Native datagram API

- An accepted native API flow that its program closes without ever sending on
  now stays open, holding its port and a slot against
  `node.native_api.max_flows`, until its listener is closed.

#### Rust package

- The Rust package is now named `fips-mesh`, and is published on crates.io
  under that name, where `fips` belongs to another project. The library is
  still `fips`, and the binaries, the Debian package and every other package
  keep their names. `cargo` commands that name the package change from
  `-p fips` to `-p fips-mesh`, and a crate that depends on FIPS must add
  `package = "fips-mesh"` to its dependency, for example
  `fips = { package = "fips-mesh", path = "..." }`, keeping the key `fips` so
  `use fips::...` is unchanged.

### Deprecated

#### Windows

- The config search's probe of `\etc\fips\fips.yaml` on the current drive.
  The search still reads that file first and merges it under
  `C:\ProgramData\fips\fips.yaml`, but any local user can create it, so the
  daemon now warns when it loads a config from there, and from v0.6.0 the
  search no longer looks there. Move the settings you need into
  `C:\ProgramData\fips\fips.yaml`.

#### Sessions and rekey

- Setting `node.rekey.enabled: false`. The disabled path is less tested and is
  not supported, and the option is removed in v2. It still works as before;
  the configuration reference and the mesh-layer design now say so.

### Fixed

#### Identity and config

- Run without `--config`, `fips` and `fips-gateway` now apply every `node.*`
  setting from the config files found on the search path. Only
  `node.identity` and `node.leaf_only` were applied, so settings such as
  `node.log_level`, `node.limits` and `node.rekey` were silently ignored.
  Where several files set the same key the later file wins, and this now
  includes `node.leaf_only`, which a later file can turn off.
  `node.identity.persistent` is the exception: it stays on once any file
  turns it on. A node started this way now uses those settings after the
  upgrade, so check the files on the search path for values you did not mean
  to apply. Services started with `--config`, or on Windows with
  `FIPS_CONFIG` set, were not affected.

#### Gateway

- The gateway retries failed firewall rebuilds every ten seconds without
  waiting for another mapping change. Retries apply the latest desired
  mappings and port forwards, preserving changes across transient failures.
- An inbound port-forwarded connection from a mesh peer that also has a live
  `.fips` mapping on the gateway now reaches the LAN target from the
  gateway's LAN address, as connections from every other peer do. The
  mapping's source rewrite used to take it first, so the target saw the
  peer's pool address instead, which changed as mappings came and went and
  could be answered only by a host that routes the pool to the gateway.
- `fips-gateway` now acts on a stop sent while it is still setting up. Its
  shutdown handler was installed only after set-up, which can spend seconds
  probing the daemon's DNS responder, so a stop in that window was lost when
  the gateway ran as a container's PID 1 and killed it part-way through set-up
  otherwise. A stop during the probe now ends it and exits before any NAT
  table or route exists.
- Connections to a virtual IP no longer reach the gateway host itself.
  Connections the gateway host makes to a mapped virtual IP now reach the
  mapped node; they were never translated, so `ssh <name>.fips` run on the
  gateway logged into the gateway, and pings and health checks run there
  measured the gateway itself. Connections to a virtual IP that has no
  mapping, such as one whose mapping expired or an address written into a
  configuration by hand, are now refused by the gateway, from the LAN and
  from the gateway host; they reached whatever listened on the gateway host,
  so a stale DNS answer could open an SSH session on the router instead of
  the intended node.

#### Linux packages

- The `fips` and `fips-gateway` systemd units (tarball, `.deb`, AUR and NixOS)
  now back off between automatic restarts, waiting 5 s, 7 s, 10 s, 15 s, 21 s
  and then 30 s per restart, instead of restarting every 5 s for as long as the
  start keeps failing. A daemon that could not start, for example on an empty
  config, respawned every 5 s indefinitely. The units still never give up. The
  longer delay stays in effect after a restart that succeeds, until the unit is
  stopped and started, restarted while it is running, or `systemctl
  reset-failed` is run; a `systemctl restart` issued while the unit is waiting
  to restart does not clear it. systemd older than v254 ignores the new settings
  and keeps the fixed 5 s delay.
- The systemd tarball's `install.sh` restarts fips-dns and fips-gateway after
  an upgrade when they were running. It stopped fips first, which stopped both
  through `Requires=fips.service`, then restarted only fips, so `.fips`
  resolution stayed down and the gateway stayed stopped until started by hand.
- Removing the `.deb` without purging it now removes the `.fips` DNS routing
  when `fips-dns` was not running at the time, as purging already did. The
  routing stayed behind, so the host kept sending `.fips` queries to
  `[::1]:5354`, where nothing listens once the package is removed, and
  `.fips` lookups timed out until the file was deleted by hand.
- When no supported DNS resolver is found, `fips-dns-setup` no longer tells
  the host to run `apt install systemd-resolved`. The script is not
  Debian-only, so the hint now names no package manager. It says to start
  systemd-resolved (`systemctl enable --now`) and then restart
  `fips-dns.service`, since setup uses systemd-resolved only when it is
  running.
- On a host that uses standalone dnsmasq, `fips-dns-setup` now restarts
  dnsmasq instead of reloading it, so `.fips` names resolve without a manual
  restart. A reload does not make dnsmasq re-read its configuration, so the
  `.fips` forwarding line was never loaded. Stopping `fips-dns`, removing the
  `.deb`, and the tarball's `uninstall.sh` now restart a running dnsmasq too,
  so the forwarding is actually dropped.

#### OpenWrt

- dnsmasq forwards `.fips` to fips-gateway only while the gateway is
  listening, and back to the daemon's resolver whenever the gateway exits. A
  gateway that failed to start, on a config it could not parse or on an error
  after binding its DNS port, left every LAN client's `.fips` lookups going to
  a port nothing held until the gateway was started by hand.
- A package built from the OpenWrt SDK feed `Makefile` carries the released
  packages' maintainer scripts. It installs with fips-gateway disabled and
  stopped, keeps the gateway's state across an upgrade, and keeps an edited
  `/etc/fips/fips.yaml`. The SDK's package scan also no longer stops on the
  `Makefile`'s architecture check, which had kept the package out of the build.
- The shipped config and README now agree that the LAN Ethernet transport
  binds the LAN bridge (`br-lan`). A socket on a bridge member port does not
  receive FIPS frames, whether or not br_netfilter is loaded. If you followed
  the earlier README and changed the `lan` entry in `/etc/fips/fips.yaml` to a
  member port (for example `lan1` or `eth1`), change it back to `br-lan`. Your
  edited config is kept across upgrades, along with its old "physical port
  names, NOT bridge names" comment, so an upgrade alone will not correct it.
- `build-ipk.sh` and `build-apk.sh` find the binaries in the target directory
  cargo used, so a build with `CARGO_TARGET_DIR` or a `target-dir` setting no
  longer fails after compiling. The apk README covers building in an Alpine
  container and installing on a router without internet access.

#### Windows

- The ZIP's `README.txt` lists `\etc\fips\fips.yaml` as the first file a
  foreground run reads, which it omitted, and says to stop the service before
  rerunning `install-service.ps1` to upgrade: with the service running, the
  installer fails copying `fips.exe`.
- An ICMP port-unreachable answering a datagram the node sent no longer shows
  up as a receive error on the UDP transport's socket. Windows reports one on
  the socket's next receive by default, and that socket is shared by every UDP
  peer, so one unreachable peer address put errors into the receive path that
  every other UDP peer's traffic uses.

#### FreeBSD

- With pkg dnsmasq, the DNS setup and teardown scripts now restart dnsmasq
  instead of reloading it. The rc script's reload sends dnsmasq a SIGHUP,
  which does not make it re-read its configuration, so `.fips` names did not
  resolve, and after teardown were not dropped, until dnsmasq was restarted
  by hand.

#### macOS

- The daemon no longer stops forwarding when one of its sending threads
  exits. With the default sender, an encrypt worker thread that exited
  stopped the daemon once that worker's send queue filled; its packets are
  now dropped instead of blocking forever. With the opt-in ordered sender
  (`FIPS_MACOS_ORDERED_SENDER`), an encrypt worker thread or a destination's
  send thread that exited stopped forwarding; the packets that thread would
  have handled are now dropped instead of holding up every later packet to
  the same destination.

#### Android

- fips now builds for 32-bit Android (`armeabi-v7a` and `x86`). The DNS
  responder set `msg_namelen` with a `u32` cast, which does not compile
  against 32-bit bionic, where `socklen_t` is `i32`.

#### Links and transports

- A Nostr traversal connect no longer stalls for `signal_ttl_secs` (120 s by
  default) when both peers dial each other and one offer is lost. The node
  with the smaller address drops the peer's offer and waits for an answer to
  its own; if its own offer never reached the peer, neither side answered
  until the wait ran out. Dropping the peer's offer now re-sends ours once, so
  the peer can answer it straight away. A peer that already has it ignores
  the copy through its replay check.
- Two nodes that started a handshake to each other at once over Bluetooth LE
  no longer drop the link between them. Resolving the crossed handshake, or
  reaping a stale handshake leg, closed the losing leg's connection by its
  address. On TCP that is a socket of its own, but BLE carries both legs on
  the one L2CAP link to the peer, so the close took down the link the
  surviving session ran on; the nodes then redialled, and a peer that still
  held the first link closed the second, so the pair churned. A leg's
  connection is now left open when an active peer runs on it.
- The Ethernet transport on Linux no longer leaks a socket when the configured
  interface is missing or invalid, at startup or when the beacon socket is
  reopened after the interface goes away. A running node whose interface was
  removed and not recreated retried the reopen on every beacon interval and
  leaked one descriptor each time.
- TCP connections try the remaining addresses for a hostname after a
  connection fails, within the existing overall connection timeout.
- Repeated UDP receive errors now back off instead of spinning the receive
  task and flooding logs. Normal retry timing resumes after a received packet.
- An Ethernet peer's address is always shown as a colon-separated MAC address
  in `fipsctl show links` and in log lines. An address whose six bytes happened
  to be valid UTF-8 was printed as text instead.
- The node no longer dials from its receive loop. When a peer's TCP, Tor or
  Nym connection closed before the node answered or resent a handshake or
  rekey message on it, the send dialed the peer's address and the receive
  loop waited out the whole connect timeout (5 s by default on TCP) before
  handling anything else, one send after another. For an inbound connection
  that address is the peer's source port, where nothing listens. Meanwhile
  UDP receive queues filled, other peers' links timed out and dropped, and the
  log showed a `transport timeout` warning on `Failed to send msg2` or
  `Failed to send rekey msg2` about every 5 s (#176). These sends now use only
  a connection the transport already holds, and fail at once without one. For
  a peer this node dialed, a connect is started in the background and the
  next send uses it; an inbound peer's address is never dialed.
- Transport counters now keep up with the traffic and failures they count.
  `show_transports` (`fipsctl show transports`) reports them as they stand
  when asked. They were a copy refreshed by the node's periodic tick, so when
  the receive loop was too busy for the tick to run they stopped moving with
  nothing to show it: in #176, `connect_timeouts` read 0 while the log
  recorded hundreds of timeouts. The output is unchanged. The UDP transport's
  `packets_recv` and `bytes_recv` now count datagrams received on per-peer
  connected sockets, and `packets_sent`, `bytes_sent` and `send_errors` count
  the data frames the encrypt workers send. Both were missed, so on a node
  with connected UDP on (the Linux and macOS default) the counters were far
  below the traffic the transport carried. A failed connect made in the
  background by TCP, Tor or Nym is now counted, as a failed inline connect
  is. TCP counted none, Tor missed timeouts, and Nym missed timeouts and
  SOCKS5 errors. TCP's `connect_refused` counts every connect that fails
  before its timeout, not only a refused one: an unreachable host or
  network, a reset or any other connect error lands there too, with the
  error in the debug log.
- A UDP peer configured by hostname no longer holds up the node for as long
  as the system resolver takes when it is slow or down. The node waits at
  most 250 ms for a lookup, then carries on. A name that resolved within the
  last hour keeps its last address until the lookup answers, and keeps it if
  the lookup fails, including when the resolver answers that the name does
  not exist; a handshake sent to that address meanwhile is sent again to the
  new address if the answer has changed it. For a name with no address yet,
  the handshake is sent as soon as the lookup completes.
- A peer is no longer removed when frames carrying its index fail to
  decrypt. Twenty such frames removed the peer and marked its link dead, and
  the index travels in clear, so anyone who had seen one frame of a link could
  tear it down from any address, again after every reconnect. Such frames are
  now dropped; the node logs one "Excessive decryption failures" warning when
  the old threshold is reached and keeps the peer. A real key mismatch still
  ends at the link-dead timeout. Against a 0.5.2 peer, recovery from a genuine
  desynchronisation now takes the link-dead timeout rather than twenty
  frames.

#### Sessions and rekey

- A session that loses its route now looks the destination up again instead
  of going dark until it idles out. A link change anywhere on the way (a wifi
  roam, a BLE drop, a re-plugged cable, the tree re-parenting) flushes the
  coordinates a node routes a destination by while both ends keep the session
  established, and every packet sent on it then failed with "no route to
  destination" and was dropped: lookups were only started for destinations
  without a session. The session stayed dark until the idle timeout removed it
  90 s later, and the fresh session after that found the destination in
  milliseconds. A send on an established session that finds no next hop, from
  the TUN or the native datagram API, now starts a lookup (deduplicated, so a
  stream of failing sends starts one), re-caching the destination's identity
  from the session first so the answer can be verified, and the existing
  session carries on once the coordinates return.
- A link rekey whose msg2 is lost now completes on the initiator's next msg1
  resend. The responder refused every resend while it held the session it had
  answered with, so the initiator abandoned its cycles and the link went
  without rekeying until the responder's 120 s hold retired that session. The
  responder now keeps the msg2 it sent and answers a resend of the same msg1
  with it, on the peer's established address only; any other msg1 is still
  refused while the session is held. The wire format is unchanged.
- Link quality estimates no longer freeze after a link rekey. Frames the peer
  sent on the old session just before it switched were counted into the new
  session's MMP state, so one node's loss estimate, or the other's SRTT and
  loss estimate, could stay fixed for most of a rekey interval, and link cost
  and parent selection used the stale values. Those frames are still
  delivered, but no longer feed MMP, and a ReceiverReport they carry is
  dropped. They also no longer hold the link alive: after a rekey the
  link-dead timer runs from the switch until a frame on the new session
  arrives.
- A forged or unreadable FSP SessionMsg3, or a forged SessionSetup, no
  longer discards the handshake the peer's genuine msg3 needs. During a
  rekey, either one, delivered under the peer's address after the peer had
  read this node's SessionAck, split the session's key epochs: the peer cut
  over to keys this node never derived, and frames from it stopped decoding
  until a later rekey. In an initial handshake, an unreadable SessionMsg3
  discarded the half-open session, which left the initiator's genuine msg3
  to an unknown session. An unreadable msg3 now leaves the handshake in
  place, and a setup arriving while a handshake the peer armed awaits its
  msg3 is dropped and counted as `rekey_held`. A genuine retry that meets
  such a handshake completes one handshake timeout later.
- A link whose ends had fallen out of step on the K-bit, for example after a
  peer restart, no longer loses every rekey the peer starts. Frames on the
  peer's new session were tried against it only when their K-bit differed from
  ours, so they failed decryption until the peer was removed. Frames on the
  pending session's index now always get that trial, and the K-bits are put
  back in step at the cutover after a restart.
- A same-epoch link msg1 from an established peer is now told apart as a
  rekey, a replay or a fresh dial. One that arrives off the peer's live
  established link, such as a TCP dial from a peer already linked over UDP,
  or a second address on the same transport, is no longer taken as a rekey
  of that link. It was answered on the established link, held a pending
  session for 120 s, refused the peer's genuine rekeys meanwhile, and could
  cancel our own. A replayed copy of the msg1 a link was set up from is
  refused once the link is old enough to rekey, instead of arming a 120 s
  hold for each copy. For 30 s after a link came up or rekeyed, every
  same-epoch msg1 from the peer got the msg2 stored for the link's setup
  msg1, which completes no other handshake, so a peer that lost its side of
  the link and dialled again could not reconnect until the link-dead
  timeout. The stored msg2 now answers only the msg1 it was made for. Any
  other msg1 replaces the session as a peer restart does, once nothing
  authenticated has arrived from the peer for 15 s. A link rekey the peer
  starts within 30 s of the previous one, as the message-count trigger does
  on a busy link, is now answered once 10 s have passed since that rekey.
  Until 30 s had passed it was dropped, or, from a peer silent for 15 s,
  taken as a fresh dial that replaced the link. The 30 s that keeps a
  crossing dial from being taken for a rekey now runs from when the link
  came up, or from a peer restart our rekey revealed, instead of restarting
  at every rekey.

#### Routing and discovery

- A backward step of the system clock, from an NTP correction, a manual set
  or a VM resume, no longer holds a node's bloom filter announces for the
  size of the step. The spacing between announces to a peer
  (`node.bloom.update_debounce_ms`, 500 ms by default) is now measured on a
  monotonic clock.
- A transit lookup request is no longer forwarded back to the peer it came
  from. That copy was always a duplicate, and a tree child announcing a filter
  that covers most of the mesh turned every lookup between it and the parent
  into a two-way echo, multiplying duplicate traffic and dedup-cache evictions.
- A node whose tree parent moves to a worse root, for example after losing its
  own uplink, now switches at once to a peer still on the better root. It used
  to follow the parent to the worse root and stay there until its next
  periodic parent check, up to a minute later, so the mesh could briefly hold
  two roots.
- A TreeAnnounce whose link send fails is now kept pending and resent on the
  next tick, instead of being dropped until a later announce happened to reach
  that peer.

#### Native datagram API

- On macOS, a flow accepted through the native API could arrive already
  closed, losing the peer's first datagram, when the kernel's descriptor
  garbage collector ran before the client read the arrival message. The same
  exposure on connect and listen replies is closed too.
- A native API flow can now reach a node that is not a peer, has no session,
  was not resolved through DNS and has no known route. Discovery ran for it,
  but its answer was discarded, and the datagram was held without being
  sent. The node now records the flow's key before starting discovery, and
  retries the session for held native datagrams once discovery answers.
- A native API datagram held for a destination whose session never comes up
  (its lookup or handshake timed out, its peer went away, or no lookup could
  be started) is now discarded instead of held for the life of the daemon.
  After the pending-destination limit
  (`node.session.pending_max_destinations`, 256 by default) was reached, the
  first datagrams to every new destination were dropped.

#### Node lifecycle

- A stop sent while the daemon is starting is no longer lost. The shutdown
  handler was installed only once start-up finished, so a stop during start-up
  killed the daemon at once, or, with `fips` as a container's PID 1, was
  discarded until the container's stop timeout killed it with no drain. The
  handlers are now registered first; a stop during start-up lets start-up
  finish for up to five seconds and then drains as usual. The example compose
  files now run their containers under an init, so a stop reaches `fips`.

### Security

#### Gateway

- The gateway translates only traffic that arrives on its configured
  `gateway.lan_interface`. Traffic from its other interfaces to its virtual
  addresses is dropped, and traffic from them into the mesh is let through
  only when it is a reply; hosts on other interfaces of a multi-homed gateway
  could use its mappings and its mesh identity. This includes VPN interfaces
  and containers or virtual machines on the gateway host, which could reach
  the mesh through the gateway before and lose `.fips` access with this
  change. A `gateway.lan_interface` that is a VLAN device on a bridge stops
  serving clients whose traffic enters the bridge untagged when
  `br_netfilter` passes bridged IPv6 to the firewall
  (`net.bridge.bridge-nf-call-ip6tables` at 1, its default once the module
  loads, or the bridge's `nf_call_ip6tables` on); the OpenWrt package sets
  it to 0.
- After the gateway process restarts it no longer gives an address the
  previous run handed out to a different name while clients may still have the
  old answer cached; those cached answers stop working until they expire. A
  clean stop or restart holds only the addresses that were in use, for the DNS
  TTL plus the pool grace period. After a crash or a kill, a gateway whose
  pool has fewer than 512 free addresses (a /119 or narrower, or a /118 with
  more than about 500 addresses in use) refuses every new name for the DNS TTL
  plus the pool grace period, 2 minutes at the defaults. Where `/var/run` is
  not on tmpfs, as in most containers, the gateway warns at each start that it
  cannot keep its pool state, and after a restart only a random starting
  address protects cached answers. Addresses are no longer handed out from the
  start of the pool upward.
- A LAN host can no longer hold the mapping limit with names it never uses. A
  name that has never carried traffic expires after its TTL and grace period
  however often it is queried, at the limit a new name replaces the oldest
  such mapping, and only a reply from the named node counts as traffic, so a
  forged reply from the LAN or a reply from the gateway itself does not. A
  host sending more than 10 new names a second can still delay other clients'
  new names while it does so. On a host where the gateway cannot read
  connection tracking (it already warns at start that session pinning is off),
  no name counts as having carried traffic until reads succeed, so re-queries
  do not extend those names and they can be replaced at the limit. The gateway
  warns at start when its pool is smaller than 1000 + 10 x (TTL + grace)
  addresses, 2,200 at the defaults, which one LAN host naming new names can
  exhaust.
- NAT table updates no longer pause `.fips` answering.
- Ceiling and exhaustion refusals log one warning per episode instead of one
  per query, and repeated NAT and proxy NDP failures log once per change
  instead of once per name. `show_gateway` reports `pool_evicted`,
  `pool_releasing` and `pool_refused`, and each `show_mappings` entry reports
  `used`; after a restart `pool_free` is lower by the addresses held from the
  previous run.
- A `gateway.pool` of `/128` now stops the gateway at start with
  `Failed to create virtual IP pool`; before, it started with no addresses,
  answered every `.fips` name `SERVFAIL` and still ran port forwards. A
  `gateway.pool` with host bits set, such as `fd01::1/112`, is now used as its
  prefix, `fd01::/112`, with a warning at start, so the addresses issued
  change and all of them lie inside the routed prefix. A `.fips` name whose
  mesh address lies inside the pool prefix now gets `SERVFAIL`, since the
  gateway routes the whole prefix to itself and could never reach it.
- The gateway documentation no longer says the mesh firewall restricts port
  forwards: forwarded traffic does not pass the firewall's input chain. It now
  gives a forward-chain recipe that does, and corrects how replies reach the
  mesh, when configuration is read, and what happens to a forward's connection
  when it is removed.

#### DNS

- The `.fips` responder and the gateway's DNS forwarder no longer answer DNS
  responses or other datagrams that are not queries, which let one forged
  datagram start an endless exchange with another responder or service. They
  no longer copy records or extra questions from a query into the reply, which
  made the responder a reflector with up to about seven times amplification
  when bound to a non-loopback address. Both now answer unknown record types
  with NODATA or NXDOMAIN, other opcodes with NOTIMP, malformed queries with
  FORMERR and other classes with REFUSED, and copy the RD and CD flags into
  the reply. A query whose class carries the mDNS unicast-response bit is now
  refused, where it was answered as class IN, and `.fips` queries larger than
  512 bytes, such as EDNS-padded ones, are now answered.
- The gateway's relayed NXDOMAIN now carries an SOA, so resolvers cache it for
  up to `gateway.dns.ttl` (60 seconds by default). A name that becomes
  resolvable while the daemon runs, such as an alias added to the hosts file
  or the peer list, can stay NXDOMAIN to LAN clients that long after a failed
  lookup.
- A configured `dns.ttl` or `gateway.dns.ttl` above 2147483647 is used as
  2147483647, the largest TTL resolvers honour. For the gateway the clamped
  value is also the TTL its address pool uses.
- The configuration reference now says which platforms keep mesh peers away
  from a wildcard `dns.bind_addr` (Linux, macOS and FreeBSD with the daemon's
  own TUN, unless the daemon logs at start that the mesh interface index is
  unresolved and the DNS mesh filter disabled) and which do not (Windows, or
  an application-supplied TUN), and that such a bind answers every host on the
  node's other networks. The macOS WireGuard container example now publishes
  the DNS port on `127.0.0.1` only.
- On Linux, a `.fips` query from a mesh address is answered only out of the
  interface it arrived on. With a non-loopback `dns.bind_addr`, a host on
  another network could forge a mesh source address and make the node send DNS
  replies into the mesh from its own address. With a specific (non-wildcard)
  `dns.bind_addr`, a query from a ULA (`fd00::/8`) source arriving on a
  non-mesh interface is no longer answered.
- On Linux, a responder bound to one specific `dns.bind_addr` with no known
  mesh interface index (an application-supplied TUN, or an index that did not
  resolve) no longer sends a reply to a forged mesh source (`fd00::/8`) into
  the mesh. Such a reply is sent only when the routing table takes it back out
  of the interface the query arrived on, or delivers it locally, and is
  withheld otherwise.
- On FreeBSD, macOS, Android and every other target but Linux, a `.fips`
  query from a forged mesh source address sent to a non-loopback
  `dns.bind_addr` no longer gets its reply routed into the mesh. A reply to a
  mesh source is sent only when the routing table takes it back out of the
  interface it arrived on, and is withheld otherwise.

#### Firewall

- The Linux mesh firewall (`fips.nft`) names the TUN interface in one place,
  `fips_if`, which must match `tun.name`. When the loaded firewall polices
  another interface than the node's TUN, the daemon now warns at start, and
  the control socket and `fipstop` report every listener as exposed instead of
  filtered. `/etc/fips/fips.nft` is a configuration file. Where it was
  edited, the `.deb` upgrade asks whether to keep the edited copy or install
  the new one, and the AUR upgrade keeps the edited copy and writes the new one
  as `fips.nft.pacnew`. A kept copy keeps the interface name it had. A host
  that renamed the TUN must police its `tun.name`, in the kept copy's
  `iifname` line or in the new file's `fips_if`, and reload `fips-firewall`.

#### OpenWrt

- `fips-mesh-setup` now puts the 802.11s mesh interfaces it creates in a
  firewall zone of their own, `fips_mesh`, which rejects all IP input and
  forwarding, and `fips-mesh-setup remove` takes them out again. The mesh is
  open at the radio layer and the interfaces were in no firewall zone, so on
  OpenWrt 22.03, whose default input policy is ACCEPT, anyone in radio range
  could reach router services such as LuCI, SSH and DNS over the mesh. FIPS
  UDP and mDNS traffic arriving on the mesh is rejected too; FIPS peers over
  the mesh use the Ethernet transport, which is not IP and is not affected. An
  interface already placed in another zone is left there, with a warning.
  Upgrading the package adds existing mesh interfaces to the zone; if the
  firewall reload or the save fails, IP traffic arriving on them is dropped
  until the firewall next reloads, and the upgrade says so.

#### Links and transports

- An inbound TCP or Tor onion connection is now dropped when it goes longer
  than the node's own link-liveness bound without delivering a complete frame.
  The bound is about 64 seconds at default settings. A remote that sends one
  frame and then goes silent no longer holds an inbound connection slot
  indefinitely. The bound follows `node.heartbeat_interval_secs`,
  `node.link_dead_timeout_secs`, `node.tick_interval_secs` and the handshake
  resend settings.
- A BLE device that claims another node's key no longer stops that node's own
  BLE link from being admitted, and links carrying an established FIPS session
  are no longer displaced by new BLE connections. When the BLE pool is full,
  new links are refused instead; a link that is not carrying a FIPS session
  can still be displaced, when the pool is full, once it has had 10 s (or
  `connect_timeout_ms`, if longer) to start one. Extra links to the same
  neighbour, for example after it changes its BLE address, can stay open until
  the pool needs the slot. With BLE `auto_connect` enabled, a device that
  keeps several handshakes claiming a peer in flight can still delay automatic
  connection to that peer.
- A replayed handshake message from a peer that is not currently linked no
  longer diverts traffic for that peer, and a single replayed message no
  longer blocks its real handshake for 15 seconds.
- A BLE device can no longer replace a link at an address that already holds
  one.
- A BLE or Ethernet neighbour can no longer stop a node from dialling a peer
  by presenting links that claim the peer's key, or grow the BLE probe's
  address memory without bound.
- Unproven BLE or Ethernet neighbour claims of a node's key no longer hold
  back its other dials: they no longer use up a configured peer's per-peer
  path budget, no longer make the configured-dial guards treat the peer as
  already connecting, and no longer park the node's LAN (mDNS) candidate until
  it expires undialled.
- At `max_peers`, claims of an already connected peer from transport
  neighbours are held to four in flight per key, so a neighbour beaconing from
  fresh source MACs can no longer fill every outbound handshake slot and delay
  the redial of a peer that dropped.

#### Sessions and rekey

- A copy of a peer's link rekey msg1 can no longer stop link key rotation. A
  msg1 carries nothing that ties it to one rekey, so one captured off the
  network and replayed after its rekey had completed was taken as a new
  request: the node held a session nobody could adopt, refused the peer's
  genuine rekeys and skipped its own until the 120 s hold expired, and one
  replay per hold kept rotation stopped. The node now remembers the msg1s of
  the last 256 rekeys it answered for each peer and refuses a copy of one. A
  msg1 from an older rekey, or one captured before the peering last formed
  while the peer kept running, is not recognized; closing that needs a wire
  change.
- A msg1 from an established peer is answered at the peer's established
  address, not at the address it came from. This covers the rekey msg2 and
  the link setup msg2 resent for a duplicate msg1 in the 30 s after a link is
  formed or rekeyed. Anyone holding a copy of a peer's msg1 could have the
  node send a msg2 to an address of their choosing. A peer whose address
  changed is answered at the old one until its next frame from the new
  address arrives. Over TCP, Tor and Nym, once the established connection has
  closed, a msg1 that arrived on a new connection to the same transport is
  answered on that connection; the peer opened it, so only the peer receives
  the answer. A msg1 from a node this one holds no link with, or one
  that carries a different startup epoch, still starts a new link and is
  answered at its source, as any new connection is.
- The SHA-256 and HMAC states used by the Noise handshake are now cleared when
  dropped. The connection's handshake slot is cleared when a handshake
  completes, and its session slot when a rekey session is taken out. The
  handshake keypair is erased in place on every early return from starting a
  handshake. The security reference now states what clearing key material in
  memory does and does not cover in a release build, including copies left
  behind by moves and the identity loaded from a secret string.
- A connection's handshake state is now cleared from its control machine when
  the connection is promoted to an active peer, resolved as one side of a
  cross-connection, or reaped as stale. After a promotion, the memory it left
  held the session's two traffic keys for as long as the peer stayed
  connected. The security reference is updated to match.
- Packets to a destination the mesh cannot reach now get an ICMPv6 Destination
  Unreachable at once instead of being held indefinitely, which let a gateway
  LAN host fill the table of held destinations. While the node has no peers,
  and for 30 seconds after it gains one, such packets are still held briefly
  while routing information arrives. Held packets are answered after the
  lookup schedule plus the handshake timeout, 50 seconds by default.
- A forged session setup naming another node no longer holds back this node's
  own traffic to that node, and a single forged setup no longer blocks that
  node's own setup. A node answers each session setup it receives with one
  reply and no longer resends that reply on its own timer, so a forged setup
  naming another address draws one reply toward it instead of five.
- A forged or malformed handshake msg2 no longer ends an initial dial. Anyone
  who saw the msg1 could end the dial, and every retry, with one datagram; a
  msg2 that does not authenticate is now discarded, the handshake state it
  advanced is restored, and the attempt keeps its resend schedule and
  deadline.

#### Routing and discovery

- A single forged or reflected `PathBroken` signal no longer deletes
  coordinates a node verified by lookup. A verified entry is kept while a
  fresh lookup re-validates it. It is demoted to an unverified hint only when
  `PathBroken` signals naming the destination arrive over two different links
  within 15 seconds. The vote is the authenticated link peer the signal
  arrived over, not the reporter it names, so a sender on one link cannot
  reach the quorum by inventing reporters. Forged reports that arrive over two
  different links still demote the entry. The re-lookup now runs on every such
  signal, and when the destination's identity is not cached the node first
  caches it from the session's key so the answer can be verified. New
  error-signal counters `broken_below_quorum`, `broken_demoted`,
  `broken_link_mismatch` and `broken_reporter_mismatch` appear in
  `show_routing`; the last two only count and never refuse a signal.
- A flood of Nostr adverts under new keys can no longer push the adverts of
  configured or linked peers, or adverts cached before the flood, out of the
  cache. When the cache is full, new unconfigured authors wait for room
  instead of evicting entries, and open discovery draws its candidates at
  random from the cache, so adverts that were cached before a flood are still
  tried while their authors keep republishing them. A peer configured with its
  npub in upper case now finds its Nostr advert.
- LAN (mDNS) discovery dials an advertised address only when it lies on the
  link the advert's address record arrived on, ignores an advert whose service
  host is not the advertised node's own, and stays within the discovery
  budget, with configured peers dialled first and at most two handshakes in
  flight to any one address.
- A LAN host advertising a malformed npub can no longer crash the node's
  mDNS discovery while debug logging is on.
- A datagram from another address can no longer stop a Nostr-discovered peer
  from being retried for a day.
- A traversal offer can make the node probe a private IPv4 address only when
  one of the node's own interface prefixes holds both that address and one of
  the node's own addresses. Deployments that punched across private subnets
  with a STUN server inside the network no longer do so, nor do hosts on /32
  or point-to-point interfaces, while peers on one LAN whose prefix is wider
  than /24 now reach each other directly.
- The lookup failure table no longer grows without bound.
- A directly linked peer can no longer make each new coordinate cache entry
  cost a scan of the whole cache, push other destinations out of the cache
  faster than a fixed rate, or fill the cache with very deep coordinates; the
  cache is now bounded by the coordinates it stores as well as its entry
  count, and traffic from a peer over its rate is still forwarded. Coordinates
  under another tree root are no longer cached from any session message.
- A peer that forwards a lookup can no longer stop the genuine answer reaching
  the node that asked by sending a forged one first. One peer repeating
  lookups for a target no longer stops other peers' lookups for it being
  forwarded, and the forward limiter no longer stops limiting when full. A
  forged lookup answer is now logged at debug level.
- During an advert flood that keeps the Nostr advert cache full, an honest
  author that misses one republish keeps its cache slot, unserved, for one
  republish interval of this node
  (`node.rendezvous.nostr.advert_refresh_secs`), instead of being refused as a
  new author until the flood ends. An author that republishes less often than
  this node's interval can still lose it.
- LAN discovery refuses an mDNS advert whose host label belongs to a
  configured or connected peer under a different npub, so a sender with no
  private key can no longer name a known FIPS node's host under forged npubs
  and hold the unconfigured LAN dial slots. Hosts this node does not know are
  not covered.

#### Dependencies

- The lockfile moves `rustls` from 0.23.45 to 0.23.46, for four advisories
  against 0.23.45: RUSTSEC-2026-0346, whose `Debug` output of client session
  values exposed TLS secrets; RUSTSEC-2026-0347, which sent buffered
  application data to the outer server after an ECH rejection;
  RUSTSEC-2026-0348, where Brotli certificate decompression could allocate up
  to 1 GiB before authentication; and RUSTSEC-2026-0349, where an
  unauthenticated ServerHello could downgrade later connections to classical
  key exchange. `rustls` is the TLS client the Nostr relay connections use. The
  update is within the version range the dependencies already allowed.

## [0.5.2] - 2026-09-28

### Added

#### Gateway

- The gateway counts sessions on a kernel without `/proc/net/nf_conntrack`.
  When the file is absent it dumps the conntrack table over netlink, as
  `conntrack -L` does, so a mapping carrying traffic is pinned instead of
  being reclaimed on its TTL and grace period alone. Kernels built without
  `CONFIG_NF_CONNTRACK_PROCFS`, such as Ubuntu's, had session pinning off.
- The gateway says at startup whether it can read conntrack sessions. It reads
  the table once, as each tick does, and logs either the source it read or
  that no source is readable and session pinning is off. In v0.5.1 an
  unreadable source counted as zero sessions and nothing was logged, so an
  operator on a kernel with no readable source had no way to tell.

### Changed

#### Identity and config

- The shipped `/etc/fips/hosts` no longer lists `test-us03-next`.
- An ephemeral node no longer writes `fips.key`. It wrote the private key of
  an identity it discards at every restart to that file, overwriting any key
  already there, including an operator's key when `persistent: true` had been
  forgotten. It now writes only `fips.pub`, so the running npub stays visible,
  and holds the private key in memory only. A `fips.key` found at an ephemeral
  start is moved to `fips.key.unused` with a warning, so an ephemeral node logs
  that warning once, on its first start after the upgrade; if that name is
  taken or the rename fails, the file is left in place and a warning says so.
  For a stable identity, set `node.identity.persistent: true` and restart. The
  first persistent start uses the `fips.key` it finds; one already moved to
  `fips.key.unused` can be renamed back to `fips.key` first, as the warning
  says. With no key file, the first persistent start generates and saves one,
  so the npub changes once, at that restart, and is stable from then on.
  Starting once in ephemeral mode and then pinning the key it wrote no longer
  works.

#### Gateway

- The gateway's default DNS listen address is now `[::1]:5365`; it was
  `[::1]:5353`, the mDNS port, which the daemon's LAN rendezvous, Avahi and
  systemd-resolved can hold. On OpenWrt the init script now points dnsmasq at
  whatever port `gateway.dns.listen` sets, and an upgrade rewrites the
  previously shipped `listen: "[::1]:5353"` line. On other hosts the upgrade
  leaves `fips.yaml` alone, and a config that sets `gateway.dns.listen`, as
  the v0.5.1 example config and deployment guide did, keeps its port; the
  gateway warns at startup when it is configured on 5353. Where `fips.yaml`
  does not set it, a resolver you configured by hand to forward `.fips` to
  `[::1]:5353` must now forward to `[::1]:5365`, or set
  `gateway.dns.listen: "[::1]:5353"` to keep the old port.

#### Linux packages

- An upgrade of the `.deb` now reapplies the firewall ruleset in place. Until
  now an upgrade reloaded nothing, so a changed `/etc/fips/fips.nft` took
  effect only at the next reboot or manual restart, and a restart deletes the
  `fips` table and leaves the mesh interface unfiltered until the ruleset is
  loaded again. `fips-firewall.service`, in both the Debian and the plain
  systemd unit, gains a reload that replaces the ruleset in one transaction,
  and the postinst reloads the unit only when it is already active, so an
  upgrade never turns the firewall on for a host that has not opted in. A
  reload that fails leaves the previous ruleset in place and is reported; the
  upgrade goes on.
- The AUR publish on a release tag now waits until every package workflow of
  that tag has succeeded. It used to push the new `pkgver` while the Linux,
  macOS, Windows, OpenWrt and FreeBSD packages were still building; at v0.5.1
  the AUR was updated while the release had 15 of its 17 assets. Because the
  AUR package pins the tag's source archive, withdrawing a bad release after
  that point left the AUR package unbuildable. A failed or cancelled package
  run now stops the publish, and one that has not finished within an hour
  fails it.

#### Native datagram API

- The native API documentation now says that on Linux an empty datagram sent
  immediately before a close may read as end of file, and is then not
  delivered. Linux carries the flow on `SOCK_SEQPACKET`, where a zero-length
  datagram that is the last message before a close cannot be told apart from
  the close; macOS and FreeBSD carry it on `SOCK_DGRAM` and are not affected.
  The `Received::Datagram` rustdoc, which said an empty datagram is never a
  close, now says where the exception applies.

#### Dependencies

- The lockfile moves `chacha20` from 0.10.1 to 0.10.2, because 0.10.1 is yanked.
  It arrives through `rand`, a direct dependency,
  so it sits on the built path rather than off to one side. The requirement in
  `Cargo.toml` already admitted 0.10.2, so this is a lockfile change and no code
  changed with it. **This is not a security fix**: `cargo audit` reports nothing
  against `chacha20` at either version, and 0.10.1 was withdrawn by its
  maintainer rather than flagged by an advisory. What it buys is that a fresh
  checkout can resolve the lockfile without reaching for a yanked version.

### Fixed

#### Identity and config

- A persistent node whose identity key path cannot be examined now refuses to
  start instead of coming up under a new identity. `Path::exists` reports false
  both for a key that is absent and for one whose metadata cannot be read, so a
  key symlinked onto a volume that did not mount, or one in a directory the
  daemon cannot search, read as a first boot: the node generated a fresh
  identity, failed to store it, and carried on under an npub that every peer
  whose allowlist names the old one refuses. Only a `NotFound` result is now
  treated as an absence; any other failure to stat the path aborts the start and
  names the path. A dangling symlink likewise aborts rather than being replaced.
  The legacy `/etc/fips/fips.key` lookup follows the same rule.
- Replacing the peer list at runtime with `Node::update_peers` now updates
  everything that reads peer aliases. `.fips` names, peer ACL entries written as
  an alias, and peer display names kept following the aliases the node started
  with, so a new peer's alias did not resolve, a removed one still did, and a
  deny entry naming an alias moved to another key kept denying the old key and
  admitted the new one. They now follow the new peer list, with the hosts file
  still taking precedence as it does at startup.

#### Gateway

- The NAT table is rebuilt in one netlink transaction. A rebuild deleted the
  `fips_gateway` table in a batch of its own, discarded that batch's result,
  and only then sent the batch that recreated the table, the chains, the
  `fips0` masquerade and every per-mapping rule. Between the two sends the
  gateway had no NAT at all, and a recreate the kernel refused left the table
  absent for good, taking down forwarding for every existing mapping rather
  than failing the one change that was being made. The delete and the recreate
  now share a single batch, which the kernel applies as one transaction, so a
  refused rebuild leaves the previous table in the packet path. The rules sent
  are unchanged.
- The gateway's NAT rebuild no longer fails once the table holds more than
  about 105 mappings. Each rebuild is one netlink batch. From about 105
  mappings the default socket buffers could not hold its acknowledgements, so
  rebuilds were logged as failed although they had taken effect. Past about
  313 mappings the buffers could not hold the batch itself, and new `.fips`
  names past that count got a virtual IP with no translation. In releases with
  the gateway through 0.5.1, a rebuild past about 313 mappings also deleted the
  whole `fips_gateway` table, which stopped every mapping, the `fips0`
  masquerade and the port forwards. The rebuild now sizes its send buffer to
  the batch and requests one acknowledgement per batch, and NAT errors now
  name the kernel errno. A rebuild that still fails is logged, and the next
  successful rebuild installs the mapping.
- Conntrack sessions are matched by address rather than by text, so live
  traffic pins a gateway mapping again. The session count searched each
  `/proc/net/nf_conntrack` line for `dst=` followed by the virtual IP in its
  compressed form (`fd01::1`), while the kernel prints tuples in the full
  uncompressed form (`dst=fd01:0000:0000:0000:0000:0000:0000:0001`), so the
  count was zero for every mapping on every kernel. Nothing pinned an in-use
  mapping, and one whose client did not re-query DNS was reclaimed about two
  minutes after its last DNS reference while its traffic was still flowing.
  Each `dst=` value is now parsed as an address and compared as one.
- The conntrack table is read once per tick instead of once per mapping, and
  the read happens off the runtime thread. The whole file was read and scanned
  for each mapping in turn, while the pool lock was held, on the same
  single-threaded runtime that serves DNS. The tick now takes one snapshot with
  a blocking task before it takes the lock, and the pool does a map lookup per
  mapping.
- A conntrack source that cannot be read is reported. It still counts as zero
  sessions for every mapping, as it always has, so reclamation keeps working
  rather than pinning the whole pool; but the first failure and each change of
  outcome after it are now logged, so an unreadable source is no longer
  indistinguishable from an idle one. A source that fails identically every
  tick is logged at debug rather than warn on a repeat.
- A DNS query that refreshes a draining mapping now cancels its old grace
  period. Previously the address could be reclaimed while the client's renewed
  DNS answer was still valid. The mapping now survives the full renewed TTL
  and a fresh grace period before it can be reused. Contributed by Martti
  Malmi (#169).
- `fips-gateway` exits when its DNS listener cannot bind, or stops while the
  gateway runs, instead of staying up with `.fips` resolution dead, so systemd
  or procd restarts it or reports it failed. This applies to a gateway used
  only for port forwards too. An "address in use" error names the service
  likely to hold the port. On an OpenWrt access point with the gateway
  enabled, the gateway had lost its port to the daemon's own mDNS responder
  and `.fips` names stopped resolving with nothing reported. A
  `gateway.dns.upstream` written as a hostname now works: the resolver
  forwards to the address the startup check resolved, where before the check
  passed and the resolver then stopped on the unparsed name.

#### Linux packages

- A `.deb` upgrade whose new daemon cannot start no longer hangs apt. The
  postinst started `fips.service` and then `fips-dns.service` with blocking
  calls, and because `fips-dns.service` requires the daemon, a daemon that
  failed on every start left the second call, apt and everything queued behind
  it waiting for ever with no message. Each start is now queued and waited on
  for at most 60 seconds, 90 for `fips-gateway`. A unit that does not come up
  has its status printed and fails the configure step, so apt exits non-zero
  and names the unit; a masked unit, or one whose condition is not met, is
  reported and skipped.
- The `.deb` maintainer scripts now manage `fips-gateway` with the rest of the
  package's services. An upgrade stopped the daemon, which the gateway
  requires, and never brought the gateway back, so an operator who had enabled
  it lost it until the next reboot; removing or purging the package left the
  gateway's enablement symlink behind, pointing at a unit file that no longer
  exists. The gateway is now stopped before the daemon on upgrade and
  restarted afterwards only when it is enabled and the daemon came up, and it
  is stopped and disabled on remove and purge. A gateway that does not come
  back is reported but does not fail the upgrade.
- Purging the `.deb`, or running `uninstall.sh` from the tarball, now removes
  the `.fips` DNS routing when `fips-dns` was not running at the time. The
  cleanup removed the dns-delegate file from the wrong directory, never removed
  the systemd-resolved global drop-in, and restarted no resolver, so the host
  kept sending `.fips` queries to `[::1]:5354`, where nothing listens any more,
  and `.fips` lookups timed out. Both scripts now remove all four files
  `fips-dns-setup` can write, and restart systemd-resolved or reload dnsmasq or
  NetworkManager when they removed that resolver's file and it is running. A
  failed restart is reported and does not fail the removal.
- The `.deb` now declares `libgcc-s1 (>= 4.2)`. All four binaries link
  `libgcc_s.so.1`, but cargo-deb removes every libgcc entry from the
  dependencies it derives, so the package never said so. `libc6` depends on
  `libgcc-s1` on Debian 12 and Ubuntu 22.04, 24.04 and 26.04, so installs there
  were not affected. A new check, `testing/check-deb-depends.sh`, runs
  `dpkg-shlibdeps` over the package's binaries on every build and fails the
  build when the declared `Depends` leaves out a library the binaries need, or
  states a floor lower or higher than the one they need. A dependency the
  packaging tool drops, including one it drops after only a warning when it
  cannot resolve a binary, now fails the build instead of shipping.
- The `.deb` now recommends `nftables`, and both AUR `PKGBUILD` files list it
  as an optional dependency. `fips-firewall.service` runs `/usr/sbin/nft`, so
  enabling it on a host without nftables failed at start. It is a
  recommendation rather than a dependency because the firewall unit is opt-in
  and the daemon itself does not need `nft`.
- The release `PKGBUILD` now lists `dbus` as a runtime dependency. The `fips`
  binary links `libdbus-1`, and the `fips-git` package already declared it.
- `-V` on binaries built into the Linux packages now includes the source
  revision, as `<version> (rev <git-hash>)`. The build image had no git, so
  every container-built binary printed the version alone. A package built from
  a git worktree still has no revision, because the worktree's git directory is
  outside the tree the build sees. The build image's tag now includes a hash of
  its Dockerfile, so a host with an older image cached builds a new one instead
  of reusing it.
- `packaging/debian/build-deb-container.sh` now returns the package it just
  built. It picked the most recently modified `fips_*.deb` in the output
  directory that sorted last by name, so a package with a higher version left
  there by an earlier run was returned instead.

#### OpenWrt

- A new OpenWrt install no longer enables and starts `fips-gateway`. The
  generated postinst turned it on unconditionally, contradicting the init
  script's own header, the package README and the deployment tutorial, all of
  which say the service ships disabled and is enabled deliberately. The
  documented `service fips-gateway enable` / `service fips-gateway start` steps
  are unchanged, and the shipped `fips.yaml` still carries `gateway.enabled:
  true`, so enabling the service is all that is needed.
- **The first opkg upgrade to this release re-enables and starts
  `fips-gateway` on any router that has the `.ipk` installed, including one
  where the gateway was disabled by hand.** opkg runs the outgoing package's
  prerm, and every released `.ipk` prerm disabled the service on its way out,
  leaving nothing behind that says whether the operator wanted it on, so an
  upgrade cannot tell the two apart and keeps the gateway running rather than
  silently turning off a working one. If you had disabled it, run
  `service fips-gateway stop` and then `service fips-gateway disable` once
  after upgrading. Stopping it hands dnsmasq's `.fips` forwarding back to the
  daemon; disabling it alone leaves it running. An `apk` upgrade on
  OpenWrt 25 runs only the incoming package's scripts, so it keeps the
  gateway's enabled state from the first upgrade on. Later upgrades preserve
  whatever state the service is in: the new prerm stops the services on an
  upgrade but no longer disables them.
- An `apk` upgrade on OpenWrt 25 now restarts `fips`, and restarts
  `fips-gateway` if it was enabled, so the new binaries run without a reboot.
  apk-tools v3 runs only the incoming package's pre-upgrade and post-upgrade
  scripts, and the `.apk` registered neither, so an upgrade replaced the files
  on disk and left the old processes running until a reboot or a manual
  restart.
- `start_service` in the `fips-gateway` init script now reads `gateway.enabled`
  from `/etc/fips/fips.yaml` before doing anything. Starting a gateway that the
  config disables used to hand dnsmasq's `.fips` forwarding to the gateway's
  port, add the LAN prefix and advertise the pool route, and only then start a
  daemon that exits immediately because the gateway is disabled, leaving `.fips`
  resolution pointed at a port nothing listens on.
- The packages no longer ship `/etc/dnsmasq.d/fips.conf`. OpenWrt's dnsmasq
  builds its config from UCI and never reads that directory; `.fips`
  forwarding has always come from the UCI server entry, which is unchanged. An
  opkg upgrade removes the old file, and an apk upgrade keeps it only if it
  was modified. Either way nothing reads it.
- The package README's upgrade commands and default settings are corrected.
  It now gives the `apk add` command for OpenWrt 25, where there is no opkg,
  and for OpenWrt 24.10 and earlier a plain `opkg install` in place of
  `--force-reinstall`, which removed and reinstalled the package and so left
  `fips-gateway` disabled. Its description of the default config now matches
  the shipped `fips.yaml`.
- The `.ipk` and `.apk` packages now install the same maintainer scripts. The
  four script bodies live in `packaging/openwrt-ipk/scripts/` instead of inside
  heredocs in the two build scripts, so the scenarios in `testing/openwrt/` run
  what ships.

#### Windows

- The Windows service now writes its log to `C:\ProgramData\fips\fips.log`,
  rolled at 10 MiB with four old files kept. A service has no standard output,
  so everything the daemon logged in service mode was lost, including
  config-load failures and panic messages. A foreground run still logs to the
  console.

#### FreeBSD

- The daemon's log, `/var/log/fips.log`, is now rotated. The package ships a
  newsyslog entry that keeps five compressed generations of 1000 KB, and the rc
  script starts `daemon(8)` with `-H` so it reopens the log after a rotation.
  The log used to grow without bound.

#### Links and transports

- A heartbeat whose send failed no longer counts as one that was delivered. The
  send was recorded before it was attempted, so a peer whose heartbeat could not
  go out was treated as heartbeated and was not tried again for a whole
  `heartbeat_interval_secs`, although it had heard nothing and its own link-dead
  timer was running. The attempt and the delivery are now recorded separately:
  the interval that paces a healthy peer advances only on a send that returned
  cleanly, and a peer whose send failed is retried after a shorter fixed
  interval instead. That retry interval gates only a peer whose last attempt
  failed, so it cannot clamp a `heartbeat_interval_secs` configured below it.
- A peer that moves to a new address now loses the per-peer `connect(2)`-ed UDP
  socket pinned to the address it left. `set_current_addr` returns whether the
  address actually changed so the caller can drop the stale socket, and the
  decrypt-worker completion path already acted on that return; the in-line
  decrypt path discarded it, so the socket stayed installed and the send path
  kept preferring it over the wildcard listen socket.
- A peer reached by NAT traversal now gets its per-peer connected UDP socket.
  The adopted traversal socket carried no address-reuse flags, so the connected
  socket's bind to the same port was refused with `EADDRINUSE` on every tick and
  the peer never left the unconnected path. The flags are now set when the
  socket is adopted, after its bind, so the traversal bind still receives a
  port no other socket holds.
- A configured `ble:` transport that this build cannot construct is now
  reported. The only warning for it was compiled into test builds alone, where
  logging is compiled out, so macOS, Windows, FreeBSD, OpenWrt and other musl
  builds, and Android without a BLE radio armed before start, dropped the block
  silently while reporting healthy. The daemon now warns once per configured
  instance at startup, naming the reason. The shipped example configs no longer
  say BLE needs a `ble` Cargo feature, which does not exist: the common
  `fips.yaml` names the builds that have the transport, and the OpenWrt
  `fips.yaml` drops its BLE example, since its musl builds never include it.

#### Sessions and rekey

- A session whose last handshake message is lost no longer stays one-sided.
  The initiator sent msg3 once and treated the session as established at once;
  when that one datagram was lost, the responder kept waiting for it and
  dropped every frame the initiator sent, and nothing sent msg3 again, because
  the responder's repeated SessionAck was refused as arriving in the wrong
  state. The session stayed that way until the next session rekey, or with
  periodic rekey switched off, indefinitely. The initiator now keeps its msg3
  and resends it on the handshake resend interval, with backoff, until a frame
  from the responder authenticates or `handshake_max_resends` resends have gone
  out. The wire format is unchanged: the resend carries the same msg3, and a
  responder that already completed the session refuses the duplicate as before.
- A session rekey this node started no longer stays in flight forever when its
  setup or the peer's ack is lost. Nothing resends a rekey setup, and the only
  expiry covered a rekey the peer started, so one lost datagram left the
  rekey pending and blocked every later one: the session kept its current keys
  and stopped rotating them. The rekey now expires on the handshake timeout,
  timed from when this node sent its setup, and the next tick starts a fresh
  one. A forged ack cannot extend it. Expiries are counted as
  `rekey_unanswered`. The wire format is unchanged.
- A link rekey whose reply is lost no longer splits the link. The node that
  answered a rekey used to switch to the new keys on its own next tick, before
  the other side had them; when the reply was lost, frames from the answering
  side were dropped until the link was torn down. The answering side now
  switches only when a frame on the new keys arrives from the side that started
  the rekey, and drops keys that were never adopted after a hold (120 s by
  default) so the next rekey can proceed.
- A node with no coordinates cached for a session's destination no longer
  sends its own coordinates in their place. The lookup that supplies them falls
  back to the node's own coordinates, which a first-contact SessionSetup needs
  because its destination field cannot be empty, but the established data path,
  the standalone CoordsWarmup and the rekey SessionSetup used the same
  fallback. Every receiver files the destination coordinates it is sent under
  the destination's address, so a destination reached this way cached its own
  address under the sender's coordinates. On a cache miss a data frame now goes
  out without coordinates and leaves the warmup budget for the first frames
  after the cache is refilled, a standalone CoordsWarmup is not sent, and a
  rekey SessionSetup, which can only miss for a direct peer, carries the
  coordinates that peer announced. First-contact setup is unchanged. The wire
  format is unchanged.

#### Routing and discovery

- A node now re-announces its bloom filter when a peer starts or stops using
  it as parent. A node's outgoing filter merges only its tree peers' filters,
  and nothing re-marked the other peers when a peer's tree announce changed
  whether it named us as parent, so our parent kept the old filter.
  Destinations under a new child stayed missing from discovery, and a departed
  child's stayed advertised, until some unrelated change. The re-announce fires
  only when that relation flips and only to peers whose filter actually
  changed, so ordinary tree churn does not multiply announce traffic.
- A bloom filter announce lost on the link is now resent. A node counted an
  announce as delivered once the transport accepted it, and announces go out
  only when a filter changes, so a dropped datagram or a link outage shorter
  than the dead timeout left the peer holding the old filter until something
  else changed, and destinations could stay missing from discovery. The node
  now confirms each announce from the link's existing receiver reports,
  resends when they show a loss, and resends once after 30 seconds when the
  reports cannot confirm it. Resends over one peer connection are limited to
  six a minute, and to one a minute while losses persist.
- A spanning-tree announce lost on the link is now resent. A node counted a
  tree announce as delivered once the transport accepted it, so after a
  dropped datagram or a link outage shorter than the dead timeout the peer kept
  our old tree position until the periodic re-broadcast, up to a minute later,
  and a node with only one peer had no periodic re-broadcast at all. Meanwhile
  the peer could leave destinations out of discovery or route toward them by
  stale coordinates. The node now confirms each tree announce from the link's
  receiver reports, as it does for bloom filter announces, resends it when
  they show a loss, and resends it once after 30 seconds when they cannot
  confirm it, under the same limits.

#### Node health and control socket

- A DNS responder or TUN thread that dies now degrades the node's published
  health, and a dead responder's address is retracted. The responder's exit
  report followed a loop that never returns, so it could not run, and a panic
  in the responder or in either TUN thread unwound past its report. The node
  kept reporting healthy with the child gone and kept publishing the DNS
  address with nothing answering on it. Each child now runs inside a wrapper
  that catches a panic, logs it, and reports the exit either way. A deliberate
  stop still reports nothing.
- `show_links` (`fipsctl show links`) now reports the traffic a link has
  carried. Its `packets_sent`, `packets_recv`, `bytes_sent`, `bytes_recv` and
  `last_recv_ms` were read from counters on the link record that nothing on
  the data plane ever wrote, so every link reported zero however much traffic
  it carried, while `show_peers` counted the same traffic on the peer. A link
  bound to an authenticated peer now reports that peer's counters, so the two
  queries agree for the same `link_id`; a link still in handshake has no peer
  yet and still reports zero. The counters follow the peer across address
  changes, while the row's `transport_id` and `remote_addr` stay those the
  link was created with. The counters cover authenticated link frames only, so
  they are not expected to match the transport totals in `show_transports`.
  The response shape is unchanged. Fixes #158.
- `show_peers` (`fipsctl show peers`) now reports a peer that has gone quiet
  as `stale`. Its `connectivity` was read from a state that nothing outside
  the tests ever changed, so every peer read `connected` until it was
  removed, including one that had stopped answering tens of seconds earlier.
  The value is now derived from how long the peer has been silent: `connected`
  while its idle time is at or below `heartbeat_interval_secs`, and `stale`
  above it, the same rule that decides whether discovery re-dials an active
  peer on the path it already has. The `reconnecting` and `disconnected`
  values the open-discovery tutorial described never occurred, and the
  tutorial no longer lists them. The response shape is unchanged.

### Security

#### Gateway

- A `.fips` query the gateway answers without an address no longer takes an
  address from the pool. Every query type was allocated a mapping before the
  code looked at what the client had asked for, and an A or HTTPS query was
  then answered with NODATA, so any host that can reach the LAN resolver could
  consume the pool one name at a time with a query type it is never given an
  address for. Only AAAA and ANY allocate now. A non-AAAA query for a name that
  already has a mapping still refreshes that mapping's TTL clock, so a client
  querying both types does not lose half of its refresh.
- The gateway's virtual-IP pool now limits how many mappings it holds and how
  fast it creates them. Any host that can reach the LAN resolver could ask for
  one new `.fips` name after another, and each got a mapping until the 65,535
  addresses ran out, while every mapping made each NAT rebuild, each pool tick
  and shutdown slower. The pool now refuses a new name once it holds 1000 live
  mappings, and admits new names at 10 per second after a burst of 50. A
  refused query gets SERVFAIL, and the gateway's "Pool allocation failed"
  warning says which limit refused it. A name that already has a mapping is
  answered before either limit is consulted, so names in use keep resolving
  when the pool is full. The limits are compiled in, not configured.

#### Windows

- Windows now keeps its config, key, hosts and peer ACL files in
  `C:\ProgramData\fips`, the directory the service installer writes to. The
  config search, the key directory and the peer ACL defaults disagreed: the
  config search never looked in `C:\ProgramData\fips`, so the service depended
  on the `FIPS_CONFIG` the installer set, `fipsctl keygen` wrote to the
  per-user `%APPDATA%\fips`, and a `peers.deny` placed beside the hosts file
  was never read, so the ACL failed open. A key left in `%APPDATA%\fips` is
  still used by a persistent node when the new directory has none, with a note
  to move it. For one release, a `peers.allow` or `peers.deny` left at the old
  `\etc\fips` location is still read when the new directory has no such file,
  with a warning naming both paths.
- The Windows service installer now restricts `C:\ProgramData\fips` to SYSTEM
  and Administrators. The directory inherited `C:\ProgramData`'s default ACL,
  which lets any local user read the files in it and create new ones, so any
  local account could read the node's key, or create a missing `fips.key`,
  `fips.yaml` or `hosts` that the service then used. The installer creates the
  directory with the restricted ACL, or replaces the ACL of an existing one,
  resets the files already in it to inherit it, and refuses to continue if the
  directory or anything in it is a link or a folder, or if the directory is
  owned by another account. After moving files into the directory, stop the
  service and rerun the installer; it cannot replace `fips.exe` while the
  service runs. A foreground run from an unelevated prompt can no longer read
  the files there.
- The Windows service installer now creates empty `peers.allow` and
  `peers.deny` files in `C:\ProgramData\fips`. The service read these lists
  from `\etc\fips` on the system drive, where any local user can create files,
  so a planted list was enforced; for this release it still falls back there
  when a file is missing from `C:\ProgramData\fips`. An empty file allows
  every peer; to clear a list, empty its file rather than deleting it. The
  installer stops when either file exists under `\etc\fips` and not in
  `C:\ProgramData\fips`, so an upgrader's list is neither enforced from the
  old location nor dropped unreviewed: review it, move it into
  `C:\ProgramData\fips` or delete it, and run the installer again. Windows
  upgraders should stop the service and rerun `install-service.ps1`.

#### Links and transports

- Two inbound TCP connections that share a peer address but arrive on different
  local addresses no longer share one pool entry. The kernel names a connection
  by its four-tuple, so a listener on a wildcard address, which is what the
  shipped configuration binds, can accept two connections whose peer `ip:port`
  is the same on two different local addresses. The pool was keyed by the peer
  address alone: the second connection's entry replaced the first's while the
  inbound-connection counter counted both, the first connection's teardown then
  removed the second's entry, and the second's own teardown found nothing to
  remove, so the counter ended one above the connections it counts. That counter
  gates the inbound connection limit, so a host repeating the collision could
  hold it at the limit and lock out further inbound TCP connections until the
  daemon restarted. Inbound entries now carry the accepted socket's local
  address in their pool key as well as the remote one.

#### Sessions and rekey

- A SessionAck that fails to read no longer ends a session rekey this node
  started. The handler took the rekey handshake off the session before reading
  the ack's msg2 and abandoned the rekey when the read failed, although nothing
  authenticates the ack before that read and the only tie to the rekey is the
  datagram's source address. The handshake is now rolled back to its state
  before the read, so the peer's genuine ack still completes the rekey,
  and the refusal is counted as `ack_handshake_failed`, as it already was for a
  first-contact session. The wire format is unchanged.
- A forged rekey msg2 no longer takes the link down. The rekey initiator gave
  up its handshake before reading msg2 and abandoned the cycle when the read
  failed, although nothing authenticates a msg2 ahead of that read. Anyone on
  the path who saw the rekey msg1 go out could answer first with a msg2 of the
  right size under the index msg1 carries in cleartext. The responder had
  already committed its new session by then and cut over on its next tick, so
  the two ends were left on different keys: frames from the responder were
  dropped at once, frames to it failed once its drain window closed, and each
  end removed the other on the link-dead timeout about 30 s later. A msg2 that
  fails the read now leaves the handshake as it was before the read, along
  with the msg1 resend schedule and the msg2 dispatch entry, so the
  responder's genuine msg2 still completes the rekey. In exchange, every such
  forgery now costs the initiator the msg2 key agreement until the cycle ends,
  where before only the first one did; the msg1 resend budget bounds that. The
  wire format is unchanged.

#### Routing and discovery

- A node no longer publishes NIP-09 deletion requests signed with its routing
  key after a NAT traversal attempt. Each request put the node's public
  identity next to the ids of its offer and answer gift wraps on every relay it
  reached, which the one-time signing keys on those wraps exist to prevent, and
  most of the requests deleted nothing, since a relay deletes a gift wrap only
  at its recipient's request. A relay that stores the wraps now keeps them
  until their NIP-40 expiration; relays that do not store ephemeral events
  never held them. The advertisement retraction still sends its deletion
  request, since that names an event the routing key signed itself. The
  discovery and traversal design documents describe the new behaviour.

#### Dependencies

- The lockfile moves `rustls` from 0.23.43 to 0.23.45, for RUSTSEC-2026-0285:
  0.23.43 accepted TLS 1.3 handshake messages across encryption-level
  boundaries. It is the TLS client the Nostr relay connections use, so every
  default build reached it. The update is within the version range the
  dependencies already allowed.

## [0.5.1] - 2026-09-06

### Fixed

#### Discovery

- A node no longer relays away the answer to its own lookup. A request is
  flooded to every tree peer whose bloom filter claims the target, so a false
  positive can send a copy out into the wider network and circulate it back to
  the node that originated it. The only identity test on arrival was whether
  the request named this node as the target, which a lookup this node
  originated never satisfies, so the copy was filed in the request dedup cache
  as ordinary transit under this node's own `request_id`. When the target
  answered, the reply was reverse-path forwarded to the peer that looped the
  request, the pending lookup was never satisfied, and discovery reported that
  its requests went unanswered while the answers were in fact arriving. An
  inbound response is now matched against this node's outstanding lookups
  before the transit dedup record, and a returning copy of this node's own
  request is dropped as the duplicate it is rather than recorded, so that id
  never enters the transit cache at all. This was a race rather than a hard
  failure: a reply that beat the looped copy found a clean cache and
  succeeded, and the failure grew likelier as the bloom fill ratio rose.
  Contributed by Arjen.

- A lookup request of this node's own, returning to it, is no longer counted as
  a duplicate from the peer that delivered it. The fix above drops that copy,
  and it recorded the drop under the existing `req_duplicate` rejection, whose
  documented meaning is that a peer resent a request. A returning copy has a
  nonzero floor in healthy operation and rises with the bloom fill ratio, so
  folding the two together put a permanent number on a counter an operator
  reads as neighbour misbehaviour, and made the two events indistinguishable.
  It now has its own rejection reason and counter, `req_own_loopback`, shown in
  `fipstop` as "Own Loopback". `req_duplicate` returns to meaning only what it
  says.

#### Packaging

- The Linux `.deb` and the systemd tarball now install and run on Debian 12 and
  Ubuntu 22.04. Every Linux artifact from v0.3.0 through v0.5.0 was built on the
  newest available runner, whose C library made the standard library's `pidfd`
  references a hard `GLIBC_2.39` version requirement instead of the weak,
  runtime-checked ones it is meant to compile to. The loader refuses an image on
  that entry alone, so `fips`, `fipstop` and `fips-gateway` could not start;
  `fipsctl` was unaffected, which is why an install that was checked by running
  it looked healthy while the daemon was dead. No source code caused this and
  none was changed. The Linux artifacts are now built in a container pinned to
  the oldest supported distribution, declared with the floor in
  `packaging/build-floor.env`, and every producer on the release path runs
  `testing/check-glibc-floor.sh` on what it made, so a package or a tarball that
  would not load fails the build rather than reaching a user. The deprecated
  host-build targets in `packaging/Makefile` are not on that path and are not
  floor-checked. The declared
  dependency is derived from the binaries instead of hand-written, so it states
  the floor it was built against.

- The `.deb` install suite no longer hangs when the daemon it installed cannot
  run. It started `fips-dns.service` with no timeout, and that unit is
  `Type=oneshot` with `Requires=fips.service`, so a daemon that cannot execute
  is restarted every five seconds for ever, the oneshot start job is never
  dispatched, and `systemctl start` never returns. The suite then produced no
  failure line, no results line and no exit status at all, which is the whole
  class of fault it exists to find: it stopped reporting at exactly the point it
  was most needed. Observed at 21 minutes against a package whose binaries could
  not load. The start is now queued rather than waited on, with a bounded wait
  for the unit to become active, so a dead daemon fails the suite instead of
  stalling the run that gates artifact publication.

## [0.5.0] - 2026-08-30

### Added

#### Platforms

- FreeBSD support for the daemon, `fipsctl`, and `fipstop`, on x86_64 only:
  native TUN datapath (TUNSIFHEAD address-family framing, kernel-assigned
  `tunN` device name as with `utun` on macOS), clean service teardown,
  `/usr/local/etc/fips` config search path, and `/var/run/fips`
  control-socket default (both shared with macOS). The `hosts`,
  `peers.allow` / `peers.deny` and `fipsctl keygen` defaults follow the
  same `/usr/local/etc/fips` layout as macOS; that move and its startup
  warning are described by the three macOS path entries under `[0.4.2]`
  below, which this platform inherits.
  `fips-gateway` remains Linux-only. Native `.pkg` packaging under
  `packaging/freebsd/`
  (`make freebsd`) with rc.d services, a `fips` control-socket group,
  service stop/restart across `pkg upgrade`, and `.fips` DNS integration
  for `local_unbound`/`unbound`/`dnsmasq`. mDNS LAN discovery works via
  `mdns-sd` 0.20 (`socket-pktinfo` 0.4.1, the first release that builds
  on FreeBSD). Daemon logs now disable ANSI color when stdout is not a
  terminal (all platforms). No aarch64 FreeBSD artifact is produced and
  that combination is not verified here.

- Android-ready core, supported as an embedded crate rather than as a
  standalone daemon: there is no Android daemon artifact, since the library is
  the delivery form. The daemon's
  desktop transports and TUN operations are
  gated by `target_os` rather than by Cargo features, so a plain `cargo build`
  compiles for every target with no flags and Android self-excludes the raw
  Ethernet transport as Windows already did. `Node::enable_app_owned_tun()`
  gives an embedder that owns the TUN file descriptor (an Android
  `VpnService`, for instance) a channel pair for exchanging IPv6 packet bytes
  with FIPS instead of FIPS creating a system TUN device, and `start()` then
  performs no system-TUN or `CAP_NET_ADMIN` operations. Packets entering this
  way bypass `handle_tun_packet`, so the embedder must push only
  `fd00::/8`-destined packets and clamp TCP MSS on outbound SYNs. Desktop
  builds are unchanged and no Cargo features are introduced.

- `Node::dns_local_addr()`, the DNS companion to the app-owned TUN interface
  above.
  An embedder whose resolver is pointed into the tunnel has no system socket
  aimed at the built-in `.fips` responder, so the accessor reports the address
  read back off the bound socket: `dns.port = 0` therefore yields the
  kernel-assigned port, and it returns `Some` only while the responder is up.
  Read it once, after `start()` returns and before the node is moved into a
  background task; it is not a liveness feed (#136).

#### Native datagram API

- A native datagram API addressed by public key, off by default, with a
  surface that may still change. A client process opens a flow to a
  peer's public key on a chosen port and sends and receives datagrams on a
  file descriptor the daemon hands it: no IPv6 emulation, no TUN device and no
  DNS, a datagram travelling from key to key. **The wire needs no change and
  gets none.** Every FSP data packet has carried a port pair inside its AEAD
  envelope since v0.2.0 and port 256 is simply the IPv6 shim, so what was
  missing was a way for a program to ask for a port of its own and be handed
  the traffic. The x-only public key is the address and an npub is that key
  written in bech32, so converting between them is a local encoding rather
  than a lookup or a name service; the 16-byte node address that travels on
  the wire is a truncated hash of the key, does not invert, and appears
  nowhere a client can see. A listener is a descriptor: the daemon writes one
  message per arrival to it, carrying the new flow's descriptor and the peer's
  address, so poll, select and epoll work on a listener and accepting is a
  `recvmsg`. There is no accept command and no reject command, and refusing a
  flow is closing the descriptor you were handed. The Rust surface mirrors
  `std::net`, with `FipsStream::connect`, `FipsListener::bind`, `incoming`,
  `accept`, `io::Result` and an errno mapping rather than a bespoke error
  type, plus `set_nonblocking`, `AsFd` and four deadline methods under the
  names and signatures `std::net` uses for the same jobs. One rule has no
  counterpart in Berkeley sockets and a client author must know it: the v1
  wire carries no half-close, so nothing peer-driven ever closes a flow, and a
  server written to read until the flow ends waits for a signal that cannot
  arrive. The listener uses `SOCK_SEQPACKET` on Linux and `SOCK_DGRAM` on macOS
  and FreeBSD; both keep the message boundaries the API's contract with its
  clients rests on. macOS does not implement `SOCK_SEQPACKET` for `AF_UNIX` at
  all. FreeBSD accepts the constant and returns a socket that is not an
  atomic-record socket, so consecutive messages coalesce and a zero-length
  message is dropped rather than delivered; both were measured on the FreeBSD
  15.1 image rather than reasoned about. The three kernels signal a closed
  peer differently and were measured too, so the receive path treats a Darwin
  or FreeBSD `ECONNRESET` as end of file alongside the `POLLHUP` and
  zero-byte read that Linux gives. `EAGAIN` is deliberately not in that
  company: it means the socket is empty and the peer alive, so it stays an
  error and the caller waits again. **A zero-length payload has one known
  limitation.** A closed peer latches `POLLHUP` while its messages are still
  queued, so that flag alone cannot say whether a zero-byte read is an empty
  datagram or the close; the receive path also asks `FIONREAD`, and bytes still
  queued prove a further message is waiting. That leaves one case unresolved:
  a zero-length datagram that is the last message before a close is reported as
  the close, because reading it drains the queue and a zero-length message
  contributes no bytes to `FIONREAD`. A client should not give a zero-length
  payload a meaning of its own, and should carry a one-byte discriminator
  instead.

#### OpenWrt mesh

- OpenWrt 802.11s open-mesh backhaul: router-to-router radio links with FIPS
  providing all encryption, authentication and routing over bare L2 neighbor
  links. The mesh runs open with `mesh_fwding 0`, since SAE would duplicate the
  Noise layer and force ath10k raw mode, and FIPS's spanning tree is the
  routing layer. `fips-mesh-setup` is an opt-in UCI helper creating a per-radio
  mesh point (`radio0` to `fips-mesh0`, `radio1` to `fips-mesh1`, with a
  free-index fallback and a collision guard); radio setup stays opt-in because
  a package must not commandeer radios on install. A dual-band router gets one
  instance per radio, and FIPS treats the two paths as failover rather than
  multipath: cross-connection resolution keeps one active link per peer and the
  second band stands by, re-establishing after keepalive timeout. The shipped
  `fips.yaml` carries the `mesh0`/`mesh1` Ethernet-transport entries commented
  out, so a stock install that never creates them logs no per-boot
  interface-missing warning; the helper uncomments the matching block when it
  creates the interface and re-comments it on remove (#123).

- OpenWrt open `!FIPS` access SSID, stacked on the mesh backhaul above: every
  FIPS router broadcasts the same open SSID, forming one standard ESS that
  phones and laptops save once and roam between natively, with the Noise
  handshake as the only security layer. The leading `!` sorts it to the top of
  alphabetically ordered network pickers, and the encryption type must be
  uniform across routers or clients treat the ESS as different saved networks.
  `fips-ap-setup` is an opt-in UCI helper creating the `fips-ap0` open AP on an
  isolated network with a static ULA /64 and RA-only odhcpd addressing:
  stateless SLAAC with no DHCP, the minimum that satisfies Android's
  provisioning check, behind a locked-down `fips_ap` firewall zone with no
  path to `br-lan` or the WAN, reaching only ICMPv6, mDNS and the FIPS
  transports. There is no internet by design, so phones keep cellular as their
  default route (#126).

#### Node lifecycle

- A bounded graceful-shutdown drain phase, controlled by the new
  `node.drain_timeout_secs` (default 2s). On the shutdown signal the node
  broadcasts Disconnect to all peers and then keeps serving for that window,
  exiting early once all peers are gone, so in-flight traffic settles and peers
  observe the disconnect before the transports close, where previously teardown
  was immediate. The published node state gains a `Draining` variant visible
  via control queries during the window. The immediate stop path used by
  non-daemon callers is unchanged.

#### Transports & config

- The UDP transport's listen socket descriptor can now be handed to an
  embedder, for hosts that associate a socket with one interface or network
  and steer inbound traffic by that association rather than routing by
  destination address. On such a host a peer reachable only over a secondary
  network fails in a way FIPS can neither see nor fix: the address is
  well-formed, the send succeeds, the peer replies, and the host discards the
  reply before it reaches our socket, so the link retries msg1 forever with no
  error surfaced anywhere. The correction is a socket option chosen against
  host state FIPS has no basis to reason about, so the descriptor goes to
  whoever does. Call `Node::enable_app_owned_udp_fd()` after `Node::new` and
  before `start()`, and read `AppOwnedUdpSocket { instance, fd }` off the
  returned channel once the transport is up, following the existing
  `enable_app_owned_tun` contract. One message is sent per UDP transport that
  binds, so a multi-listener configuration yields all of them; nothing is sent
  when no UDP transport is configured or one fails to bind, so an embedder
  tells "no socket" from "here is the socket" by the receive timing out. The
  `instance` field is the name the listener was configured under, `None` for a
  single unnamed instance, and it is what makes more than one listener usable:
  transports are created by iterating a map, so arrival order is luck, and an
  embedder whose whole purpose is to bind one socket to one network would
  otherwise have to guess which socket it just received. Guessing wrong pins
  one lane's socket to the other lane's network, which is the failure the
  interface exists to correct. FIPS keeps owning the socket, and
  the descriptor carries no promise beyond "this is the transport's socket,
  and it is open now". Two limits: the per-peer connected-UDP sockets that
  Linux and macOS open after `start()` returns are not covered, and a
  transport that adopts a socket handed in by the traversal bootstrap does not
  deliver one. Unix only, since the Windows UDP backend has no descriptor.

- A peer address may name which *instance* of a transport it belongs to, as
  `transport: "udp/aware"` rather than `"udp"`, where the part after the slash
  is the key the transport was configured under. A node running several
  instances of one type could not be told them apart by a dialer: both bind
  wildcard sockets, so the address-family test matches either, and selection
  fell through to the lowest transport id. One socket carried every dial and
  the other never carried traffic. A bare type is unqualified and matches any
  instance, which is what every existing configuration and caller produces, so
  nothing changes for a node that does not use the syntax. A qualified name is
  never substituted with a different instance: that is the wrong-lane dial the
  syntax exists to prevent, so an unmatched name fails the address instead, and
  the same name is what an embedder binds by and what the dialer routes on. The
  slash is already how FIPS qualifies an instance inside an address
  (`eth0/aa:bb:...`) and cannot occur in a type name. Only UDP resolves an
  instance name today; an address that qualifies any other transport type is
  refused rather than matched loosely. **Because a qualified name never falls
  back, the configuration validator rejects one that no configured transport
  answers to**, naming the peer, the instance asked for and the instances that
  exist. Otherwise the address would simply be skipped at every dial, which is
  invisible for a peer that has a second address that works: the lane would
  never carry traffic and nothing above debug logging would say so.

#### Bluetooth LE

- The BLE transport is refactored so the code common to Linux and Android is
  implemented once, with a separate backend for each platform, and gains a
  reliability pass closing several defects a two-node field capture surfaced.
  The module gate is now `ble_available`, meaning glibc Linux or Android
  rather than `target_os = "linux"`, so the transport is no longer conflated
  with one of its backends; musl is excluded and a platform with no concrete
  backend fails the build rather than compiling a transport that starts,
  reports itself up and never peers. The receive path recovers packet
  boundaries from the 4-byte FMP common prefix instead of assuming one read
  returns one whole packet, which held only for BlueZ's `SOCK_SEQPACKET` and
  not for a stream-oriented backend such as Android's `BluetoothSocket`, where
  fragments shipped up as runts that FMP and Noise rejected and coalesced
  tails were silently truncated. A peer is recognised by node identity rather
  than by its link address, so a phone rotating resolvable private addresses
  no longer presents as a new device on every rotation and defeats the
  already-connected guards. The L2CAP PSM is decided by the backend: `listen`
  reports the PSM it actually bound, the advertisement carries it beside the
  128-bit service UUID, and a dialer learns it from the scan, which is what
  Android and macOS require since both assign the PSM rather than letting an
  application request one. Android gains an embedder-supplied radio backend
  driving a radio the embedder installs into a per-node slot with
  `Node::enable_app_owned_ble_radio()`, called after `new()` and before
  `start()`, because its Bluetooth APIs sit behind a permission and
  foreground-service model only the application can satisfy. Stopping the
  transport now stops the scan as well as the advertisement, which matters
  only where the embedder owns the radio: BlueZ ends discovery when the
  scanner's event stream drops, but an app-owned radio went on scanning for
  the life of the process. Probe retry backs off by powers of two with a
  capped retry book, and each connect outcome has its own counter and
  structured log line carrying the role, outcome, PSM and time to
  conclusion. Inbound handshakes run off the accept loop, eight in flight
  and aborting the oldest at the bound, where the exchange previously ran
  inline and held the loop for its full 5-second deadline, making effective
  inbound concurrency one.

#### Observability & measurement

- An optional tick-body profiler behind the new `profiling` Cargo feature,
  **off by default**. When enabled, `fipsctl profile tick on [--dir PATH]` /
  `off` / `status` starts and stops a capture at runtime with no restart. Each
  capture writes one tab-separated file (default `/var/log/fips`, capped at
  32 MB) carrying, per ten-second interval, the exact count, max and total for
  every step of the rx-loop tick arm, the whole-tick span, and gauges for ticks,
  peer count, the gap between successive tick-arm entries and the resulting
  arm-starvation delay. With the feature off the instrumentation macro is a pure
  pass-through, so a default build contains no timing code on the tick path.
  `LogsDirectory=fips` was added to the packaged systemd units so the capture
  directory is created and cleaned up declaratively.

- `fipsctl probe <npub|hostname>` answers, for one target, where it sits in
  the spanning tree relative to this node and whether this node can actually
  reach it. The work runs as five stages that report separately, `bloom`,
  `discovery`, `path`, `session` and `rtt`, because one verdict covering
  several findings is what sends an operator to the source: "no peer's filter
  claims this address" says the mesh has never heard of the target, while "a
  filter claimed it and nothing answered" says the opposite. The probe opens
  an FSP session, waits for one MMP receiver report to yield a round-trip
  time, and tears down only what it opened. A session that existed before the
  probe started is never torn down, ownership is decided at the moment of
  action rather than once at the start, and it is re-checked before teardown,
  so a session adopted by traffic underneath the probe is left alone. **The
  path printed is the least-common-ancestor walk computed from the two sets of
  coordinates**, which is the worst-case fallback route rather than the route
  a packet necessarily takes: a cut-through between peers can deliver in fewer
  hops, so the tree distance is an upper bound. Nothing traverses the mesh to
  confirm the hops, and a real per-hop trace needs a wire message that does
  not exist. **Nothing here changes the wire format**; the probe is built from
  messages that already exist. The control socket carries three new commands,
  `probe_start`, `probe_poll` and `probe_cancel`, each returning in well under
  a millisecond with the stages advanced on the daemon's tick, because a probe
  needs a mesh lookup, a Noise XK handshake and at least one remote MMP tick,
  which no single control round-trip could survive inside the socket's
  five-second timeout. A probe that runs and finds a problem is not an error
  response: the status is `ok` and the failure sits in the per-stage verdicts,
  and error responses stay reserved for malformed or inadmissible requests. On
  a terminal the stage block is redrawn in place with a running elapsed on
  whichever stage is working; piped or redirected there is no cursor to move,
  so each row prints once, at the moment it settles, and the transcript ends
  up the same block a terminal leaves behind. `--json` emits exactly one
  document at the end, so a script parsing the report does not have to skip
  past progress output.

#### Packaging & deployment

- A NixOS module and an overlay are exposed from the flake, so a flake consumer
  enables the daemon with one line rather than hand-rolling a systemd unit.
  `overlays.default` adds `pkgs.fips`, and `nixosModules.default` provides
  `services.fips.*`: `enable`, `package`, `configFile`, `openFirewall` (UDP 2121
  and TCP 8443) and `dns.enable`, which routes `.fips` to `[::1]:5354` through
  systemd-resolved declaratively rather than with setup and teardown scripts.
  `packaging/nixos/README.md` documents it with a full consumer `flake.nix`.
  Contributed by Arjen.

- `fipsctl address [npub|hostname]` prints a node's `fd00::/8` mesh address and
  nothing else, without contacting the daemon. With no argument it derives the
  local node's address from `fips.key` in the default key directory, falling
  back to the world-readable `fips.pub` beside it; `--key PATH` names a key or
  public key file elsewhere. This lets an installer or image build write a mesh
  address into a config file at a point where no node is running and none can
  be, and keeps the derivation in one place rather than reimplemented by
  whatever needs it.

- `packaging/debian/build-deb.sh --features <list>` builds the `.deb` with a
  Cargo feature list, which is how an instrumented package is produced for a
  measurement run. The auto-derived dev Version gains a matching `+<features>`
  marker, so a feature build and a default build of the same commit are no
  longer indistinguishable: without it the two carry byte-identical versions,
  an install of one over the other is an apt no-op, and the running node offers
  no way to tell which one it has. The marker sorts above the unmarked build, so
  installing a feature build is an upgrade and reverting to the default build is
  a downgrade: revert with `dpkg -i` rather than `apt install`. `--features` is
  refused together with `--no-build`, which would stamp the marker onto binaries
  the features never reached.

### Changed

#### Naming: discovery split into lookup and rendezvous

- The mesh-lookup control-metrics family is now emitted under the key
  `lookup` in `fipsctl stats metrics` and `show routing`. The former key
  `discovery` is still emitted as a deprecated alias carrying identical
  counters; update dashboards and alerts to read `lookup`.

- The overloaded `node.discovery.*` config table was split into
  `node.lookup.*` (mesh-lookup scalars: `ttl`, `attempt_timeouts_secs`,
  `recent_expiry_secs`, `backoff_base_secs`, `backoff_max_secs`,
  `forward_min_interval_secs`) and `node.rendezvous.*` (peer rendezvous:
  `nostr.*`, `lan.*`). A deployed `node.discovery:` block still loads and is
  folded into the new tables with a one-time deprecation warning; migrate your
  `fips.yaml` to the new keys. This includes the two keys v0.4.2 introduces
  under the old spelling, so an operator upgrading straight from 0.4.2 does not
  have to infer them: `node.discovery.nostr.max_concurrent_offers_per_npub` and
  `node.discovery.nostr.signal_ttl_secs` are now
  `node.rendezvous.nostr.max_concurrent_offers_per_npub` and
  `node.rendezvous.nostr.signal_ttl_secs`.

- The Ethernet transport's per-interface `discovery` flag was renamed to
  `listen` (`transports.ethernet.*`) to match the symmetric `announce`
  (transmit) / `listen` (receive) neighbor-beacon vocabulary. The old
  `discovery:` key is still accepted via a serde alias, so deployed configs
  continue to load unchanged; `Config::to_yaml()` re-emits it under the
  canonical `listen:` name. Update your `fips.yaml` to `listen:`.

- `fipstop`'s Routing State pane renames its `Discovery Requests` and
  `Discovery Responses` sections to `Lookup Requests` and `Lookup Responses`,
  and reads those counters from the canonical `lookup` key rather than from the
  deprecated `discovery` alias. The counters themselves are unchanged, so an
  operator who knows the pane by its old section labels is reading the same
  numbers under new names.

#### Library surface and internals

- The protocol layers were restructured into sans-IO cores with the I/O kept in
  a thin shell, and two new crate-root modules, `nostr` and `mdns`, own peer
  rendezvous and LAN discovery. The crate root also gains the `is_punch_packet`
  helper and the `CoordError`, `MtuExceeded`, `COORDS_REQUIRED_SIZE` and
  `MTU_EXCEEDED_SIZE` exports. This is an internal reorganization with no
  operator-visible behaviour change and no wire change: encoded bytes and decode
  decisions are identical. Its two consequences a reader will feel are the
  library surface under Removed below and the tracing targets in the next entry.

- Tracing targets follow module paths, so the module relocations in this release
  move them. `fips::discovery::nostr::*` becomes `fips::nostr::*`, mDNS moves to
  `fips::mdns::*`, and the protocol subsystems move under `fips::proto::*`
  (`fips::tree` to `fips::proto::stp`, `fips::bloom` to `fips::proto::bloom`,
  `fips::protocol` to `fips::proto::*`, and the mesh-lookup subsystem from
  `fips::discovery` to `fips::proto::lookup`). An existing `RUST_LOG` filter
  naming an old target still parses and simply stops matching, so the symptom is
  missing log lines rather than an error, and a filter that has gone blind looks
  exactly like a subsystem that has gone quiet. Update `RUST_LOG` filters,
  journal-watch recipes and any log-scraping alert accordingly. The four targets
  named explicitly in source rather than derived from a module path
  (`fips::config`, `fips::instr`, `fips::node::handlers::handshake`,
  `fips::node::handlers::rekey`) are unaffected.

#### Node health

- Node health is determined at start completion instead of unconditionally
  reaching a single running state. **Zero transports up is now fatal**: the
  node tears down cleanly and the daemon exits with an error, where it
  previously came up and served nothing. Any configured optional child that
  failed to start, meaning a transport beyond the first, Nostr, mDNS, TUN, DNS,
  or a worker pool, leaves the node degraded but serving, with a warning naming
  what failed, and all configured children up is full health. A child the node
  was never asked to run does not count against it. The published node state
  gains `Degraded` and `Failed`, both visible via control queries, with
  degraded operational and failed not. Exit detection for the DNS task, the two
  TUN threads and mDNS also re-evaluates health at runtime, so a child that dies
  after a healthy start now shows as degraded. For Nostr the watched children
  are the three service loops that cannot return by design (the inbound notify
  loop, the advert publisher and the refresh ticker); `connect_task` and
  `relay_startup_task` are deliberately not watched, because `Client::connect()`
  returns as soon as it has spawned the per-relay background tasks, so a
  finished handle there carries no health signal. Transports and worker pools
  expose no runtime-exit signal yet and are unchanged.

#### Peer handshake

- `node.rate_limit.handshake_resend_interval_ms` no longer governs the **first**
  outbound handshake resend. When msg1 is sent, the peer state machine arms the
  first retransmit deadline from a hardcoded 1000 ms constant
  (`HANDSHAKE_RETRANSMIT_INTERVAL_MS` in `src/peer/machine.rs`), because the
  machine-armed timer rather than the connection's stored deadline is now the
  due signal the retransmit driver fires on. The key still governs the second
  and later resends, alongside `node.rate_limit.handshake_resend_backoff` and
  `node.rate_limit.handshake_max_resends`. The constant equals the shipped
  default of 1000, so a deployment that never overrode the key sees no change;
  one that raised or lowered it will find the first resend still firing at
  1000 ms. The limitation is recorded at the site in the source.

#### Data-plane / transports

- Connected UDP peer drains now batch macOS receives with `recvmsg_x(2)`,
  matching the wildcard UDP receive path instead of issuing one `recv(2)`
  syscall per queued datagram.

- Routing next-hop selection now visits borrowed peers and coordinates instead
  of allocating candidate snapshots for each forwarded packet.

- A connected UDP socket that cannot open now names the syscall that failed and
  the address it was operating on, the local address for `bind` and the peer
  address for `connect`. Both paths previously returned a bare OS error that
  the caller wrapped identically, so a field report of `Address already in use`
  could not be attributed to either, and the two have entirely different
  causes: on Linux a UDP `connect(2)` to a 4-tuple another socket already holds
  returns `EADDRINUSE`, which is not the same fault as `bind` refusing the
  local address. A node at roughly 245 peers was emitting this three times a
  second across nine peers with no way to diagnose it.

#### Observability

- The warning raised when a lookup response carries a path MTU below the
  actionable floor now names the request it refused, as a `request_id` field on
  the log line. Every other warning that handler emits already carried the
  correlator, and this one could not: it is raised while the cached-coordinates
  effect is applied, after the response itself has gone out of scope. An
  operator reading the refusal therefore had a counter and a peer name but no
  way to tie the line to a particular exchange, or to the sibling lines logged
  for it. **Only the log line changes**: the response is still accepted, the
  coordinates are still cached, the sub-floor path MTU is still discarded, and
  the same counter is still charged.

#### Docs & contributor tooling

- Source comments and doc comments were corrected across the modules this
  release restructured. Unresolvable internal references and planning-phase
  locators were removed from comments that exist only on this line, stale
  view-trait documentation was rewritten to describe the shape the restructuring
  produced, and stale liveness claims in the peer machine, executor and timer
  documentation were corrected. No code changed.

#### Packaging & deployment

- Every GitHub Actions reference in the workflows and composite actions that
  exist only on this line is now pinned to a full commit SHA, so the whole
  `.github` tree is pinned or explicitly justified. The branch carries 75
  action references, of which 71 are pinned to a 40-character commit SHA with
  the mandatory trailing version comment and 4 are left on mutable tags by
  explicit allowance (`dtolnay/rust-toolchain@nightly` and three
  `taiki-e/install-action@nextest`); `testing/check-action-pins.sh` reports the
  same 75 and passes. Nine of those references were pinned here, in
  `package-freebsd.yml` and an `android-check` job block, neither of which
  exists on the maintenance branch: the original pinning sweep was authored
  there, never saw these files, and they arrived through the merge still on
  mutable tags, at which point the guard that shipped with the sweep failed the
  branch exactly as intended. The general lesson is worth keeping with the
  guard: a checker authored on the earliest branch is only as complete as that
  branch's file set, and merging it upward gates files it has never swept.

### Deprecated

- The `discovery` metric-family key (control-socket JSON), renamed to `lookup`.
  It is dual-emitted alongside the new `lookup` key during a migration window
  and will be removed.
  Migrate dashboards/alerts from `discovery.*` to `lookup.*`.
- The `node.discovery.*` config table. Its keys were split into `node.lookup.*`
  (mesh-lookup) and `node.rendezvous.*` (peer rendezvous). A legacy
  `node.discovery:` block still applies for now with a deprecation warning and
  will be removed; migrate to `node.lookup.*` / `node.rendezvous.*`.
- The Ethernet `transports.ethernet.discovery` flag, renamed to
  `transports.ethernet.listen`. The old key is still accepted via a serde
  alias and will be removed at the v2 cutover; migrate to `listen`.

### Removed

- **Source-breaking for consumers of the library crate**: the crate-root modules
  `bloom`, `discovery`, `mmp`, `protocol` and `tree` are gone, along with the
  crate-root `HandshakeState`, `PeerConnection`, `PeerSlot` and `ProtocolError`
  re-exports. The protocol cores moved into an internal `proto` module and are
  reached through crate-root re-exports instead: tree types through
  `proto::stp`, bloom types through `proto::bloom`, the FSP, STP, lookup,
  routing and FMP wire types through their matching `proto::*` submodules, and
  `PromotionResult` / `cross_connection_winner` through `proto::fmp` rather
  than `peer`. **The `HandshakeState` removed here is the peer connection-phase
  enum, not the Noise handshake type of the same name.** The Noise type is
  untouched, still lives at `fips::noise::HandshakeState`, and it is that type,
  not this one, that the `[0.4.2]` entry below about four public types gaining
  `Drop` describes. `ProtocolError` is replaced by `fips::Error`, whose
  `Malformed` variant now carries a `&'static str` rather than a `String` and
  which gained `BadSizeClass`, `BadCoord` and `BadBloom` variants, so the
  diagnostic text changed with it. `PeerSlot` and the `PeerConnection` resend
  API were unused and are deleted. `Node::connections()` is now `pub(crate)`
  and yields the internal peer machine rather than a `PeerConnection`; a
  consumer that walked links through it should use `Node::peers()`,
  `Node::get_peer()` and `Node::peer_count()` over `ActivePeer`, which remain
  public. Nothing about the behaviour of the shipped binaries changes, and
  nothing on the wire changes: encoded bytes and decode decisions are identical.

### Fixed

#### Peer and link state

- A peer that goes away no longer leaves its path-MTU state behind. The record
  of which transport link-seeded a destination's path MTU had no removal site
  on any lifecycle, so the map grew one entry per peer this node had ever
  linked with and held them for the life of the process. Both the stored value
  and its seeding record are now released when the path they describe goes,
  together rather than separately: releasing the record alone would leave the
  value with nothing recording where it came from, and a peer returning over a
  wider transport would then be refused by the never-loosen rule indefinitely.
  A peer whose link is still up has both written straight back by the reseed
  that already follows.

- Removing a link now clears every reverse-lookup key it was inserted under.
  The removal rebuilt one key from the link's own remote address, so an entry
  inserted under a different address form — which the cross-connection
  promotion arms do, keying on the packet's source address — outlived the link
  it named. An entry a newer link has since claimed is still left alone.

- A rejected handshake no longer strands a session index or a retry schedule.
  Two reject arms freed neither, which the `next`-line versions already do;
  master now carries the same shape, so an ACL-rejected outbound dial is
  rescheduled and an abandoned rekey index is returned rather than held.

#### Transport

- The UDP listen socket's address-reuse flags are now set after its bind rather
  than before. Before the bind they mean the kernel may hand back a port another
  flagged socket already holds, so a second daemon binding the same configured
  address started silently and shared the port, with the kernel splitting
  inbound datagrams across the two receive loops on the source 4-tuple, where
  the second daemon should have failed with `EADDRINUSE`. After the bind they
  mean what was actually wanted, that the per-peer connected sockets may later
  join the port. Those connected sockets are the joiners and keep their flags
  before their own bind, which is where they belong.

- A BLE connection the pool refused is no longer counted as an established
  link. The scan and probe loop recorded `connections_established`, resolved
  the address out of the retry book and handed the peer up to the node layer
  after `ConnectionPool::insert` had already refused the connection and
  dropped it. Reaching the refusal needs a full pool with no evictable slot,
  and every BLE connection is built non-static, so only `max_connections: 0`
  gets there.

#### Control socket

- `disconnect` on the control socket now closes the transport connection
  rather than only the peer. It notified the peer and freed every node-side
  structure, sessions, indices, links, address mapping, tree and bloom state,
  and never touched the transport, so on a connection-oriented transport (TCP,
  Tor, Nym, BLE) the pool entry, the socket and its inbound-slot accounting
  survived the peer the node had just forgotten, until the far end closed or
  the receive loop errored. An operator who disconnected a peer to free a slot
  did not free the slot. No effect on UDP, Ethernet or loopback, whose
  `close_connection` is the connectionless no-op. Still not addressed:
  `disconnect` reports `peer not found` for an identity that is only
  mid-handshake, so withdrawing a peer during its handshake leaves that leg
  resending msg1 until the handshake timeout bounds it.

- `connect` on the control socket now tries the address it was given for a
  peer the node is already connected to, instead of reporting success without
  doing anything. The command built an ephemeral peer configuration and handed
  it to the ordinary dial path, which returns success the moment the peer is
  already held, so `fipsctl connect` printed success and the node never
  attempted the path. An operator moving a peer onto a freshly provisioned
  link, or a supervising process that has just seen a second path come up, had
  no way to make the node use it: the peer stayed where it first authenticated
  until that path died. The address is now tried as an alternate path
  alongside the live one, through the same helper a runtime peer refresh uses,
  so promotion happens only after the alternate handshake authenticates and a
  wrong address cannot displace a healthy link. The response gains an additive
  `refreshed` field distinguishing "started an alternate-path handshake" from
  "already on this exact path and it is fresh". `connect` stays ephemeral: the
  peer is not written to configuration and gets no auto-reconnect.

- A failed probe now names the condition it actually hit. Probing an absent
  key reported one of two different failures depending on whether a bloom
  filter had returned a false positive, and the reason shown was wrong in the
  branch that gets likelier as the mesh grows: the verdict was right, the
  explanation was not. The core already held the fact and discarded it, since
  the lookup gate proceeds only when a peer's filter claimed the address, so a
  sent lookup proves the claim; that is now its own failure kind, carried to
  the control socket through the existing reason field. `fipsctl` renders the
  two differently and closes with a note naming the false-positive mechanism,
  which is the part that helps, because the reason string alone does not tell
  an operator that a filter cannot miss a key that is present. The
  seventeen-second wait is unchanged, being the retry ladder running to
  completion; what changes is that the operator is told the wait carried no
  information rather than given a wrong reason for it. Still not addressed:
  naming which peer's filter made the claim.

#### Data-plane / transports

- An inbound onion connection no longer leaks its inbound slot when the peer
  goes away before the accept loop has pooled it. The Tor accept loop spawned
  the per-connection receive task, then inserted the pool entry, then bumped
  the inbound counter; a remote that reset immediately let the receive task
  run its cleanup first, find nothing to remove, skip the teardown that
  decrements, and leave the increment behind for the life of the process. Once
  enough of those accumulated the `max_inbound` gate rejected every further
  onion connection, with the pool visibly empty. The accept loop now holds the
  receive task on a readiness barrier until both the pool entry and the
  counter are in place, as the TCP accept loop already did, and an aborted
  accept still falls through to the cleanup rather than stranding the entry.
  The same accept path also releases the slot of an entry it evicts, which a
  reused ephemeral forward port could otherwise leave orphaned. Outbound Tor
  connections and the whole of the Nym transport are unaffected: neither holds
  a counted inbound slot.

- A path MTU measured on one link no longer clamps a peer that has moved to
  another. Every writer of the per-destination path-MTU cache keeps the
  smaller of the existing and incoming value, which is right while a peer
  stays put, but the entry is keyed by destination alone. So a peer first
  reached over a narrow link stayed clamped to that link's ceiling for the
  lifetime of the process: when it later became reachable over a wider
  transport, promotion re-seeded, the seed saw a tighter existing value and
  declined, and traffic kept running at the old link's ceiling on a link that
  could carry far more, with nothing reporting it because the clamp was doing
  exactly what it was told. The node now records which transport last seeded
  each destination and treats a seed from a different one as authoritative
  rather than as a loosening to refuse. Re-seeding the same transport still
  keeps the tighter value, so repeated promotion does not reset discovery, and
  a destination with no prior seed is unchanged.

- An inbound IPv6 source address no longer loses its scope. Converting a raw
  `sockaddr` on receive dropped `sin6_scope_id`, and a link-local source
  (`fe80::/10`) identifies a host only together with its interface scope,
  because the same address may exist on several interfaces. The failure was
  silent rather than loud: the address parsed, it looked correct in a log
  line, and only the reply failed. On a link where every address is
  link-local, a Wi-Fi Aware data path for instance, that stalled the Noise
  handshake. msg1 was sent to a scoped address and arrived, the peer replied,
  and msg2's source was recorded with scope 0 and could not be routed back, so
  msg1 retried indefinitely with nothing reported. The conversion is shared by
  all three Unix receive paths, the single-packet `recv_from`, the Linux
  `recvmmsg` batch and the Darwin `recvmsg_x` batch, so one fix covers each.
  Sources outside the link-local range carry scope 0, for which the scoped and
  unscoped forms are identical, so nothing else changes.

#### macOS

- The packaged macOS daemon recreates and binds its control socket at
  `/var/run/fips/control.sock`. A privileged macOS process selects that private
  runtime path before its leaf exists, so bind creates it and clients follow
  once it is there, and socket setup now changes ownership and mode only for a
  private parent directory it creates or recognizes as a canonical FIPS runtime
  directory. Previously the packaged daemon fell through to the shared
  `/tmp/fips-control.sock` path after every boot, and because socket setup
  changed the parent directory unconditionally, the root daemon also took group
  ownership of `/tmp` itself.

#### Packaging & deployment

- The FreeBSD package manifest carried the same bounced maintainer address the
  other packaging paths did, so the contact of record in the new `.pkg` artifact
  would have been unreachable at its first release.

### Security

#### Coordinate cache

- The coordinate cache is warmed from plaintext session headers on datagrams a
  node is merely forwarding, and nothing filtered those writes. Two checks now
  run at the write site, and an entry carries its provenance, so a coordinate
  established by a lookup whose proof this node checked is no longer displaced
  by an unauthenticated hint. Four counters report what the checks refuse:
  `coord_warm_foreign_root`, `coord_warm_key_mismatch`, `coord_hint_rejected`
  and `coord_hint_changed`, all in `fipsctl show status` and
  `fipsctl show routing`. **These are mitigations and not a closure.** The
  coordinate is still not authenticated, so a same-root forgery is unaffected
  and hint-over-hint for a destination that was never verified is unchanged.
  Treat the counters as a rate to watch rather than an alarm.

#### Tick profiler

- The `--dir` given to `profile tick on` is now confined to `/var/log/fips`
  when the daemon runs as root. The control socket is reachable by the `fips`
  group, which the security model writes down as strictly weaker than root, yet
  the directory travelled from the socket straight into a root `create_dir_all`
  with no validation: a group member could create a root-owned directory
  anywhere on the filesystem, including a path a later privileged component
  reads. The path must now be absolute, must contain no `..`, and must still
  resolve under the root once every existing ancestor has been followed through
  its symlinks, so a symlinked parent does not launder a lexically clean path.
  A daemon that is not running as root crosses no such boundary and takes
  `--dir` as given, which keeps the documented non-root `cargo run` capture
  working; the flag can no longer point a root daemon at a different log root,
  which was its other documented use. This only ever affected a
  `--features profiling` build: the subcommand is absent from a stock package.

- A capture file is no longer written over whatever is already at its path. The
  name is a one-second UTC stamp and therefore predictable, so `File::create`
  would have followed a symlink pre-planted at the next name, and it truncated
  any real file it found. The file is created only if it does not exist, and a
  capture started in the same second as a previous one takes the next free
  `-N` suffix instead of failing. Capture files are created private to their
  owner and the capture directory is no longer left world-accessible by a
  permissive umask; a capture carries the node npub, build, platform and a
  timing series.

## [0.4.2] - 2026-08-25

### FMP/FSP sessions and rekey

#### Changed

- Config validation now rejects two `node.rekey` settings that appear to
  disable the trigger and in fact fire it continuously. `after_messages` of
  zero makes the message-count arm true on every poll, because the trigger
  compares the counter with greater-or-equal. `after_secs` at or below the
  per-session jitter bound is the same trap on the timer arm: each session
  offsets the interval by a random value within plus or minus that bound, so a
  smaller interval saturates to zero on a negative draw and rekeys on sight,
  for roughly half of sessions. Both are checked whether or not rekey is
  enabled, so switching it on later cannot surface the error at a surprising
  moment, and neither gains an upper bound; a very large value remains the
  supported way to disable one arm. A config carrying either setting now fails
  to load instead of starting a node that rekeys constantly.

#### Fixed

- Inbound session-setup messages are now rate limited, keyed on the
  authenticated link peer the datagram arrived over. The setup path allocated
  a session entry and sent a routed SessionAck for every well-formed message
  naming an address it had no entry for, and that address is an envelope field
  the sender picks, so one neighbour could grow the session table at whatever
  rate it could transmit and buy an ack per entry to a destination of its
  choosing. The limiter sits ahead of every send and both handshake
  constructions in the handler, so a refused message emits nothing and costs
  no cryptography. The key is the link peer rather than the claimed source
  address, which is what makes it a limit at all: keying on the source would
  hand a single sender a fresh full bucket per forged message.

  Two consequences worth stating rather than discovering. The limiter bounds
  each neighbour's contribution and makes a flood attributable; it does not
  give the node an absolute ceiling, which stays at roughly
  `peers * rate * handshake_timeout_secs`. And a legitimate peer reaching this
  node over the *same* link as an attacker shares that attacker's bucket, so
  establishment behind a flooded neighbour is refused until it refills. Rekey
  and restart traffic is deliberately not subject to that: setup messages
  naming an already-established peer draw on a separate per-link bucket,
  because suppressed key rotation is silent (nothing errors and no session
  drops) and would have shown up only as a flat `rekey_armed`.

- A forged SessionAck no longer destroys an in-flight session initiation. The
  handler removed the session entry to take ownership of the handshake state
  and, when the XK msg2 read failed, returned without putting it back. Nothing
  in that message is authenticated (the only thing tying it to the initiation
  is the datagram's source address, which the sender chooses), so any node able
  to reach the victim could cancel any initiation with 57 bytes of the right
  length, and hold establishment down by repeating it. The entry is now kept.
  Keeping it is not enough on its own, and the second half is the part worth
  naming: the msg2 read mixes the sender's ephemeral into the symmetric state
  before it authenticates anything, so an entry put back as the failed read
  left it holds a handshake that can never read the genuine msg2, which trades
  a one-round-trip denial for one lasting the full handshake timeout. The read
  is therefore rolled back to its pre-read state before the entry goes back.
  The three later failure paths in the same handler still drop the entry: each
  is downstream of a msg2 that authenticated, so it is a local failure rather
  than a possible forgery. The entry's activity stamp is deliberately not
  refreshed on the failure path, so a spray cannot hold a dead initiation past
  its original sweep deadline, and a new `ack_handshake_failed` counter makes
  the refusals visible at the default log level. Only the XK handshake on this
  branch is covered; the additional drop sites in the XX handshake on the
  development branch are not.

- An unauthenticated session msg3 no longer discards a completed key epoch.
  Five sites discarded the whole rekey, which nulls a `pending` session sitting
  beside the handshake, when only the handshake had failed: the four failure
  paths in the responder-side rekey arm of the msg3 handler, and the
  dual-initiation yield arm in the setup handler, which is gated on a rekey
  being in progress rather than on this node having initiated it, so an entry
  the peer armed reaches it too. That `pending` session is the epoch the real
  peer may already have cut over to, so discarding it kills the reverse
  direction until the session idles out. Two unauthenticated messages reached
  it: a forged setup message arms a handshake beside a completed rekey once
  that rekey has waited a full idle timeout for a peer that never appeared on
  the new epoch, and any garbage msg3 of the right length then finishes the
  job. All five now abandon only the handshake. The four remaining sites in the
  ack initiator arm are deliberately left alone and the reason is recorded
  there: an entry with the initiator flag set holds no pending session, so the
  two calls are the same action at those sites.

#### Security

- A frame whose counter is `u64::MAX` is now refused by the replay window
  instead of being accepted as a new high-water mark. Accepting it pinned
  `highest` at the ceiling, after which every subsequent counter from that peer
  fell more than a replay window below it and was rejected, wedging that peer's
  own receive path until a rekey replaced the session. The send side already
  refuses to emit that counter (`take_send_counter` and `advance_nonce` both
  return a nonce-overflow error), so no conforming peer can produce it and the
  refusal is invisible on the wire; the highest counter an honest peer can send,
  `u64::MAX - 1`, is still accepted. Reaching this required an
  already-authenticated peer running modified code, and the damage was confined
  to that peer's own session.

- The MMP gap tracker advances its expected-counter state with a saturating add,
  so a received counter of `u64::MAX` no longer overflows it. The wrap silently
  reset the expectation to zero in a release build and aborted the task under a
  build with overflow checks on, such as the test harness. Behaviour is
  unchanged for every counter an honest peer can emit.

- An epoch-mismatch msg1 no longer tears down a peering that is still
  carrying authenticated traffic, and a second epoch change for the same peer
  identity inside 15 seconds is refused. The epoch travels inside the AEAD, so
  such a msg1 is authentic, but it stays authentic after capture: replaying
  one destroyed a working peering, and with it the FSP session state that
  peering carried, from off the path. The peering's last authenticated inbound
  frame is the evidence that it is still alive, and nothing an unauthenticated
  sender emits can refresh it, so a peer that genuinely restarted clears the
  gate by having stopped sending. The refusal is a silent drop: no msg2 is
  returned, since the stored msg2 is bound to the original msg1's ephemeral
  and answering a sender-chosen address is free amplification. The interval is
  stamped only when an epoch change is accepted, so a sustained replay cannot
  starve a genuinely restarting peer. Both thresholds come from one constant,
  sized so a restarting peer's msg1 resends still land inside its own first
  handshake window and below `link_dead_timeout_secs`, and nothing changes on
  the wire.

- Retention of a superseded FSP key epoch is now capped at an absolute
  ceiling measured from the cutover, defaulting to 120 seconds against the
  10-second drain window. The drain deadline slides forward on every inbound
  frame that authenticates against the `previous` slot, which is what keeps a
  peer that lost msg3 from having the old epoch erased out from under it, but
  it also meant the authenticated peer holding that key could keep the retired
  key resident for as long as it kept sealing frames in the old epoch. The
  sliding grace is unchanged; it now delays erasure by a bounded amount rather
  than preventing it. The ceiling is set to clear the worst-case legitimate
  recovery of a peer that lost msg3 (the msg3 resend ladder, then
  `handshake_timeout_secs` before the responder abandons, then the rekey
  dampening window before it may re-initiate, about 90 seconds at stock
  settings), and it is raised automatically if the configured handshake timers
  imply a longer budget, so shortening a timer cannot push the ceiling under
  the recovery it has to leave room for. Nothing changes on the wire; each side
  runs its own drain. A peer that has still not recovered when the ceiling
  fires is left with undecryptable frames until its own rekey retry
  re-converges the epochs, since nothing tears an established session down on
  repeated decrypt failure.

- A session setup message naming an already-established peer no longer replaces
  that peer's session. The handler did this whenever `node.rekey.enabled` was
  false: it ran a fresh responder handshake and overwrote the entry, discarding
  the live keys. The message carries no authenticator and its source address is
  an envelope field, so anyone able to reach a node could name an established
  peer and take that session down, repeatedly, and hold it down by repeating
  the message. The established case now always arms the handshake alongside the
  running session and adopts the new keys only after a msg3 whose authenticated
  static key matches the key the session was opened with, which is the check
  the rekey path already applied; a peer that genuinely restarted still
  re-establishes, and a forged setup leaves the session carrying traffic. This
  changes no wire format and adds no configuration: a node with rekey disabled
  already answered such a message, it simply destroyed the session afterwards.

- A session rekey armed by a peer's setup message is abandoned if the matching
  msg3 never arrives, rather than persisting for the life of the session, so an
  arming that never completes cannot make the node read a later genuine setup
  message as a simultaneous initiation and drop it. Only the armed handshake
  expires, and only it: a rekey that completed is the key epoch the peer has
  already moved to, since it exists only because a msg3 carrying that peer's
  authenticated key arrived and the sender of that msg3 promotes the new epoch
  on an unconditional two-second timer. Expiring those keys on any timer would
  drop every later frame from that peer, so they are held until the peer's own
  frame promotes them, a newer completed rekey replaces them, or the session
  goes away. What the wait does bound is precedence, not the keys: a completed
  rekey outranks a fresh setup message from that peer only until it has waited a
  full idle timeout, after which the setup is answered normally, so a peer that
  restarted while we held such a session is not refused for as long as our own
  sends keep the session from idling out. The handshake timeout logs at INFO,
  since it costs nothing, and a completed session displaced by a newer one at
  WARN, since that does throw away keys the peer may hold. Session counters
  record the arming of a handshake by a setup message, each of the three ways
  such a message is refused, and each displaced session, so a node under a
  sustained spray of setup messages shows a rate rather than nothing; the
  per-message log lines stay at DEBUG because an unauthenticated sender can
  drive them at line rate. These counters are not yet readable through the
  control socket.

- The session drain sweep and the cut-over that retires an old key epoch now
  run whether or not periodic rekey is enabled. Both sat behind the
  periodic-rekey gate, so a node with rekey disabled that adopted new keys held
  the superseded ones for the life of the session.

- The FSP session address is now bound to the peer key the Noise handshake
  authenticated, on both the initial and the rekey path. The responder recorded
  a session under the source address carried in the datagram without ever
  checking that address against the static key it had just authenticated, so a
  peer could complete a genuine handshake while claiming another node's
  address, and the identity cache, the session map and the address the IPv6
  shim reconstructs on delivery would all attribute its traffic to the node it
  named. The address is now derived from the authenticated key at the point it
  first becomes available in msg3, and a mismatch drops the half-open session
  without recording either the identity or the session. The rekey responder
  needed its own check: it returns before that code is reached and never read
  the peer's static key at all, so a rekey could complete under an established
  session with a different key than the one that opened it. It now requires the
  key to be unchanged and abandons the rekey while leaving the existing session
  intact, rather than tearing the session down, which would have handed an
  attacker a way to kill established sessions. Both comparisons are on x-only
  keys, because a stored key may carry a synthesized parity while the handshake
  learns the true point. The two rejections are counted separately in the
  session reject statistics.

- A link handshake admitted by the established-address waiver is now confirmed
  against the identity that owns that address, instead of on the address alone.
  A transport configured with `accept_connections` false still admits an inbound
  msg1 whose source matches an established peer, so that a peer re-handshaking
  after a restart or a rekey is not locked out, but nothing checked that the
  party sourcing from that address was the peer. Any off-path party able to send
  from it therefore obtained a full link handshake from a node configured to
  accept none. Once the key exchange reveals the initiator's static key, the
  handshake is now dropped unless that key belongs to the identity the matched
  address is attributed to, and dropped as well when the waiver was used and no
  identity owns the address at all, which fails closed rather than skipping the
  check for that case. The cheap refusal is unchanged: a stranger reaching a
  transport that refuses inbound connections is still turned away before any
  cryptography. Attribution consults both the reverse-address lookup and the
  scan over established peers rather than stopping at whichever answers first,
  because the reverse lookup can name a link that no longer exists, and stopping
  there would refuse a peer the scan can still attribute, permanently, since
  the confirmation returns above the code that repairs that lookup. Both
  refusals log at warning level, naming the expected and actual peers, and
  charge the existing handshake bad-state rejection counter rather than one of
  their own.

- An inbound frame whose header disagrees with the frame that arrived is now
  dropped, at the single dispatch point every transport converges on, before the
  declared length can be used as a parsing input. The 4-byte common prefix
  carries a payload length that the node never read, so on the datagram
  transports (UDP, Ethernet and BLE, which deliver one whole frame per packet
  and where the arrived length is therefore known exactly) nothing compared the
  two. This closes no known defect, and it is worth being exact about what it
  drops on a deployed line. The stream transports (TCP, Tor, Nym) read their
  frame boundary out of that same field, so the comparison holds by construction
  and never fires for them. A short datagram is a truncated frame, which already
  failed the AEAD tag or the exact-size handshake parse, so what changes there
  is which reason it is dropped for rather than whether it is dropped. A frame
  whose phase the node does not recognize carries no fixed relationship between
  the two and is left alone rather than rejected on a guess. The drop takes its
  own rejection reason and its own `payload_len_mismatch` counter rather than
  reusing the admission one, since it is a framing rejection decided before the
  phase dispatch and it applies to established data frames as well as to
  handshakes; that counter is not yet readable through the control socket.

### NAT traversal and Nostr discovery

#### Added

- `node.discovery.nostr.max_concurrent_offers_per_npub`, defaulting to 4, which
  bounds how many inbound traversal offers one sender npub may have in flight
  at once. It sits inside `max_concurrent_incoming_offers`, which remains the
  outer bound, so a value above that is inert; zero is rejected at config
  validation, since it refuses every inbound offer rather than disabling the
  limit, and so is a value above the maximum permit count a semaphore can
  hold, which would otherwise fail at construction rather than at load.
  Existing configurations parse unchanged, the key being optional.

#### Changed

- Inbound traversal offers are now admitted against a per-sender allowance as
  well as the global pool. The intake path previously took a permit from a
  single semaphore before any identity check, with the sender's npub used only
  as a log field, so one sender could hold every slot and deny traversal
  onboarding to every other peer for as long as it kept offering. Admission now
  takes a per-npub permit and a global permit together. A sender over its own
  allowance is refused at debug rather than warn, because the party tripping it
  is by definition sending faster than the node wants and a record per
  rejection would turn the spam into log volume; the global bound being reached
  keeps its warn, which is the operator's signal that the node is genuinely
  saturated. **This does not make the pool inexhaustible.** Nostr identities
  cost nothing to generate and the signal subscription carries no author
  restriction, so an attacker running four throwaway npubs still saturates the
  shipped 16-slot pool at an unchanged total offer rate. What the change buys
  is that one identity can no longer do it alone, and that the two refusals are
  distinguishable in the log. The permit is still held across the whole
  attempt; that duration remains inferred from the attempt timeout rather than
  measured.

- Config validation now rejects a `node.discovery.nostr.signal_ttl_secs` that
  is too large for the configured `replay_window_secs`. A traversal signal is
  acceptable over its TTL plus 60s of clock-skew grace on each side, and that
  span has to stay strictly inside the replay window, or a session id evicted
  from the replay cache on expiry is still fresh enough to be accepted a second
  time. The relation was documented but unenforced, so raising the TTL past
  180s silently voided it. The bound is derived from the skew constant rather
  than restated, and is checked whether or not nostr discovery is enabled, for
  the same reason the rekey rules are. The shipped defaults (120s against 300s)
  are unaffected, but a configuration that had widened the TTL or narrowed the
  replay window now fails to load, with an error naming the concrete floor for
  `replay_window_secs`. The NAT lab's config generator was one such
  configuration and its generated `replay_window_secs` moves from 60 to 180.
  Note that this covers eviction on expiry only: `seen_sessions_max_entries`
  remains a separate capacity-eviction route that no config relation bounds.

- The peer-retry tick no longer awaits the Nostr advert refetch. It ran inline
  on the 1-second rx-loop tick, awaiting a fetch with a 2-second timeout for
  each due peer and discarding the result; with up to sixteen due peers the
  timeouts stacked, and field profiling measured single 2.00 s stalls as the
  common case and a worst tick of 12.4 s against a 1 s period, delaying every
  other rx-loop arm by as much as 4.2 s. The refetch is now spawned, so a dial
  uses the advert cached at that moment and the refreshed one lands for that
  peer's next retry.

- The `Adopted NAT traversal socket` log line now carries the transport id and
  the local address alongside the peer npub. Without the local address an
  operator cannot join a host socket table against adoption events, and without
  the transport id several peers sharing one adopted transport are
  indistinguishable from several separate adopted transports.

#### Fixed

- Nostr NAT traversal signals are now sent only to relays the client pool
  actually holds. A signal is addressed to the merge of the peer's NIP-17 inbox
  relays, the relays its advert nominates for signaling, and our own DM relays,
  but the pool is built once at startup from the configured relays and the send
  is rejected outright, before anything is contacted, if any single URL in that
  list is outside it. One unconfigured relay anywhere in the merge therefore
  killed the whole attempt, including the sends to relays both sides shared. On
  a public node in open mode this made discovery non-functional: 309 traversal
  attempts, 290 explicit failures, zero successes, every failure on `relay not
  found`. Configured peers were unaffected, since they run a matching relay
  set. Comparison is on the normalized relay URL rather than the raw string, so
  a configured relay spelled with a trailing slash or different host case is
  not discarded. Two smaller fixes ride along: the responder resolves its
  relays before binding a socket and running STUN, rather than spending a STUN
  round trip and holding an offer slot only to find it has nowhere to answer,
  and it gained the empty-relay-list guard the initiator already had.

- Nostr NAT traversal no longer breaks after the host suspends. The traversal
  clock cached a Unix timestamp once at startup and advanced it with a
  monotonic `Instant`, which does not tick while a machine is asleep, so after
  a suspend the daemon's idea of the time trailed real time by the suspend
  duration for the rest of the process lifetime. Every NIP-40 expiration it
  computed was therefore published already in the past: relays dropped the
  offers as expired, the initiator logged a signal timeout waiting for an
  answer, and traversal stayed broken until the daemon was restarted. The
  clock now reads the wall clock on every call. This is not macOS-specific,
  though a laptop that sleeps is where it is easiest to hit; any host that
  suspends or hibernates was affected. Reported in
  [#128](https://github.com/jmcorgan/fips/issues/128).

#### Security

- An advert or inbox-relay list returned by a relay is now checked against
  the peer it claims to describe before anything else looks at it. The relay
  pool verifies every event's signature but does not check a reply against
  the request filter, and neither of the two options that would make it do so
  is enabled, so a relay may answer a request for one author's advert with an
  event it signed itself. The stale-advert refetch picked the newest
  `created_at` across everything returned, with no author test, and then wrote
  the result into the advert cache under the requested peer's npub, so a
  single hostile or compromised advert relay could pin an endpoint set of its
  own choosing for that peer. The author test now runs before the timestamp
  contest rather than after, so a future-dated foreign event cannot even
  suppress the genuine advert by winning it. The same filter now applies to
  the inbox-relay lookup, where the omission let an attacker-authored relay
  list steer this node's direct-message and traversal-signal traffic. A
  refetch that comes back with events, none of them signed by the peer, now
  leaves the cached entry alone: that is no evidence the advert was
  withdrawn, and evicting on it would hand the same relay a way to clear the
  cache. A refetch that genuinely comes back empty still evicts.

- An advert's `created_at` is now clamped forward to the same 60s of clock
  skew the traversal-signal path already tolerates. An unbounded future
  timestamp bought a cache entry a proportionally distant validity horizon
  and an unbeatable position in every replacement comparison, so a later
  genuine advert could never displace it and the size-cap eviction collected
  it last. The clamp applies to the stored timestamp as well as the validity
  window, at all three points where an advert is cached, so ordering and
  expiry now agree. Clamping rather than refusing the event is deliberate: a
  node whose own clock runs slow reads every peer's honest advert as
  future-dated, and refusing would silently withdraw Nostr-mediated dialing
  for every peer at once.

- Inbound traversal signals are now rate limited before they are decrypted. A
  rendezvous-enabled node handed every kind-21059 event straight to the unwrap,
  which is two NIP-44 decrypts and a signature verify, inline on the single
  task that also routes traversal answers and maintains the advert cache.
  Nothing bounded how fast an unauthenticated stranger could schedule that
  work: the per-npub offer admission cannot, because it keys on the sender's
  public key, which only exists once the first decrypt has already run, and
  because it is a concurrency semaphore rather than a limit over time. A token
  bucket now sits ahead of the unwrap, so a flood costs a node its inbound
  offers instead of the whole notify loop.

  What the limit can and cannot key on is worth stating, because it decides the
  shape of the fix. Before decryption there is no sender identity at all: the
  outer event is signed by a key generated per event, so bucketing on its
  author would hand an attacker a fresh allowance for free, and the timestamp
  and recipient tag are equally attacker-chosen. The arrival relay is drawn
  from our own configured set but is not an isolation boundary either, since an
  attacker publishes to the same relays an honest peer does. The shared
  allowance is therefore a single global bucket and is indiscriminate by
  construction, which on its own would shed our own traversals along with the
  attacker's, and since the attacker sets the rate every retry would land in
  the same shed. A second, smaller allowance is held in reserve and drawn only
  while this node has traversals of its own outstanding, so a flood denies a
  node its inbound offers, which nothing receiver-side can prevent without a
  pre-decrypt identity, rather than also denying it the answers to offers it
  sent. Shed signals are counted and reported at debug level per event with a
  warning each time the running total doubles, so a bucket sized below a busy
  node's real need shows up in the log rather than as apparent relay flakiness.

  Two limits on what this buys. It bounds the crypto path only: the advert
  branch runs earlier in the same loop and is not metered here, so a stranger
  can still put JSON parsing and a cache insert on the task per event. And the
  relay SDK verifies each event's outer signature on its own per-relay task
  before this loop ever sees it, which no receiver-side change short of
  dropping the subscription can avoid.

- A STUN binding response is now accepted only from the address the binding
  request was sent to. The client discarded the source address `recv_from`
  returned and let the parser decide, and the parser checks only the message
  type, the magic cookie and the 12-byte transaction id. An on-path attacker
  who could read the outbound request could therefore inject a reply carrying
  a transaction id copied from it, and its chosen address became the reflexive
  candidate the node published in a traversal offer or answer, redirecting the
  peer's hole-punch packets. Datagrams from any other source are counted and
  discarded, and one debug record per STUN attempt reports the count and the
  last unexpected source, so a rejection is diagnosable without giving a
  flooder control of the log rate. A server that answers from an address other
  than the one dialed, which RFC 5389 forbids, now times out and the next
  configured server is tried.

- The exemption that lets a peer's reflexive address skip the private-address
  gate is now conditional on our own vantage point. That exemption exists for
  the deployment whose STUN server sits inside the private network, so the
  observed reflexive address is legitimately private; it was applied
  unconditionally, so a node whose own STUN result was public still punched
  whatever private address a peer named as its reflexive one. Any sender whose
  offer or answer was accepted could therefore aim a burst of UDP packets,
  carrying this node's source address, at a host inside the node's own private
  network, which is the one place the candidate filter was written to keep it
  out of. The gate now applies whenever our own reflexive address is public.
  It stays lifted when our own reflexive address is itself private, which is
  the LAN-STUN deployment the exemption was for, and also when we have no
  reflexive address at all, so a failed STUN probe cannot cost a node its
  same-LAN peering. Two consequences to state rather than discover: a peer
  behind a private STUN server talking to a node with a public one loses its
  reflexive candidate, which was never reachable from us in any case, and
  because the /24 comparison is IPv4-only a unique-local IPv6 reflexive
  address is refused unless our own reflexive address is unique-local too.
  An off-subnet refusal of a peer's reflexive address is a shape an honest
  deployment now produces, so it no longer raises the refusal record to
  warning level on its own; the never-routable, port-0 and unparsable classes
  still do.

- A peer's candidate list is now bounded before it is walked rather than only
  after. The eight-target cap ran after both planning loops had finished, so
  it bounded what a node punched but not what it spent deciding: a signal
  naming several thousand candidates had every one of them parsed and vetted,
  and the deduplicating scan that follows is quadratic in the plan those
  candidates feed. At most 32 candidates are now vetted, four times the
  target cap and four times what the candidate generator produces on the
  widest host, and the excess is discarded rather than failing the offer, so
  an honest many-homed peer loses the tail of its list instead of its
  traversal. The refusal record carries the discarded count as a new
  `over_offered` field and treats a non-zero one as an attack shape, since
  nothing honest reaches the bound.

- A NAT-punch packet is now accepted only from an address this node planned to
  probe. The punch packet's discriminator is a plain digest of the session id,
  a value both peers already know, and it travels in the clear in every probe,
  so acceptance proved only that the sender had seen one. The receive loop
  broke on the first packet whose digest matched, whatever its source, and
  returned that source as the peer address, so anyone who observed a probe, or
  who could reach the node and guess the session id, could have an arbitrary
  address adopted as the peer: the legitimate traversal was denied, the Noise
  handshake and its retransmissions went to an address of the attacker's
  choosing, and the pair was charged a failure against its backoff state. The
  npub-pinned handshake still could not authenticate to the wrong host, so this
  was a denial and a misdirection rather than an impersonation. The source
  address is now ranked against the planned target list before anything else:
  an unplanned source is dropped and, deliberately, is not acked either, since
  acking it is a reflection the node controls. A source matching a planned
  target exactly is adopted immediately, as before. A source matching a planned
  target's IP on a different port is what a symmetric NAT's fresh mapping looks
  like, and it is still adopted, because that is the main class of NAT pairing
  punching exists to rescue; it is held as a candidate for 250 ms first, so an
  exact match arriving inside that window supersedes it. The honest path's
  latency is unchanged. Two consequences to state rather than discover: an
  attacker that can source packets from a planned target's IP on any port is
  still accepted, which is the residue only an authenticated probe can close;
  and an attempt under a flood of spoofed matching packets now runs to its full
  timeout instead of ending on the first one, so the refused sources are
  counted and reported once when the attempt ends rather than logged per
  packet.

- Traversal punch targets taken from a peer's offer or answer are now
  filtered and bounded. A rendezvous-enabled node previously punched every
  address a signed offer named, including loopback, link-local, multicast,
  broadcast, unspecified and CGNAT addresses, and placed no limit on how
  many candidates one offer could carry. Any npub could
  therefore have a node emit a burst of UDP packets at addresses of the
  sender's choosing, carrying the node's own source address. Candidates in
  the never-routable ranges are now rejected, IPv4-mapped IPv6 forms are
  canonicalized before the check so they cannot slip past it, candidates
  with port 0 are dropped, private-range candidates are punched only when
  they share a /24 with one of our own addresses (which is what same-LAN
  traversal already required of its own path), and the planned target list
  is capped at eight. A peer's reflexive address is checked against the
  never-routable ranges but not against the /24 rule, so a deployment whose
  STUN server sits inside the private network keeps working. A malformed
  address in a peer's signal now drops that one candidate instead of
  failing the whole traversal. A node also records what it declined: one
  log record per planning attempt carries how many candidates the peer
  offered, how many were planned, the count refused in each class and one
  sample address, at warning level for the shapes no honest peer produces
  and at debug level for the routine off-subnet case. Same-LAN and
  reflexive traversal are otherwise unaffected.

- Traversal offers and answers dated in the future are now rejected. The
  freshness check measured a message's age with a saturating subtraction, which
  yields zero for any timestamp ahead of the local clock, so the age test could
  not fail for a future-dated signal and no other term bounded the issue time
  from above. A signal claiming to be issued arbitrarily far in the future was
  accepted as strictly fresh, which voided the property that the freshness
  window is narrower than the session-id replay window (300s by default) and
  left the replay cache as the sole defence against a captured offer being
  replayed. Forward-dating is now tolerated only up to the same 60s of clock
  skew already allowed in the other direction, and a signal accepted under that
  grace reports the skew outcome, so the existing clock-skew log fires for a
  peer whose clock is ahead just as it does for one whose clock is behind. The
  declared expiry timestamp is also no longer trusted beyond the issue time plus
  the configured TTL, so a sender cannot widen its own acceptance window by
  inflating that field. A single timestamp is now acceptable over at most the
  signalling TTL plus 60s on each side, 240s under the shipped defaults.
  Rejections are also now distinguishable in the log: a stale signal and a
  future-dated one no longer share one reason string, and the inbound-offer
  path, whose only surface was an unattributed debug line below the default log
  level, now names the peer and the session and warns for the rejection classes
  that relay delivery lag cannot produce (future-dated, identity-mismatch and
  malformed offers), leaving an ordinary stale offer quiet. As with the existing
  inbound rate-limit warning, an unauthenticated remote peer can drive that
  line. A failure of our own offer's freshness during answer validation is
  reported against the offer rather than mislabelled as the answer's, and the
  tolerated-acceptance log now carries the issue and expiry stamps and no longer
  attributes the acceptance to clock skew, since a peer configured with a longer
  signalling TTL than ours now reaches it too.

### Data plane, routing signals and metrics

#### Changed

- Peer bloom filters are computed for every recipient in one prefix and suffix
  union sweep rather than rebuilt per recipient. Announcing to R peers
  previously did R full map builds and R by T merges; at 240 peers that was
  20.6 ms per tick, roughly half the tick body, with a median per-interval
  maximum of 34.5 ms. The result is exactly equal rather than approximately:
  merging is a bytewise OR, so regrouping the unions cannot change it. The
  trade-off, measured rather than assumed, is that the sweep does its full work
  regardless of how many peers are ready, so a tick announcing to one or two
  peers now costs about twice what it did; break-even is around three ready
  peers. Cadence, the debounce, the sequence rule and the fill-ratio cap are
  unchanged.

- Each peer's npub is derived once at construction instead of once per tick.
  The per-tick stats snapshot ran a bech32 encode for every tracked peer, and a
  second one for the common peer with no hosts-file entry and no alias, since
  the display-name fallback bottoms out in the same encode: 14.1 ms per tick at
  240 peers. The display name itself is deliberately not cached, because the
  alias map and the host map both mutate at runtime.

#### Fixed

- A SessionDatagram carrying a truncated inner FSP payload no longer panics the
  forwarding path. The coordinate-cache warm path sliced the inner payload at
  the full 12-byte header offset while guarding only with the 4-byte common
  prefix parser, so an inner payload of 4 to 11 bytes with phase 0x0 and the
  Coords Present flag set indexed past the end of the slice. Because the
  receive loop is the process's main future, the panic terminated the daemon
  rather than a task, and under the packaged systemd unit the node restarted
  into the same frame. The warm path now applies the same
  `FspEncryptedHeader` guard the local-delivery path already used, which
  additionally means a malformed frame carrying a non-zero protocol version or
  the Unencrypted flag alongside Coords Present is dropped rather than having
  its body read as coordinates. Any peer that had completed a link handshake
  could trigger this, and admission is default-open. Frames rejected by that
  guard are now counted in the forwarding statistics as
  `warm_malformed_packets` and `warm_malformed_bytes`, the byte counter
  charging the whole outer frame, visible over the control socket and on the
  fipstop Routing State pane, so a node being fed malformed frames is
  distinguishable from a quiet one at the default log level. The count is not a
  packet drop: the frame is still delivered or forwarded, and only the
  coordinate-cache warm attempt is abandoned. The existing debug log now also
  carries the frame's protocol version and flags, which separate a short frame
  from a bad-version or Unencrypted-flagged one.

- `SessionDatagram` hop-limit handling now follows IP semantics. Delivery to
  the addressed node is no longer TTL-gated, and a forwarder decrements before
  deciding rather than after, so a datagram that would leave with a TTL of zero
  is dropped instead of transmitted. Previously the TTL check ran ahead of the
  local-delivery test, so a datagram addressed to this node that arrived with
  TTL 0 was dropped, and a forwarder receiving a transit datagram at TTL 1
  transmitted it at TTL 0 for the next hop to discard, wasting one transmission
  per expiring datagram. `SessionDatagram::decrement_ttl` and
  `SessionDatagram::can_forward` were aligned to the same semantics:
  `decrement_ttl` decrements first and reports false when the result is zero,
  and `can_forward` is true only at a TTL of 2 or more. The reachable radius is
  unchanged, because the two behaviors compensated exactly: a path of `h` links
  still delivers for any source TTL of `h` or more. During a rolling upgrade, an
  unupgraded forwarder feeding an upgraded destination delivers one hop further
  than either version does on its own; no version mix delivers less far. The
  `TtlExhausted` reject counter now charges at the node that makes the decision
  rather than at the hop after it.

#### Security

- A transit node's induced routing errors are now bounded by the authenticated
  link peer that induced them. The 100 ms suppression gate on
  `CoordsRequired`, `PathBroken` and `MtuExceeded` was keyed on the failed
  datagram's destination address, which is an envelope field the sender picks,
  so a fresh random destination on every packet was always a first sighting and
  every packet was admitted. Each admission also inserted a key and then walked
  the whole map, so per-packet cost grew with the flood rate while the sender's
  cost stayed flat, and the error itself is addressed to the datagram's source
  address, which nothing binds to the sender either. A new per-link-peer token
  bucket, 20 signals a second sustained with a burst of 50, is now consulted
  first, keyed on the AEAD-authenticated peer the frame arrived over: the one
  value at that point a sender cannot mint. The per-destination interval is
  kept unchanged behind it, because it still does the aggregate suppression a
  genuine outage needs, and no gate was added on the address the error is
  returned to, which would have handed a sender a way to silence honest errors
  toward a victim it names by keeping that victim's key hot.

  Two ordering choices in there rather than left to be discovered. The peer's
  token is peeked and only spent once the destination gate has also admitted,
  so a single unroutable destination behind a high-fanout peer cannot burn that
  peer's whole budget on signals nothing sends and silence every other
  destination behind it. And the destination map now carries a hard ceiling of
  4096 entries with its expiry sweep amortized to once per eviction interval
  rather than run on every admission; when it is full it admits without
  recording rather than refusing, because refusing would turn a full map into
  node-wide silence exactly during partition healing, when many destinations
  are legitimately unroutable at once. Emission stays bounded by the peer
  budget in that state. Three counters, rendered on the fipstop Routing tab,
  make each of the three outcomes visible instead of silent.

- A transit-emitted `PathBroken` no longer carries the reporter's cached
  coordinates for the unreachable destination. The signal is returned to the
  datagram's source address, so anyone able to reach the node could name any
  address and have the node's coordinate cache read back to them, one entry per
  packet. The field is optional on the wire and no receiver reads it, so this
  is an emission change only: an unmodified peer parses the frame exactly as
  before. Which of the two signals is emitted still discloses whether the entry
  exists.

- A reactive `MtuExceeded` is now believed only when this node has actually
  sent a frame larger than the bottleneck it reports. The signal is
  unauthenticated: the admission gate narrows which destination may be named
  but cannot say who named it, so a value at the floor was a legal value from
  anyone, and one datagram drove a bound session's path MTU to 256 and pinned
  the address-keyed entry the SYN-time MSS clamp reads, with recovery costing
  three consecutive higher notifications across two notification intervals.
  Each session now carries the largest frame this node has put on the wire
  toward it since the last accepted decrease, and a report is refused unless it
  names something smaller. Honest path-MTU discovery satisfies that by
  construction, because the report exists only because a frame we sent did not
  fit; a forgery has to wait for us to emit something bigger than the value it
  wants to claim, which bounds every accepted claim from below by our own
  traffic. The evidence is cleared on each accepted decrease and on release, so
  one large send early in a session cannot vouch for the rest of it.

  The guard sits ahead of both effects rather than between them, which is also
  where the existing floor check moved to: the floor previously ran after the
  session's own path MTU had already been changed and so governed only the
  lookup table. The reactive carrier now names its own floor constant, held
  equal to the actionable floor so no hop legitimately configured with a small
  transport MTU loses its feedback; corroboration, not the floor's value, is
  what stops a legal-but-forged claim. A separate counter, rendered on the
  fipstop Routing tab, distinguishes an uncorroborated refusal from a
  below-floor one.

- The path-MTU release a `PathBroken` drives is now rate limited per
  destination on a budget of its own. That signal is unauthenticated too, and
  the release discards a bottleneck this node learned by having a packet
  dropped, so repeating the claim discarded a genuine value as fast as it could
  be relearned. The limiter is a separate instance rather than the one the
  coordinate warmup send already uses: a budget another signal can spend is not
  a bound. Deferring a release is the safe direction, since the value kept is
  the tighter one.

- The influence a remote party has over path MTU is now bounded, and the
  per-destination path MTU cache has a way back. The `path_mtu` field is an
  unsigned per-hop transit annotation carried outside the signed proof, and the
  `MtuExceeded` and `PathBroken` signals arrive unencrypted with no sender
  check, so any forwarder, or anyone who can reach the node, could lower it,
  and it was accepted with no minimum. A single `MtuExceeded` carrying a very
  small value drove a session's path MTU to zero, after which every packet to
  that destination was answered with an ICMPv6 Packet Too Big instead of being
  sent: a blackhole that lasted until the daemon restarted. The same value
  reached the SYN-time TCP MSS clamp, where anything at or below 137 saturates
  to a segment size of zero and the band just above it yields single digits.
  Values below an actionable minimum are now ignored rather than applied or
  stored, at the three places a remote value is acted on: the path MTU state
  machine, the reactive `MtuExceeded` write, and the discovery response, whose
  coordinates are still cached so refusing the annotation cannot become a way
  to deny discovery. The MSS clamp additionally refuses to write a zero. Each
  of the three refusals logs a warning and increments its own counter in the
  error-signal family, so an operator can tell them apart without scraping
  logs: they carry different meanings, one being an authenticated peer inside
  an established session, one an unencrypted signal anyone able to reach the
  node can send at will, and one a verified discovery response whose unsigned
  annotation a forwarder on the reverse path rewrote. Because those three
  refusals are the only way a remote value reaches the per-destination store,
  the SYN-time clamp does not apply the minimum a second time when it reads
  that store: a small value there is one the node derived from its own outgoing
  link, which is exact rather than suspect, and BLE in particular negotiates a
  link MTU per connection that lands under the minimum routinely. The clamp
  refuses only a stored value admitting no TCP payload byte at all, at 137 or
  below, where the segment size saturates to zero and the clamp would be
  skipped entirely; it logs that at trace rather than warn, since it sits on
  the per-packet path, and the peer's link promotion reports it once instead.
  A stored per-destination path MTU is released when the path is invalidated by
  a `PathBroken` report, by session idle expiry, or by handshake timeout, and
  the link MTU read from the local transport is reseeded in its place, so a
  directly connected peer does not lose its own measurement along with the
  remote claim. The release also resets the session's own current path MTU
  alongside the address-keyed entry, rather than reseeding the link value and
  leaving the tightened one in place, so a path declared dead recovers at once
  instead of only through the increase ladder. Entries written by the discovery
  lookup carrier carry their own deadline and age out, since a destination this
  node never opens a session with reaches none of the three release routes:
  without that, a single response carrying a floor value pinned that
  destination's clamp until restart, and an unknown request id still classifies
  as originator, so a captured response could be replayed indefinitely. The
  notification mirror deliberately carries no deadline. Locally derived MTUs
  are not subject to the minimum, at the seed or at the clamp. Legitimate
  narrow paths are unaffected: adaptation to hops well below the IPv6 minimum,
  which the mesh does use, continues to work.

- The three routing signals (`CoordsRequired`, `PathBroken`, `MtuExceeded`) are
  no longer acted on unless this node has itself bound the destination address
  they name, either by initiating a session toward it or by completing the
  Noise handshake that binds an address to a peer's static key. These signals
  carry no end-to-end authentication, so until now any admitted mesh member
  could send one naming any address and have its effects applied: a path-MTU
  clamp written for an arbitrary address, a cached-coordinate flush for an
  arbitrary address, and a discovery and warmup cycle for an arbitrary address.
  The `MtuExceeded` case was the sharpest, because its write into the
  address-keyed path-MTU lookup that the TUN reader consults at TCP MSS clamp
  time sat outside the session guard and so required no session, no peer
  relationship and no prior state at all. A half-open session created by an
  inbound handshake that has not yet proved its address does not admit these
  signals, so a forged session opening cannot be used to unlock them. Signals
  from a genuine on-path forwarder are unaffected: the reporter may be any node
  at any distance. This does not make the sender authentic, which nothing
  short of a wire format change can do. Rejected signals are counted as
  unknown-session rejections, and additionally on four new error-signal
  counters visible through `show routing`, `show metrics` and the fipstop
  routing pane: `unbound_coords`, `unbound_broken` and `unbound_mtu` give the
  refused count per signal type, against the existing per-type arrival
  counters as the denominator, and `unbound_forged` counts the subset whose
  claimed source and destination pairing no honest forwarder could produce.
  The drop log line now carries the signal type and the refusal class.

- A discovery lookup response is now acted on only when it answers a lookup
  this node actually has outstanding. The originator path took any response
  whose `request_id` was not in the transit dedup map, so an admitted peer
  could harvest one genuine signed response for a target and re-inject it at
  will: each injection cleared the victim's in-flight lookup, recorded a
  reachability success for a target that might be unreachable, refreshed the
  cached coordinates for a further full TTL, and flushed the victim's queued
  packets onto a route at a moment the sender chose. It also reached the
  signature verify before any check that the response was wanted, so the
  verify was the first cost gate on the path. The node now records the
  `request_id` of every lookup request it sends on that target's pending
  entry, and a response is dropped unless it names a target with a lookup
  outstanding and carries one of the ids issued for it. Because the id is
  fresh 64-bit randomness drawn per attempt and the target signs over it, a
  harvested response is bound to the request it answered and cannot be
  redirected or replayed. The check runs before the identity-cache resolve
  and before the signature verify, so a response nobody asked for costs
  nothing. Replies to earlier attempts of a still-outstanding lookup are
  still accepted, which is the common case on a link whose round trip
  exceeds the first rung of the retry ladder. Drops are counted as
  `resp_unsolicited`, visible through `show routing`, `show metrics` and the
  fipstop routing pane; the counter has a nonzero floor in healthy operation,
  because a request is flooded to every qualifying tree peer and the
  duplicate replies land there once the first has been accepted.

- A flooded discovery dedup cache no longer makes a node unresolvable. The
  cache is both the duplicate filter and the reverse-path table for lookup
  responses, and at its 4096-entry bound it dropped the arriving request.
  That drop sat ahead of both the check for whether the request names this
  node and the forwarding path, so one link peer emitting fresh request_ids
  could stop the node answering lookups for itself and stop it carrying
  anyone else's, for as long as it kept the cache full. The cache now makes
  room instead of refusing: over a peer's own share it drops that peer's
  oldest entry, and at global capacity it drops the oldest entry of whichever
  peer holds the most, so a light peer's reverse path is never taken to admit
  a heavy one and extra identities buy a flooder proportionally less. A
  peer's share is the cache divided by the current link-peer count, with a
  floor of 64. The loosening this accepts is that an evicted request_id
  arriving again inside the window is forwarded a second time rather than
  recognised as a duplicate, which the per-target forward limiter and TTL
  already bound. Evictions are counted as `req_dedup_evicted`; the old
  `req_dedup_cache_full` counter stays in place, frozen at zero, so a
  dashboard carried across versions does not lose the series.

- Answering a lookup for ourselves is now metered per link peer. The response
  proof is signed over the requester's `request_id`, so every request
  addressed to this node costs a fresh Schnorr signature that cannot be
  cached or served twice, and until now the only thing bounding that rate was
  the dedup cache filling up, which is the defect above. A token bucket per
  link peer, 256 signatures of burst refilling at 32 per second, absorbs the
  legitimate burst that follows a topology change, when many correspondents
  re-look-up at once through the few links that lead here, while capping what
  one neighbour can make the node sign. Refusals are counted as
  `req_sign_rate_limited` and visible in `show routing`, `show metrics` and
  the fipstop routing pane. A refused request keeps its dedup entry, and
  retries carry fresh request_ids, so a refusal cannot suppress the retry.

### Admission, rate limiting and peer caps

#### Added

- `node.rate_limit.session_setup_burst` (64) and
  `node.rate_limit.session_setup_rate` (16.0), the parameters of the new
  per-link-peer session-setup limiter. This is the FSP session-setup bucket,
  and it is distinct from the link-layer msg1 bucket described below; the two
  meter different messages and are sized independently. Setup messages naming
  a peer this node is already established with are metered on a second
  per-link bucket derived from `node.limits.max_peers`,
  `node.rekey.after_secs` and `node.rate_limit.handshake_max_resends`, so
  raising the peer limit sizes it automatically. A zero burst or a
  non-positive rate is rejected at config validation rather than silently
  refusing every session.

- `node.limits.max_sessions`, defaulting to 1024, which bounds the end-to-end
  session table. Zero means unlimited, which restores the previous behaviour
  exactly and is the way to back the change out on a running node. The default
  is four times the adjacent `node.session.pending_max_destinations`. A
  session entry measures 6608 bytes of inline state plus heap, so the table
  holds to roughly 7 MB, and a test pins that per-entry figure so the
  arithmetic behind the default fails loudly if an entry grows. Existing
  configurations parse unchanged, the key being optional.

- `node.rate_limit.established_handshake_burst` and
  `node.rate_limit.established_handshake_rate`, the parameters of the new
  established-link msg1 token bucket, which meters link-layer msg1 rather
  than FSP session setup. Both are optional; omitting them (the normal case)
  derives the bucket from `node.limits.max_peers`, `node.rekey.after_secs`
  and `node.rate_limit.handshake_max_resends`, so raising the peer limit
  sizes the bucket automatically. An explicit zero burst or a non-positive
  rate is rejected at config validation rather than silently refusing all
  rekey traffic.

#### Changed

- Inbound msg1 is classified before it is rate limited, and rekey or restart
  msg1 arriving on an established link now draws on its own token bucket
  instead of competing with stranger admission for a single shared one. On a
  node with many peers the shared bucket refused a large share of ordinary
  rekey traffic: a field node at roughly 245 peers refused 8753 msg1 in 25
  minutes, and 159 of the 201 distinct sources were peers it already held
  sessions with. Nodes upgrade with no config change. The `Msg1 rate limited`
  log line now reports which limb refused, the pending count or the token
  bucket, which it previously did not distinguish.

#### Security

- The Ethernet transport's discovery buffer is now bounded and no longer costs
  a linear scan per beacon. Beacons are unauthenticated broadcast frames, and
  the buffer deduplicated by scanning a `Vec` for the source MAC and had no
  cap, so anything on the segment could name a fresh MAC per frame and drive
  both quadratic CPU in the receive loop and unbounded memory. It is drained
  once per tick only while the transport is operational, so a transport that
  is receiving but not operational was never drained at all. The buffer is now
  a map keyed on source MAC, capped at 1024 distinct MACs between drains, with
  the drain order still oldest sighting first so which neighbour gets dialed
  under a connect budget does not depend on hash iteration order. A MAC already
  buffered is always refreshed, so a flood of new MACs cannot crowd out a
  neighbour already seen. Refused beacons are counted in the transport's stats
  as `beacons_dropped` and reported in the log on the first drop and then on
  each power-of-ten thereafter, so the flooder does not set the log rate.
  **What this does not close**: a flood can still crowd out a neighbour not yet
  seen in that tick, and anything able to flood raw frames on the segment can
  already jam the beacon at L2 more cheaply.

- A read failure on `peers.allow`, `peers.deny` or the `hosts` file no longer
  turns the node into an open one. Every read error other than a steadily
  absent file was logged and swallowed, leaving that file's entries empty, and
  the reloader published the result unconditionally: an unreadable `peers.deny`
  admitted the peers it named, and an unreadable `peers.allow` took a node from
  admitting a named few to admitting everyone, with one warning line as the
  only signal. Because the recorded modification times advanced before the
  load, nothing retried until the file changed again, so a persistent
  permission or I/O fault left the empty ACL in force indefinitely. The
  reloader now keeps the last loaded ACL when any input is present but
  unreadable, leaves the modification times alone, retries on the next tick
  regardless of them, and logs the fault once on the transition rather than
  once per tick. An absent file is still a policy and still loads as an empty
  set; a `NotFound` that a successful stat contradicts is treated as a file
  being rewritten under us and held. A reload whose inputs all read cleanly but
  which empties an enforcing ACL while its files are still on disk is held for
  one tick, which catches a read that caught a non-atomic in-place edit
  mid-write, and released on the next so a deliberate blanking still takes
  effect. `fipsctl` ACL status gains a `stale` flag reporting that the policy
  in force is older than the files on disk. **What this does not close**:
  there is no last-good snapshot at startup, so a node whose ACL file is
  unreadable at boot still comes up with no entries, now logged as an error and
  armed to retry on the first tick. Admission is also checked only at handshake
  time, so a peer admitted during a window that has already happened keeps its
  link.

- The end-to-end session table now has a bound. It was the one remotely-grown
  map with none: an inbound SessionSetup naming an address nobody had seen
  inserted an entry, and the two existing limits did not reach it, the setup
  limiter governing the arrival rate rather than the population and the idle
  purge only reaching entries a peer stops using. One neighbour sending setups
  at the permitted rate could hold roughly 1440 half-open entries at any
  moment and grow the table without limit by keeping them warm. Setups that
  would grow the table past `node.limits.max_sessions` are now refused, ahead
  of the setup limiter, so a full table costs no token, no responder handshake
  and no ack; a refused setup emits nothing at all, which is indistinguishable
  from loss to the sender and is already covered by its own msg1 resend
  schedule. The test is whether admitting would grow the table, not whether
  the sender is a stranger, so a resent setup for an entry already present is
  still served and an in-flight handshake is not broken. Unauthenticated
  half-open entries are additionally held to half the table, so a handshake
  flood cannot deny the whole of it to peers that complete; that share is sized
  to leave a reconnect storm, where every peer initiates at once after a
  restart or a healed partition, room to land. Locally originated sessions are
  capped at the same ceiling, answered with ICMPv6 destination unreachable so
  the application gets an immediate error rather than a silent drop. The cap
  refuses rather than evicts: the setup that triggers the decision is
  unauthenticated at that point, so evicting would hand a stranger a way to
  tear down sessions it has nothing to do with. Refusals are counted as
  `table_full` and `half_open_full` in the session reject family. What stays
  open is per-neighbour fairness among established sessions: one hostile
  neighbour that completes handshakes and keeps each session warm can occupy
  the table and hold new session establishment closed for as long as it keeps
  doing so, which is a denial of new sessions rather than the unbounded memory
  growth it replaces.

- An accepted inbound TCP connection no longer holds a slot indefinitely
  without sending anything. The cap was tested at accept and the pool insert
  and counter bump followed with no read in between, while the frame reader's
  reads carried no deadline, so an unauthenticated remote held a slot by
  connecting and staying silent. Pool keys are `ip:port`, so N sockets from one
  address took N slots, and at the 256 default that locked out inbound peering
  for as long as the sockets stayed open. The first frame on an inbound
  connection now has a deadline, as a module constant rather than a new
  configuration key, and the onion listener gets the same treatment for the
  same accept-then-count ordering. Separately, the node's handshake reaper tore
  down session state without closing the transport connection, so a peer that
  sent msg1 and then stalled was forgotten by the node while its socket and
  slot survived; the reaper now closes the connection too. **What this does not
  close**: the deadline covers the first frame only, so a peer that sends one
  well-formed frame and then goes silent still holds its slot. Closing that
  needs a rolling idle deadline.

### Transports and configuration

#### Changed

- `fipsctl keygen` no longer exits non-zero when only the `fips.pub` write
  fails. The private key is already on disk at that point, so failing the run
  reported failure for a keygen that did produce the identity; the failure is
  now a warning and the run succeeds. The pre-existing-key guard also moves
  from `exists` to `symlink_metadata`, so a dangling symlink at the key path
  now blocks keygen without `--force` instead of being overwritten silently.

#### Fixed

- The UDP transport's DNS cache is now bounded and actually evicts. The map
  held one entry per distinct hostname string ever dialed, and the TTL was
  applied only on the read, so a stale entry was overwritten on the next dial
  of the same name and otherwise stayed for the life of the process. Under a
  rendezvous policy that accepts advertised endpoints the keys are strings a
  remote party chose, which made the growth theirs to drive. A store now
  sweeps entries past their TTL and, if the map is still full, drops the
  oldest, holding it to 256 hostnames. Refreshing a name already cached
  evicts nothing. Eviction is by insertion time rather than last use, so a
  rarely dialed name in a very large peer list may re-resolve more often; the
  cost of a wrong eviction is one DNS lookup, not a failed dial.

- macOS: stopping an Ethernet transport under load no longer hangs the
  process. The BPF reader thread handed each frame to the async consumer with
  `blocking_send`, which parks with no way to be woken. Stopping the transport
  aborts the consumer first, so nothing drains the 1024-frame channel, and the
  socket's `Drop` then joined a thread that could never return: on a busy
  interface the daemon had to be killed. The socket now drops the receiver
  before joining, which releases a parked send at once, and the reader thread
  sends through a helper that watches the same shutdown pipe its `select()`
  already honours, so a send waiting for room cannot outlive a shutdown
  request. The helper yields before it sleeps, so the saturated-path handoff
  rate is unchanged. **Not covered by CI**: the reader thread is macOS-only
  and Linux CI compiles none of it. What the tests prove is that the helper
  the thread now waits in is cancellable; that a real BPF thread exits under
  load still needs a manual check on a Mac.

- A failed private-key write no longer leaves a node silently running an
  ephemeral identity. Six write results in the identity path were discarded,
  and the sharpest was in `persistent` mode: a failed write to `fips.key` fell
  through to an ephemeral identity with no message, so a node that had been
  asked for a stable identity changed its npub, its routing address and its
  mesh IPv6 on every start, and nothing said so. All six now report. An
  ephemeral start that is about to overwrite an existing key file now warns
  first, naming the path and the setting that would have preserved the
  identity, which is the warning `fipsctl keygen` has always given and the
  daemon never did. Existence is tested with `symlink_metadata` rather than
  `exists`, because a dangling symlink reports absent from the latter while
  still being a file the write acts on. The persistent read path additionally
  warns when it finds a key file whose mode is looser than 0600, or one that is
  a symlink; it does not repair either, since the daemon does not own a file it
  did not create.

### Spanning tree, mesh size and routing

#### Fixed

- Flap dampening can now engage more than once in the lifetime of a node.
  The arming check tested whether a dampening deadline had ever been set
  rather than whether one was still in effect, so the first episode
  disarmed the mechanism permanently: a node in a second flap storm went on
  switching parents under hold-down alone, and neither the `flap_dampened`
  counter nor the "Flap dampening engaged" warning fired again, so the
  storm was invisible to anyone watching that counter. A lapsed episode is
  now retired explicitly, clearing both the deadline and the switch
  counter, so a second episode requires a fresh threshold of switches
  within one window rather than re-engaging on the first switch after
  lapse. Hold-down was unaffected throughout and continued to limit
  discretionary switching, which is why the practical effect at shipped
  settings was lost visibility and a lost escalation tier rather than
  unrestrained flapping. Every path that can engage an episode now reports
  it, including a re-engagement during parent-loss recovery, which was
  previously silent. The warning names which path armed the episode
  (`trigger`) and how long discretionary parent switching stays suppressed
  (`dampening_secs`), using the same `trigger` values as the parent-switch
  logs beside it, so the two can be read together. A
  `node.tree.flap_dampening_secs` large enough to overflow the monotonic
  clock is capped at one year, beyond which an episode is
  indistinguishable from permanent, so an extreme setting no longer panics
  the node when dampening engages.

### DNS responder

#### Security

- The DNS responder's mesh-interface filter now works on macOS and FreeBSD,
  where it had never run. The filter drops `.fips` queries that arrive over the
  mesh TUN, which is what keeps a widened `dns.bind_addr` from exposing the
  hosts file's alias space to every mesh peer. It was keyed on the interface
  index resolved from the *configured* TUN name, but macOS and FreeBSD assign
  the device a name of the kernel's choosing (`utunN`, `tunN`), so the lookup
  found nothing, the index came back `None`, and `None` disables the filter.
  The index is now resolved from the name of the device the node actually
  created, which the TUN startup path already records, and a live device whose
  index will not resolve is logged rather than passed off as "no mesh
  interface". Linux is unaffected, since the configured name is the device's
  name there. **Behaviour change on macOS and FreeBSD**: a node with a
  non-loopback `dns.bind_addr` stops answering `.fips` queries that arrive over
  the mesh interface. **What this does not close**: with an app-owned TUN the
  node never learns a device name, so the filter stays off there. **Not
  measured**: whether macOS and FreeBSD attribute a locally originated query
  sent to the node's own mesh address to the TUN interface, as Linux does. If
  they do, such a query is now dropped on those platforms; the shipped resolver
  drop-in targets `[::1]` rather than the mesh address, so the packaged path is
  not affected.

### Gateway and peer lifecycle

#### Fixed

- A failed log write can no longer panic the thread or task that logged. The
  subscriber was built with the default internal-error reporting, which sends a
  failed write to `eprintln!`, and that macro panics when stderr has also
  failed. The shipped supervisor configurations make that a single condition
  rather than two: the macOS plist points both standard streams at one
  unrotated file, and the systemd units route both to journald, so one full
  disk fails both sinks together. In the daemon a crypto worker was the case
  that mattered: it logs a warning on send backpressure, and a worker that
  dies takes its share of the peer space with it permanently, while the panic
  message is discarded along the same broken path. In `fips-gateway`, which
  built its subscriber the same way, the casualty is a spawned task: the DNS
  resolver, the control accept loop or the pool tick, none of which is observed
  until shutdown, so the process would keep running and reporting healthy with
  mesh name resolution or lease expiry and NAT cleanup silently stopped.

#### Security

- The gateway DNS forwarder now validates an upstream answer before it becomes
  a NAT mapping. It previously accepted whatever datagram arrived: the upstream
  query reused the client's own transaction ID, the upstream socket was
  wildcard-bound and never connected, the receive discarded the sender, neither
  the response ID nor the question section was compared against what was asked,
  and the returned address was not checked against the mesh prefix. Because the
  extracted address is installed as a DNAT rule that carries no interface
  constraint, a forged answer redirected traffic rather than only poisoning a
  lookup. The upstream query now carries a random transaction ID, the socket is
  connected so the kernel drops foreign sources, a response must match on ID,
  question and type or it is discarded while the receive continues against the
  original deadline, and the address goes through the validating parser with a
  non-mesh answer refused before any allocation. One deliberate behaviour
  change: the validation sits before the rcode check, so an upstream answering
  FORMERR or REFUSED with an empty question section now yields SERVFAIL rather
  than having its rcode relayed. Checking after the rcode would admit a forged
  NXDOMAIN. Connecting the socket also means a dead upstream surfaces
  ECONNREFUSED immediately instead of stalling for five seconds.

### Control socket

#### Security

- The control socket and the directory holding it are now created with a
  restrictive mode rather than created wide and narrowed afterwards. `bind(2)`
  makes the socket inode `0777 & ~umask`, so under a permissive umask the
  socket was world-accessible for the window between the bind and the `chmod`
  to 0770 that followed it; the bind now runs under a umask that masks the
  "other" bits, so the inode is 0770 from creation and the chmod and chown stay
  the authority on its final mode. The parent directory was worse than a
  window: it was created with `create_dir_all`, which is also `0777 & ~umask`,
  and nothing ever set a mode on it, so under a permissive umask the directory
  holding the socket stayed world-writable for the life of the host, and a
  world-writable parent lets an unprivileged account plant an entry at the
  socket path. Directories this code creates now come out 0750, which is what
  the systemd unit (`RuntimeDirectoryMode=0750`) and the FreeBSD rc script
  (`install -d -m 0750`) already apply, so no packaged deployment sees a
  different mode and no `fipsctl` user loses access. Both the daemon and the
  gateway control sockets are covered. **What this does not close**: the window
  between the stale-socket probe and the bind is documented at the site rather
  than removed. Reaching it needs write access to the socket's parent
  directory, which the packaged layouts give to root alone, and an account
  holding it can deny the daemon its socket more simply by squatting the path
  first.

### Key material and identity files

#### Security

- Private key writes no longer follow a symlink, and the key file's mode is
  enforced rather than merely requested. The single write path opened with
  create and truncate and no `O_NOFOLLOW`, so a symlink planted at the key path
  was followed and its target overwritten, and it supplied the mode only
  through `open(2)`, which the kernel honours on creation and ignores
  otherwise, so a `fips.key` that already existed at 0644 stayed 0644 through
  every rewrite. That second half needs no attacker: one `chmod`, or a restore
  that did not preserve modes, leaves the key readable indefinitely. Both
  writers now share an open helper carrying `O_NOFOLLOW`, and the private key
  has its mode applied to the open descriptor before any secret bytes are
  written. The public key keeps create-time mode instead, since forcing it
  would reopen an operator-tightened `fips.pub` on every start. On Windows
  neither protection applies and the file inherits the parent directory's
  ACLs; that exclusion is deliberate and recorded at both writers.

- Private and symmetric key material is now cleared when it goes out of scope.
  Nothing in the crate erased a key before this: the node's private key sat in
  the loaded configuration in plaintext for the whole process lifetime, which is
  the longest any secret lives here, every Noise handshake left its static and
  ephemeral keypairs, its per-message Diffie-Hellman results and its chaining
  key in freed memory, and each session's ChaCha20-Poly1305 keys were dropped
  intact. Clearing now covers the retained cipher key on each cipher state, the
  chaining key and the handshake hash, the 64-byte HKDF outputs and the two
  session keys derived from them, the static and ephemeral keypairs a handshake
  holds for its whole duration, the identity's long-term keypair, the temporary
  copy each of the fourteen elliptic-curve operations makes from a keypair, the
  bech32 and hex encodings of a secret, and the private key on its way through
  configuration, including the config file's whole text, which is treated as
  secret for as long as it is held, since `node.identity.nsec` is read straight
  out of it. Two places that assigned over an already-loaded key now clear the
  old value first: assignment frees the previous string without running the
  type's clearing destructor, so a configuration that already carried a key left
  the superseded copy in the heap whenever a second source replaced it. **This
  clears the copies the crate owns, not every copy that ever existed.** The
  secp256k1 key types are copyable, so the compiler may duplicate them where no
  code here can name them, which is why that library calls its own erase
  non-secure. The hash and key-derivation states, and the cipher keys cached
  inside `ring`, offer no clearing route at the versions pinned here and are
  deliberately left alone; the residue any of this leaves needs access to the
  process's memory, or to a core dump or swap image of it, to read. Adds a
  dependency on `zeroize`. Nothing on the wire and no configuration changes.
  See the `### Changed` note above for the source-breaking effect the four new
  `Drop` implementations have on library consumers.

### Library API

#### Changed

- **Source-breaking for consumers of the library crate**: four public types now
  implement `Drop`, so their fields can no longer be moved out. `Identity`,
  `ResolvedIdentity`, `IdentityConfig` and `HandshakeState` each gained one as
  part of clearing key material at end of scope. `IdentityConfig` is the one
  most likely to be reached in practice, since it hangs off the public `Config`
  as `node.identity`, so code that moved the nsec out of a configuration value
  no longer compiles and needs `Option::take` instead. Nothing about the
  behaviour of the shipped binaries changes; this affects only callers using
  `fips` as a library.

### Supply chain

#### Security

- The dependency lockfile is refreshed past a set of advisories against the
  pinned `nostr` 0.44.3 and `nostr-relay-pool` 0.44.1, both of which were also
  yanked. `nostr` moves to 0.44.8 and `nostr-relay-pool` to 0.44.3; the
  requirements in `Cargo.toml` already admitted both, so this is a lockfile
  change and no code changed with it. The advisories that matter here are the
  relay-pool ones, RUSTSEC-2026-0224 and RUSTSEC-2026-0232, which describe
  forged events bypassing signature validation and unverified relay events
  being processed: that is the path this node learns peer adverts on, and it
  performs no independent verification of its own, so the exposure was a
  misattributed advert rather than the denial of service the advisory summaries
  lead with. RUSTSEC-2026-0231 (auth-challenge memory exhaustion) is on the
  same path, and RUSTSEC-2026-0216 and RUSTSEC-2026-0227 reach the NIP-44
  decryption of relay-supplied content. The remaining advisories in that set
  cover NIP-04, NIP-46, NIP-50, NIP-60, NIP-98 and the wallet parsers, none of
  which this code calls. The refresh was taken over the whole lockfile rather
  than the two crates alone, which additionally clears RUSTSEC-2026-0204 in
  `crossbeam-epoch` and leaves no yanked crate in the tree; `cargo audit` now
  reports no vulnerability, against twelve before. Four warnings remain and are
  not fixable by a version move: `instant` and `paste` are unmaintained, `lru`
  0.16.4 carries an unsoundness advisory, and `nostr-relay-pool` itself is now
  marked unmaintained.

- Every GitHub Action is pinned to a commit SHA, and the OpenWrt packaging
  workflow verifies both of the artifacts it downloads. No reference in the
  repository was pinned before: all sixty-six named a mutable tag and one named
  a branch, including the jobs holding the AUR deploy key, the jobs with
  release write scope, and the packaging jobs that run with a signing key in
  the environment. Sixty-two are now full commit SHAs with the original tag
  retained as a trailing comment. Four are left unpinned and justified in one
  place: two actions read the tool to install from the ref name itself, so a
  SHA would hand them a hex string where a toolchain name belongs. A guard
  enforces the form on every sweep, treats an unreadable tree as an error
  rather than a pass, and documents what it does not cover. The sharper hole
  was not the tags: the OpenWrt workflow fetched a helper binary from a release
  URL with no verification at all, in two jobs holding a signing key. That
  download now checks a per-architecture pinned SHA-256, with the hash
  provenance recorded honestly, upstream publishing no checksum document.

  The same workflow's Zig toolchain fetch is verified the same way. It ran as
  `curl | tar`, which leaves nowhere to check the bytes, so a short read
  reached `tar` as a truncated archive and failed the build with "Unexpected
  EOF in archive"; curl's `--retry` does not cover that exit. The download now
  stages to a temporary directory, checks a per-architecture pinned SHA-256
  with a guard that fails if an architecture is added without one, and only
  then extracts, with three attempts at 10s and 20s backoff and an early exit
  when two attempts return identical bytes, since a stable mismatch is a wrong
  pin rather than a bad transfer. As with the helper binary, the hashes come
  from the upstream download index and were checked against the tarball bytes:
  that is integrity, not authenticity, because upstream publishes no detached
  sums.

### Packaging, install and platform layout

#### Fixed

- macOS: `peers.allow`, `peers.deny`, and the `hosts` file are now read
  from `/usr/local/etc/fips/`, matching the install layout the macOS
  packaging ships (`packaging/macos/`). That layout is what the three fixes
  in this group align the daemon and `fipsctl` to. The default-path constants
  were hardcoded to `/etc/fips/...` with only a `#[cfg(unix)]` /
  `#[cfg(windows)]` split, so on macOS the daemon looked in a directory that
  does not exist: `load_file` / `load_hosts_file` hit their `NotFound` no-op
  arm and silently returned an empty ACL / empty host map. A populated
  `peers.deny` therefore reported `effective_mode: "default_open"` and
  `enforcement_active: false` via `fipsctl acl show`, and host-file aliases
  went unloaded, with no error or warning. The default constants now follow
  the platform's packaging (`/usr/local/etc/fips/` on macOS, `/etc/fips/` on
  Linux and other Unix for the ACL files, and `/etc/fips/` on Linux and
  `%ProgramData%\fips\` on Windows for the hosts file) and are pinned by
  platform-gated unit tests so the layout cannot silently drift again. At
  startup the daemon warns once if any of these files exist at the old
  `/etc/fips/` location but not at the current default. Linux and Windows
  behavior is unchanged. Contributed by
  [@sh1ftred](https://github.com/sh1ftred).
  **macOS users with existing files in `/etc/fips/` should move them to
  `/usr/local/etc/fips/`.**

- macOS: `fipsctl keygen` now writes `fips.key` / `fips.pub` to
  `/usr/local/etc/fips/` by default. The default output directory was
  hardcoded to `/etc/fips` for all Unix, but the daemon derives its identity
  key paths from the config file's directory, which is
  `/usr/local/etc/fips/fips.yaml` on macOS, so a generated identity landed
  where the daemon never reads it and the node silently kept an ephemeral
  identity. Linux and other Unix keep `/etc/fips`, Windows is unchanged, and
  the values are pinned by platform-gated unit tests.

- macOS: the system-wide config search path now includes
  `/usr/local/etc/fips/fips.yaml` in addition to `/etc/fips/fips.yaml`.
  Previously only `/etc/fips/fips.yaml` was probed, so a bare `fips` run
  without `--config` skipped the installed config and derived identity key
  paths from a non-existent directory. `/etc/fips/fips.yaml` is still probed
  first so existing installs keep working. Both the macOS entry in the search
  path and the directory `fipsctl keygen` writes to read the shared
  `SYSTEM_CONFIG_DIR` constant, so the two cannot drift apart. The
  launchd-installed daemon was unaffected (it always passes `--config`).
  Linux and Windows behavior is unchanged. Because the daemon derives the
  identity key directory from whichever config file loaded last, a macOS host
  carrying `fips.yaml` at both locations would have resolved `fips.key` to the
  new directory, found none, and under `persistent` generated a fresh
  identity, silently changing its npub, routing address and mesh IPv6. The
  daemon now adopts a key stranded at `/etc/fips/fips.key` and warns to move
  it, instead of generating one. The fallback is confined to keys resolved
  from the system config directory, so a run using `./fips.yaml` or a user
  config is never redirected to a system key.

- The maintainer address published in package metadata no longer bounces. The
  crate authors field, the Debian package maintainer and upstream contact, and
  both AUR PKGBUILD maintainer lines carried an address that no longer accepts
  mail, so the contact of record in every artifact we ship was unreachable.

### Docs, CI and contributor tooling

#### Added

- `SECURITY.md`, stating a private channel for vulnerability reports, what a
  useful report contains, what a reporter can expect back and on what timing,
  and which branches receive fixes. The repository previously documented no
  reporting channel at all, so someone with a finding had to guess at an
  address or open a public issue.

#### Changed

- Two CI runs on one machine can no longer collide. Every suite derives its own
  docker build context, image tag, container names, network range and host
  interface names per run, so concurrent runs cannot reap each other's
  containers or contend for a fixed subnet. This is what a contributor running
  `testing/ci-local.sh` alongside a GitHub run, or two local runs at once, sees
  change: the runs stay independent instead of one killing the other.

- A test that does not run, or whose result cannot be read, no longer passes
  silently. A failed scenario now fails the run rather than being logged and
  stepped over, a node whose logs cannot be read no longer counts as clean, an
  unanswered control query no longer reads as zero, an unknown scenario key is
  rejected instead of matching nothing, and a skipped check appears in the
  final verdict rather than only in scrollback.

- New guards run in both the local and GitHub runners, so the two gates agree.
  They check that trailing-log call sites are wired, that the log strings the
  harness matches on are still emitted by the daemon, that the two runners'
  integration-suite sets match per leg rather than as a folded token, that
  every GitHub Action reference is pinned in the required form, and that source
  comments do not cite references a reader of the published tree cannot
  resolve.

- Coverage moved from Docker to deterministic in-process tests, and dead
  scenarios were retired. The six cost-selection chaos scenarios, the
  admission-cap and acl-allowlist Docker suites, the smoke-10 scenario, the
  tcp-chain and mesh-public static topologies, and three ignored Ethernet
  tests are gone, with their behaviour asserted in unit and integration tests
  instead. A local CI run is correspondingly shorter and less dependent on
  container timing.

- The `bloom-storm` chaos scenario no longer runs on either the local or the
  cloud runner. Unlike the retirements above it has no replacement: the
  scenario files remain in the tree and it stays runnable by hand, but nothing
  now exercises downstream containment of a mid-chain ancestor swap on a
  schedule. This is recorded as a coverage gap rather than as a completed
  migration.

- A failing harness now says why it failed. The dns-resolver suite sent build
  and container-start output to `/dev/null`, so a failed scenario reported
  that it had failed and nothing else; output is now captured and emitted on
  failure, naming the command, and the systemd readiness wait dumps container
  state, failed units and the journal when it gives up. The NAT-lab path
  assertions exited bare, printing neither what they expected nor what they
  saw and triggering none of the scenario diagnostics their siblings already
  call; all twelve call sites now report the container, the expectation, the
  observation and a projection of the peer or link table, and distinguish a
  failed control-socket exec from unparseable output from a genuine mismatch.
  The convergence gate could not tell a tree that did not converge from
  connectivity that failed, and could exit non-zero while reporting "20
  passed, 0 failed"; it now records the outcome, the count reached and the
  count pending, and its failure messages name the condition. A passing run
  is as quiet as before, and no timing, threshold or control-flow behaviour
  changed in any of the three.

- A dns-resolver scenario no longer burns the full 30-second boot timeout and
  warns about a container that booted correctly. The readiness poll ran under
  `pipefail` and piped `systemctl is-system-running` into `grep`, and that
  command exits non-zero when the system is degraded, which is where systemd
  inside a container always settles; the pipeline therefore failed even when
  the pattern matched, leaving the degraded branch dead. The poll now matches
  on the captured state instead of piping into `grep`.

- The chaos harness now checks that teardown and node stops did what they
  report. `docker compose down` exits 0 while leaving a run's containers
  alive, so a partly-failed bring-up leaked named containers with nothing to
  detect it; teardown now asks whether the containers this run owns are gone,
  treats a survivor that forced removal clears as a warning, and aborts with
  the names written to an artifact when one survives that or the query cannot
  run at all. The check is scoped to a run's own names, so concurrent runs
  cannot trip each other. Node churn separately marked a node down whether or
  not `docker stop` succeeded, so the simulation's model of the mesh diverged
  from reality, and `nodes_down`, the `max_down_nodes` cap and the
  connectivity guard are all computed from that model; a failed stop now
  warns, carries the daemon's own message, and leaves the node out of the
  down set for the next churn tick to retry against an honest model.

- Comments throughout the source tree, the packaging files and the test scripts
  no longer cite internal identifiers, planning documents or private stage names
  that a reader of the published tree cannot resolve; each now states the thing
  the citation stood for. A handful of comments that described behaviour the
  code does not have (the control-plane read path, its snapshot dispatch, and
  the MMP report types) have been corrected rather than merely reworded. One of
  the edited files, the DNS setup helper, installs to `/usr/lib/fips` on every
  packaging path, so its comment reached users. No code changed.

#### Security

- The security reference now records that both Noise patterns deviate from the
  standard construction in one respect: the handshake AEAD passes an empty
  associated-data field where standard Noise `EncryptAndHash` uses the handshake
  hash `h`. The published tables named `Noise_IK_secp256k1_ChaChaPoly_SHA256`
  and `Noise_XK_secp256k1_ChaChaPoly_SHA256` unqualified, so anyone auditing the
  stack against the Noise specification had nothing telling them where to look.
  Domain separation and Diffie-Hellman binding survive through the chaining key,
  which is seeded from the protocol name and chained at every step; transcript
  binding is the property actually absent. Nothing in the daemon reads the
  handshake hash, so no shipped behaviour rests on it, but the comments that
  called it transcript binding or channel binding overstated it and now describe
  what the field is, and the field records that anything later built on it
  (channel binding, an exporter, cookie binding) will silently not work until
  the associated data carries `h`. This is a correction to what is documented
  and claimed; no code behaviour and nothing on the wire changed.

## [0.4.1] - 2026-07-19

### Changed

- `node.bloom.max_inbound_fpr` default raised from `0.10` to `0.20`. The
  cap rejects inbound `FilterAnnounce` whose FPR (`fill^k`) exceeds it. On
  the fixed 1 KB / k=5 filter, `0.10` corresponds to fill 0.631 (~1,630
  reachable entries), and the busiest nodes' aggregates had again begun to
  reach it as the mesh grew. `0.20` (fill 0.7248, ~2,114 entries) restores
  headroom without materially weakening the antipoison gate: a saturated or
  poisoned filter is ~100% FPR and still rejected. This is the second raise
  of this cap in two releases; the fixed 1 KB filter is the underlying
  constraint, and the structural remedy is the v2 filter work rather than a
  further raise. A node running this default accepts announcements that a
  v0.4.0 node drops, so during a rolling upgrade the two versions can
  disagree about mesh size.
- Bloom filter probing computes its SHA-256 digest once per operation
  rather than once per hash function. All k indices were already derived
  from a single digest, but the digest was recomputed inside the
  per-function loop, so every insert and membership test hashed the same
  bytes `hash_count` times (5x at the default). Output is bit-for-bit
  identical; this is the hottest path in packet forwarding and mesh-size
  estimation.
- Identity operations reuse one shared `secp256k1` context instead of
  constructing a fresh one at every sign, verify, and key-derive site.
  Each construction allocated a context and ran randomization and blinding
  table setup. Behavior is unchanged: the same API calls are made, only the
  context lifetime differs, and the shared context still performs the
  standard construction-time blinding.

### Fixed

- Spanning tree: the coordinate cache is now invalidated when the parent
  link is lost through peer removal. That path reparents or self-roots the
  node but omitted the invalidation every other position-change path
  performs, so cached entries for downstream destinations kept the node's
  now-stale coordinate prefix. Because routing access refreshes an entry's
  TTL, an actively routed stale entry never self-expired and was corrected
  only by a fresh insert.
- Discovery: applying a `LookupResponse` now keeps the tighter of the
  cached and received `path_mtu` rather than overwriting unconditionally.
  A looser estimate arriving in a later response could clobber a tighter
  value already learned from a reactive `MtuExceeded` or
  `PathMtuNotification`, loosening a clamp that had been correctly
  tightened.

### Removed

- The `parent_switched` spanning-tree metric counter. It was incremented on
  the line immediately before `parent_switches` at every site and never
  independently, so the two were always identical. `parent_switches`
  remains as the sole counter. Consumers reading `parent_switched` from the
  control socket or `fipstop` should use `parent_switches`.

## [0.4.0] - 2026-06-27

### Added

#### Transports (Nym, mDNS LAN discovery)

- Nym mixnet transport (`transports.nym`) for outbound peer links
  tunneled through a local `nym-socks5-client` SOCKS5 proxy into the
  Nym mixnet, as a privacy transport alongside Tor. Outbound-only and
  not platform-gated, it reuses the existing FMP framing and adds no new
  crate dependencies. A single-container example
  (`examples/sidecar-nostr-mixnet-relay/`) demonstrates FIPS peering
  across the mixnet end to end.
- Opt-in mDNS / DNS-SD LAN discovery for sub-second pairing of peers on
  the same local link, without a relay or NAT-traversal roundtrip.
  Disabled by default; operators enable it with
  `node.discovery.lan.enabled: true`. Configurable service type and an
  optional `node.discovery.lan.scope` that isolates discovery to peers
  sharing the same private-network scope. The advertised UDP port is
  chosen from a non-bootstrap operational UDP transport using a stable
  selector, so it is deterministic across restarts.

#### Admission / peer-list management

- `Node::update_peers` for runtime peer-list refresh, returning an
  `UpdatePeersOutcome` summarizing added, removed, and retained peers.
  Re-derives active peer connections from a new peer configuration
  without dropping links to peers that remain in the set.
  `PeerAddress` gains a `seen_at_ms` recency field (with
  `with_seen_at_ms`) used to prefer more recently observed addresses.

#### Data-plane / metrics / observability

- Typed `RejectReason` classification for receive-path silent-rejection
  sites across the node. Each rejection-and-return path now passes a
  typed reason to `NodeStats::record_reject`, which routes it to a
  per-subsystem counter, so operators can see what is being rejected
  through stats counters rather than by scraping debug logs. New
  `HandshakeStats`, `SessionStats`, and `MmpStats` sub-stats join the
  existing `TreeStats`, `BloomStats`, `DiscoveryStats`, and
  `ForwardingStats`, and `TreeStats::ancestry_invalid` is now
  incremented from the `TreeAnnounce::validate_semantics` rejection
  site that was previously silent. Several handshake, MMP, tree, and
  discovery rejection paths that had no counter at all are now counted,
  including the `send_lookup_response` no-route drop
  (`DiscoveryStats::resp_no_route`).
- Internal atomic metric registry (`Arc<MetricsRegistry>`) that shadows
  the plain-`u64` `NodeStats` counters, written alongside them and
  validated by a whole-struct debug-build parity check. Covers the
  forwarding receive counters, the full discovery counter family, and the
  tree, bloom, congestion, and error-signal counter families, with
  the hottest counters cache-line padded. Behavior-neutral:
  `NodeStats` remains the serving path. Groundwork for sampling metrics
  without contending the receive loop.
- `fipsctl stats metrics`, backed by a new counter-only `show_metrics`
  control query that dumps the atomic metric registry as flat counter
  name/value pairs. Serves a Prometheus-style scraper that samples node
  counters without contending the receive loop.
- `pool_inbound` and `pool_outbound` counters on the TCP and Tor
  transport stats (`TcpStats`, `TorStats`). Per-direction accounting
  is updated at every pool-insert and receive-loop-exit site, plus on
  transport stop and on send-failure-driven removal. Surfaces through
  `TcpStatsSnapshot` and `TorStatsSnapshot` for `show_transports`.

#### Spanning-tree / mesh-size / routing

- Six route-class transit counters that partition transit-forwarded
  packets by their tree relationship to the chosen next hop: tree-up
  (peer is our ancestor), tree-down (peer is our descendant and the
  destination is within its subtree), tree-down-cross (peer is our
  descendant but the destination is outside its subtree), cross-link
  descend (lateral peer, destination within its subtree), cross-link
  ascend (lateral peer, destination outside its subtree), and
  direct-peer. The six classes sum to `forwarded_packets` (asserted by a
  unit test) and are computed from tree coordinates at the transit
  chokepoint, so error-signal routing callers are excluded. They surface
  through the forwarding stats snapshot via `show_routing` and
  `show_status`.
- Discovery now counts `LookupRequest`s dropped when the dedup cache is
  full. A saturated `recent_requests` cache
  (`MAX_RECENT_DISCOVERY_REQUESTS`) previously dropped requests
  silently; a new `DiscoveryStats::req_dedup_cache_full` counter (typed
  reject reason `DiscoveryReject::ReqDedupCacheFull`) makes the drop
  visible through `show_routing`.

#### Packaging & deployment

- OpenWrt `.apk` packaging (`packaging/openwrt-apk/`, `make apk`) for
  OpenWrt 25+, where apk-tools is the mandatory package manager (the
  existing `.ipk` continues to cover OpenWrt 24.x and earlier). Built
  SDK-free: it reuses the `.ipk` cross-compile (`cargo-zigbuild`) and the
  shared installed-filesystem payload, and assembles the package with
  `apk mkpkg` from apk-tools 3.0.5 built from source — no OpenWrt SDK
  image. A `build-apk` CI job (aarch64, x86_64) builds and structurally
  verifies the package; releases now publish `.apk` artifacts and
  checksums alongside `.ipk`. Packages are unsigned, installed with
  `apk add --allow-untrusted`, matching the `.ipk` posture.
- Nix flake (`flake.nix` at the project root) for reproducible
  from-source builds on Nix/NixOS. Builds all four binaries (`fips`,
  `fipsctl`, `fips-gateway`, `fipstop`), pins the exact toolchain from
  `rust-toolchain.toml` via fenix, and wires the build-time native
  dependencies (`libclang` for `bindgen`, plus `dbus` and `pkg-config`),
  so it needs no host setup beyond Nix with flakes enabled. Flake inputs
  are lock-pinned (`flake.lock` committed) for reproducibility, and the
  flake exposes `nix build`, `nix run`, a `nix develop` dev shell with the
  pinned toolchain, and `nix flake check`. The flake produces binaries
  (and a NixOS `packages.<system>.fips` output); the systemd/service
  integration that the `.deb`/tarball installers provide is handled
  through the NixOS configuration instead.

#### Docs & contributor tooling

- [`PR-REVIEW.md`](PR-REVIEW.md) — the 13-criteria PR review checklist
  the maintainer runs against every incoming PR, published at the
  repo root so contributors can run the same pass on their own change
  (directly or by handing the document to a coding agent) before
  opening. Linked from `CONTRIBUTING.md` under "Submitting pull
  requests" and "Further reading". Running the checklist before
  opening surfaces problems that would otherwise come back as review
  comments, saving a round trip.
- [`docs/how-to/tune-file-descriptors.md`](docs/how-to/tune-file-descriptors.md)
  — an operator how-to for raising `RLIMIT_NOFILE`. A busy node opens
  roughly three file descriptors per established UDP peer (a
  `connect()`-ed socket plus a 2-FD drain self-pipe), so the default
  1024 soft limit is exhausted near 320 peers, after which further
  admission, handshakes, and discovery fail with `EMFILE`. The guide
  documents the per-peer FD budget and symptom, the systemd
  (`LimitNOFILE` drop-in) and OpenWrt (procd `nofile`) procedures to
  raise the limit, and how to verify the per-peer ratio stays bounded.
  Linked from the how-to index.

### Changed

#### FMP/FSP rekey reliability

- `complete_rekey_msg2` now returns the remote peer's startup epoch
  alongside the new Noise session, so the rekey path can detect a peer
  restart and clear stale session state.

#### NAT traversal / Nostr discovery

- Nostr discovery startup is now non-blocking. `Node::start` no
  longer waits for relay connect, subscribe, or initial advert
  publish before returning. A slow or unreachable relay no longer
  holds node startup hostage; local transports come up immediately
  and the relay path catches up asynchronously in background tasks.
  Subscribe retries with exponential backoff (2 s base, 60 s cap),
  publish attempts time out at 10 s, and the new tasks are aborted
  cleanly on `Node::stop`.

#### Spanning-tree / mesh-size / routing

- Active-peer path selection now sorts address candidates by recency
  (`seen_at_ms`), preferring the most recently observed address when
  racing concurrent path probes.
- Per-tick work budgets bound the connection churn done in a single
  node tick: `MAX_DISCOVERY_CONNECTS_PER_TICK`,
  `MAX_RETRY_CONNECTIONS_PER_TICK`, and
  `MAX_PARALLEL_PATH_CANDIDATES_PER_PEER`. Work beyond a tick's budget
  is deferred to the next tick rather than discarded.

#### Admission / peer caps

- `node.bloom.max_inbound_fpr` default raised from `0.05` to `0.10`. The
  cap rejects inbound `FilterAnnounce` whose FPR (`fill^k`) exceeds it. On
  the fixed 1 KB / k=5 filter, `0.05` corresponds to fill 0.549 (~1,300
  reachable entries) and had begun rejecting the busiest nodes' aggregates
  as the mesh approached that size. `0.10` (fill 0.631, ~1,630 entries)
  restores headroom toward the fixed-filter capacity limit without
  materially weakening the antipoison gate: a saturated or poisoned filter
  is ~100% FPR and still rejected.
- TCP inbound connection cap now honors `node.limits.max_connections`.
  The per-transport TCP inbound accept ceiling was hardwired to 256 and
  never read `max_connections`, so raising it was a silent no-op for
  inbound TCP. The effective cap now resolves with precedence: explicit
  per-transport `max_inbound_connections`, then node-wide
  `max_connections`, then the built-in default of 256. Established peers
  remain bounded node-wide by `add_connection`.

#### Data-plane / worker-pool / metrics / observability

- The control-socket read surface is now served off the `rx_loop`.
  Every pure-read `show_*` query — `show_status`, the `show_stats_*`
  family, `show_listening_sockets`, the new `show_metrics`,
  `show_tree`/`show_bloom`/`show_cache`/`show_routing`/
  `show_identity_cache`, `show_peers`/`show_sessions`/`show_links`/
  `show_connections`/`show_transports`/`show_mmp`, and `show_acl` — now
  renders in the control accept task from ArcSwap-published read
  snapshots instead of round-tripping the data-plane receive loop; only
  the mutating `connect`/`disconnect` commands still reach the loop.
  This removes the head-of-line coupling where a busy or slow `rx_loop`
  could time out `fipsctl` and `fipstop` observability (the five-second
  query pattern operators saw on loaded nodes). Per-entity snapshots
  reuse unchanged rows by pointer, so per-tick publish cost stays
  bounded as peer/session count grows. New daemon-resolved fields
  surface through the snapshots: effective persistence, root/is-root,
  and a per-transport-type peer-count map in `show_status`; per-peer
  `effective_depth` in `show_peers`; `root_npub` in `show_tree`; and the
  last-sent uptree filter fill ratio and subtree estimate in
  `show_bloom`.
- `fipstop` TUI overhaul: reworked rendering, navigation model, and the
  control read surface it draws from, surfacing the new daemon-resolved
  snapshot fields above. Built on a ratatui `TestBackend`
  render-snapshot harness that asserts the text grid and per-cell
  style of every `ui::draw_*` against canned `show_*` JSON.
- Steady-state log noise reduced on saturated public-mesh nodes.
  Routine per-peer connection-lifecycle and capacity-cap events are
  demoted from info/warn to debug — FMP K-bit cutover promotion,
  connection-promoted-to-active-peer (a redundant duplicate
  promotion line removed), peer-restart-detected, peer-removed-and-
  cleaned-up, the TCP `max_inbound_connections`-reached rejection, and
  the congestion-CE-flag line — so genuinely notable info/warn lines
  are no longer drowned out. An exhausted FMP-msg1 / FSP-msg3 rekey
  retransmission-budget abort (an expected, self-limiting outcome on
  lossy or high-latency links) is likewise demoted from warn to debug.
- macOS UDP receive path now batches up to 32 datagrams per kernel
  wakeup via `recvmsg_x(2)`, matching the Linux `recvmmsg(2)`
  amortization shape introduced in v0.3.0. Previously macOS fell
  through to single-packet `recv_from`, capping inbound rate on
  Apple builds with the same per-syscall + per-task-wakeup overhead
  Linux had already eliminated. `recvmsg_x` is an xnu-private syscall
  declared via `unsafe extern "C"` against a local repr(C)
  `msghdr_x`; same approach used by `quinn-udp`. Same
  `(count, kernel_drops)` contract as the Linux path, with
  `kernel_drops` always 0 on macOS (no `SO_RXQ_OVFL` equivalent).
  Bench numbers on aarch64-apple-darwin (100B payloads, 3 s
  windows): 1 sender 1.09x, 2 senders 1.72x, 4 senders 1.56x,
  8 senders 1.46x.
- Receive hot path: removed two per-packet copies. New borrowed
  `SessionDatagramRef` decoder is used in the forwarding handler so
  local delivery and coordinate-cache warming no longer allocate or
  copy the session payload; the owned `SessionDatagram` is materialized
  only when re-encoding for the next hop. Owned `SessionDatagram::
  decode` is reimplemented as `Ref::decode + into_owned`, so the two
  decoders cannot drift. On Linux + macOS the `recvmmsg` / `recvmsg_x`
  receive loop now moves each filled slot buffer into `ReceivedPacket`
  via `mem::replace` instead of cloning it, and `TransportAddr` is
  formatted directly from the `SocketAddr` without an intermediate
  `String`. Focused decode bench: ref 1.6 ns/op vs owned 34.7 ns/op
  (21.4x).
- Quieted non-Linux test-build warnings from intentionally
  platform-specific code: the nftables firewall parser
  (`#[allow(dead_code)]` now gated to non-Linux targets where the
  parser is compiled but unused), the macOS `utun` address-family
  helper and the long TUN reader entry point (narrow allowances),
  and a macOS Ethernet test module's clippy struct-layout lint
  (rewritten MAC-copy loop, explicit layout annotation). No
  behavioral change; the goal is to keep `cargo test` and
  `cargo clippy` clean on cross-platform builds so unrelated
  warning fixes don't get bundled into behavioral PRs.
- Data-plane: AEAD encrypt and AEAD decrypt now run on per-shard
  worker-pool threads (`std::thread` + `crossbeam_channel`), off the
  rx_loop. Hash-by-destination dispatch pins each TCP flow to one
  worker so wire ordering is preserved; per-worker `sendmmsg(2)`
  batches up to 32 outbound packets per syscall, with UDP_GSO
  (`UDP_SEGMENT`) when the batch is uniform-sized — the same kernel
  primitive WireGuard's in-kernel module and Cloudflare's userspace
  BoringTun use to hit multi-Gbps single-stream rates. On Linux +
  macOS each established UDP peer also gets a dedicated `connect(2)`-
  ed kernel socket bound to the same wildcard listen port via
  `SO_REUSEPORT`, so the kernel caches per-packet route + neighbor
  lookup and the worker sends with `msg_name = NULL`. The receive
  side mirrors: per-shard thread-local `HashMap` owns each session's
  recv cipher + replay window, replacing the previous shared
  `RwLock`. Sessions are re-registered with the decrypt pool on
  K-bit flip and rekey cutover, and unregistered on rekey drain
  completion and peer removal so the per-shard tables stay bounded.
  New `crossbeam-channel = "0.5"` dependency. Worker counts default
  to `num_cpus`; both pools are overridable via
  `FIPS_ENCRYPT_WORKERS` and `FIPS_DECRYPT_WORKERS` (the latter
  accepts `0` to disable the pool and fall back to in-line decrypt
  in rx_loop). Per-peer connected UDP can be disabled via
  `FIPS_CONNECTED_UDP=0`. Optional per-stage timing reporter
  available via `FIPS_PERF=1` (or `FIPS_PIPELINE_TRACE=1`); detailed
  knob documentation is a follow-up at
  `docs/how-to/tune-worker-pools.md`. Bench (5 × 15 s × 1 stream
  medians, Linux x86_64, docker-bridge mesh): A→D 1379→2708 Mbps
  (1.96×), A→E 1394→2663 Mbps (1.91×), E→A 1406→2624 Mbps (1.87×);
  RTT +0.11–0.19 ms from the worker queue handoff. Windows
  continues on the existing tokio-based send/recv path. Two issues in
  the off-rx_loop drain path are resolved as part of the overhaul: the
  per-peer drain worker is now detached on `Drop` rather than joined
  synchronously (a synchronous join from the runtime thread could wedge
  the whole daemon when a peer was removed with an in-flight worker),
  and the connected-UDP drain no longer busy-spins on a poll error
  (#106).

#### Transports & config

- Static host aliases in `/etc/fips/hosts` now hot-reload on mtime
  change instead of only at daemon startup, so `fipsctl`/`fipstop`
  display names reflect edits without a restart. The peer ACL and host
  map both reload once per node tick through a new lock-free
  `Reloadable` snapshot.
- Sidecar example (`examples/sidecar-nostr-relay`): `udp.mtu` is now
  overridable via the `FIPS_UDP_MTU` environment variable, defaulting to
  1472 (preserving prior behavior). Plumbed through `docker-compose.yml`
  and documented in the README env-var table. Annotated the static-CI
  node template `mtu: 1472` literal with the same Docker-bridge
  rationale and a pointer at the daemon's 1280 default.

#### Packaging & deployment

- The Debian package no longer ships `/etc/fips/fips.yaml` as a dpkg
  conf-file. The default configuration is installed as an example at
  `/usr/share/fips/fips.yaml.example`, and `postinst` seeds
  `/etc/fips/fips.yaml` (mode 600) from it only when the file does not
  already exist — so a configuration-management-rendered or
  operator-edited config is never prompted for or clobbered on
  upgrade, removing the need for a `dpkg-divert` workaround.
  `fips.service` gains `ConditionPathExists=/etc/fips/fips.yaml`. The
  example is placed under `/usr/share/fips`, deliberately outside
  `/usr/share/doc`, which minimal and container installs path-exclude
  (so the install-time seed source is never dropped).
- openwrt: the `.apk` package now defaults `ethernet.wan` to the
  OpenWrt 25 DSA port name `wan`; the `.ipk` package keeps `eth0` for
  OpenWrt 24 and earlier.

#### CI & test-harness reliability

- CI and release-publish workflows hardened:
  - `ci.yml` declares a top-level `concurrency` block keyed on
    `(workflow, ref)` with `cancel-in-progress: true`. Force-pushes
    and rapid successive pushes to the same ref now retire any
    in-flight run rather than letting superseded and current-tip runs
    both burn runner minutes.
  - `aur-publish.yml` rewritten to fetch the upstream source tarball
    and compute its `b2sum` in CI, then patch `pkgver` and the
    `b2sums` SKIP placeholder in `PKGBUILD` in-place. Previously
    `updpkgsums: true` downloaded the tarball into the AUR working
    tree, where it was rejected by AUR's 488 KiB max-blob hook —
    silently no-op'ing the v0.3.0 stable AUR push. `fips.sysusers` /
    `fips.tmpfiles` asset b2sums are recomputed in the same step to
    stay in sync with the local files. `workflow_dispatch` gains a
    tag input so historical release tags can be re-published
    manually, and `continue-on-error: true` is dropped so future
    regressions surface in CI.
  - New `aur-publish-git.yml` workflow for the `fips-git` VCS
    PKGBUILD, triggered on master pushes touching `PKGBUILD-git` or
    companion files plus `workflow_dispatch`. `pkgver` is computed at
    build time by the PKGBUILD's `pkgver()` function, so this workflow
    is not tied to release tags.
  - Tag-triggered `package-*` release-build workflows remain
    untouched.
- Local and GitHub CI integration coverage brought into parity, and
  the Rust toolchain selection given a single source of truth:
  - The `admission-cap` integration suite, previously run only by
    `ci-local.sh`, now also runs as a GitHub `ci.yml` matrix leg, so a
    regression in it turns the GitHub gate red rather than depending on
    a developer remembering to run local CI. A new
    `testing/check-ci-parity.sh` (wired as `ci-local.sh
    --check-parity`) diffs the two runners' integration-suite sets and
    fails on unexpected drift; the deliberate local-only (live-Tor)
    and granularity-only differences are documented in a comment block
    atop both runners.
  - CI and packaging jobs now select the toolchain with
    `actions-rust-lang/setup-rust-toolchain` (which reads
    `rust-toolchain.toml`) instead of `dtolnay/rust-toolchain@stable`.
    The pinned channel already overrode the installed stable, so each
    job downloaded an unused toolchain and logged a misleading `rustc`
    version; the single-source action removes the waste and the
    confusion. Existing cache steps are kept (`cache: false` on the
    new action) and `RUSTFLAGS` is left untouched so no global
    `-D warnings` is newly imposed. The OpenWrt nightly Tier-3 leg
    keeps `@nightly`.

#### Docs & contributor tooling

- Overhauled `CONTRIBUTING.md`: replaced generic Rust-template framing
  with a FIPS-specific entry point covering the four-layer
  architecture, branch model and PR-target selection, structured bug
  reporting, scope discipline and local-CI requirements, an AI coding
  assistant policy, and project communication channels. Added
  `docs/branching.md` as the long-form companion covering the release
  workflow, version conventions, and merge-direction rationale.

### Fixed

#### FMP/FSP rekey reliability

- FMP link-layer rekey is now reliable under packet loss, bringing it up
  to the FSP session layer's rekey discipline. The rekey msg1
  retransmission driver was previously uncapped and never abandoned, so a
  rekey that never completed resent msg1 forever; it now uses a bounded
  retransmission budget (`handshake_max_resends` with exponential
  backoff) and abandons the rekey cycle cleanly once the budget is
  exhausted, mirroring the FSP rekey msg3 driver. With the cap in place
  the link-dead heartbeat is rekey-aware: `check_link_heartbeats` no
  longer reaps a link that is still actively carrying rekey-handshake
  traffic, while a genuinely dead link is still reaped once the budget
  abandons. At the K-bit cutover the receiver now authenticates an
  inbound frame against the pending session before promoting it, instead
  of promoting on the bare header K-bit; under jitter a node could
  otherwise promote a stale pending session, leaving the two endpoints on
  different keys and silently dropping traffic until the link died — the
  same failure class already closed on FSP, now closed on FMP.
- FSP session rekey is now hitless under packet loss and reordering.
  Previously, a rekey could leave the two endpoints holding different
  key sets for a brief window — if a handshake message was lost in
  transit one side rotated keys while the other did not, and traffic
  sealed in one key epoch reached a peer still on the other epoch and
  failed to decrypt, producing bursts of AEAD decryption failures and
  dropped connectivity until a later rekey reconverged the pair. The
  receive path now trial-decrypts each frame against every live key
  epoch (current, pending, and the draining previous session) for the
  duration of the rekey transition, so no rotation ordering and no
  packet reordering can cause a decryption failure. The previous-epoch
  slot is retained as long as the peer keeps using it, with its drain
  deadline anchored on the last frame the peer authenticates against
  it rather than a fixed wall-clock timer, so a peer that did not
  receive the new keys is not stranded by a silent permanent decrypt
  failure. The lost-handshake case is closed by retransmitting the
  third rekey handshake message until the peer is confirmed on the
  new keys, with a bounded retry budget after which the rekey cycle
  is cleanly abandoned and retried. There are no FSP decryption
  failures across a rekey under lossy, jittery links.
- ±15s symmetric jitter is applied per session to the FMP and FSP rekey
  timer trigger, eliminating the steady-state dual-initiation race in
  symmetric-start meshes (previously the smaller-NodeAddr tie-breaker
  resolved correctness only after every cycle's collision).
  `node.rekey.after_secs` becomes the nominal interval rather than a
  floor; the mean is preserved.
- A stale FSP (session-layer) session is now cleared when a peer
  restart is detected during FMP rekey or cross-connection promotion.
  Previously the old session could linger after the peer came back
  with a new startup epoch, leaving the session-layer map out of sync
  with the freshly promoted peer.

#### NAT traversal / Nostr discovery

- Two nodes that each `auto_connect` to the other no longer stall their
  Nostr-mediated NAT-traversal handshake. Each side ran both an
  initiator and a responder traversal session, binding a separate UDP
  socket per session, and adopted only the first `Established` event; if
  the two sides adopted mismatched sessions, each sent its Noise msg1 to
  a peer port the peer had already stopped draining and both handshakes
  hung until the adoption budget expired. The responder now elects a
  single session deterministically — it declines an incoming offer only
  when it also has an in-flight outbound initiator for the same peer and
  its own NodeAddr is smaller — so one matching socket pair survives on
  both ends and the peer's redundant initiator times out harmlessly.
  One-sided (asymmetric) `auto_connect` has no co-active initiator and is
  never suppressed, so connectivity is preserved.
- NAT-traversal cross-init adoption is now deterministic under
  simultaneous dual-initiation. Previously, when two peers'
  Nostr-mediated UDP punches completed within the same scheduling
  window, each side's bootstrap-completion event arrived with an
  in-flight handshake already recorded against the other peer (each
  side had received an inbound msg1 from the other's pre-punch
  outbound attempt). The deduplication skip then fired on both
  sides, neither installed the fresh traversal socket as canonical,
  and the 45-second peer-adoption budget expired with both nodes
  stuck waiting for an adoption that never happened. The handler now
  applies the same deterministic NodeAddr tie-breaker the codebase
  already uses for rekey dual-initiation and cross-connection
  resolution: the smaller NodeAddr wins as adopter, tears down its
  in-flight handshake state, and proceeds with adoption; the larger
  NodeAddr keeps the skip semantics, and its in-flight outbound is
  reconciled by the cross-connection logic when the winner's fresh
  msg1 arrives over the adopted socket. The dual cross-init stall is
  eliminated; cross-init NAT-traversal completes in well under a
  second even under host CPU contention.
- Nostr-discovered NAT-traversal events (`BootstrapEvent::Established`
  and `BootstrapEvent::Failed`) for peers that are already connected
  or actively handshaking are now short-circuited at the
  `poll_nostr_discovery` dispatch sites before any cooldown
  bookkeeping or fallback retry scheduling runs. Stale `Failed` events
  previously poisoned the per-peer failure-state cooldown of healthy
  peers and could trigger redundant retraversal attempts via
  `schedule_retry` / `try_peer_addresses`; stale `Established`
  handoffs could attempt to adopt a second socket against a live
  connection. A defense-in-depth guard was added to
  `adopt_established_traversal` so the same invariant holds if a
  future caller bypasses the outer dispatch check. As a side benefit,
  narrows a cooldown-poisoning vector previously available to an
  attacker injecting stale failure events for an active peer.
- Nostr discovery now filters unroutable direct UDP/TCP advert
  endpoints. Publisher and validator retain only endpoints that parse as
  concrete socket addresses with routable IPs and nonzero ports;
  `udp:nat` rendezvous endpoints and Tor endpoints pass through
  unchanged. Adverts that collapse to zero usable endpoints after
  filtering are rejected with a clear "missing publicly routable
  endpoints" error. Before this change, misconfigured nodes could
  publish RFC1918, loopback, link-local, CGNAT 100.64/10, IPv6 ULA,
  or IPv6 link-local endpoints into Nostr discovery, and consumers
  would cache and dial them; in mixed LAN/VPN/NAT environments, that
  could prefer a misleading one-way private path over the intended
  `udp:nat` bootstrap.

#### Admission / peer caps

- TCP and Tor `max_inbound_connections` admission cap is now compared
  against the per-direction inbound count (`pool_inbound`) rather than
  the combined pool size. Outbound connect-on-send connections share
  the same pool data structure but no longer consume slots against the
  operator-facing inbound cap. The configuration field name and
  operator semantics are preserved; only the cap-check comparison and
  accounting change. Operators with mixed outbound + inbound
  deployments no longer see legitimate inbound peers rejected once
  outbound connections fill the pool past the configured cap.
- Outbound connection initiation now honors the `node.limits.max_peers`
  cap that was previously only checked on inbound msg1 admission. Four
  paths gated: auto-reconnect retries (`process_pending_retries`),
  Nostr-mediated discovery's `BootstrapEvent::Established` adoption, and
  both sides of the Nostr-mediated NAT-traversal punch (offer initiation
  in the runtime's outgoing path, offer acceptance in the responder's
  incoming-offer handler). At saturation, a node now performs zero
  outbound work on these paths; only existing peer maintenance and
  overlay-advert refresh continue. The inbound gate at
  `handshake.rs:1114` is unchanged. Introduces a shared
  `Node::outbound_admission_check()` helper so the invariant is
  grep-able and unit-testable.
- Inbound `handle_msg1` now silent-drops at `node.limits.max_peers`
  saturation *before* building/sending Msg2, instead of replying with
  Msg2 and then rejecting at `promote_connection`. Adds an early cap
  check positioned after identity verification (so the
  reconnect / cross-connection bypass for known peers still fires) and
  before index allocation + Msg2 wire send. The late cap check inside
  `promote_connection` is intentionally retained as
  defense-in-depth. Wire savings observed in a 45 s tcpdump at
  saturation: ~3.6 cap-denials/s × Msg2 (~104 B + AEAD compute) each.
  Bigger win is cleaner peer-side semantics — no fake-completed
  handshake whose subsequent data frames fail decryption on this side.

#### Spanning-tree / mesh-size / routing

- The mesh-size estimator (`compute_mesh_size`) no longer over-counts
  under filter overlap. It previously summed the per-filter cardinality
  of the parent and each child filter, which assumes the filters are
  perfectly disjoint; a stale or oversized parent filter or a routing
  loop inflated the reported mesh size to several times the true value,
  and dropping the parent on a tree rebalance collapsed the upward leg
  and flapped the count (the symptom operators saw as the size
  nearly-but-not-exactly doubling during rebalancing). The estimator now
  computes the cardinality of the OR-union over self plus every
  connected peer's inbound filter, dropping the parent/child tree gating
  entirely. OR is idempotent, so any overlap is deduplicated — the
  result equals the old sum in the disjoint case, stays correct under
  overlap, damps the parent-switch flap, and removes the estimate's
  dependence on tree-declaration cache freshness. The per-peer 500 ms
  rate-limiter and overall recompute cadence are unchanged.
- Spanning-tree state distribution is now eventually-consistent.
  Previously every `send_tree_announce_to_all` call site fired only
  on a local state-change event (parent switch, self-root promotion,
  ancestry change, peer promotion, parent loss). Once a partition
  latched — for example, a parent-switch announce lost in transit
  via the brief cross-init handshake swap window where one peer's
  outbound session is about to become the loser session and the
  receiver has no matching decrypt-worker entry — no node's state
  changed again, so no node ever re-broadcast. The existing 60-second
  `check_periodic_parent_reeval` short-circuited silently on no-change
  (it was a re-evaluation, not a re-broadcast), and production-side
  healing depended on incidental link churn (NAT keepalive refresh,
  MMP timeout, peer re-promotion after a transport blip). The
  function now ends with an unconditional `send_tree_announce_to_all`
  on the no-change branch, alongside the existing switch and
  self-promote arms; receivers coalesce by sequence comparison
  (`ParentDeclaration::is_fresher_than`) and short-circuit at the
  `if !updated` gate in `handle_tree_announce`, so same-sequence
  repeats drop silently with no cascade. The per-peer 500 ms
  rate-limiter is well below this 60-second cadence and does not
  suppress the heartbeat broadcast. `BASELINE_CONVERGENCE_TIMEOUT`
  in `testing/static/scripts/rekey-test.sh` is bumped from 60 to 65
  so any partition healed by the periodic broadcast at T+60 lands
  inside the convergence window; `wait_for_full_baseline` early-exits
  on PASS, so successful reps see no extra wall-clock.
- A single-uplink node stranded out of the tree now re-attaches within
  a round-trip instead of waiting for the periodic re-broadcast cadence.
  A node with one tree peer has periodic parent re-evaluation disabled,
  so a lost one-shot attaching `TreeAnnounce` left it self-rooted and
  unreachable until the next periodic re-broadcast
  (`reeval_interval_secs` later). Tree-position exchange is now
  self-healing on the receive path: when an accepted `TreeAnnounce`
  advertises a root strictly worse (higher NodeAddr; election is
  smallest-wins) than our own, we echo our current declaration back to
  that peer, provoking the better-rooted peer to re-push its real
  position immediately. The echo fires only in that one direction and is
  bounded by the existing per-peer rate limiter.
- Coord cache invalidation made surgical at parent-position-change
  and root-change sites. Replaces the previous unconditional
  `CoordCache::clear()` calls with two targeted methods:
  `invalidate_via_node(node_addr)` (drops entries whose cached
  ancestry contains the changed node, used at parent-switch /
  become-root / loop-detection sites) and `invalidate_other_roots`
  (drops entries from a different tree, used at root-change sites).
  The previous global flush left `find_next_hop` returning `None`
  for every non-direct-peer destination after every parent switch
  until the cache passively re-warmed; surgical invalidation
  preserves entries that remain correct across the topology change.
  Peer-removal retains the original "no invalidation" behavior
  (`find_next_hop` already recomputes against the current peer set
  every call, and Discovery handles "no route" on demand).
- `rx_loop` tick-arm stall under convergence-phase mesh pressure
  is eliminated. Previously, the tick body's per-peer `check_*`
  loops (heartbeats, bloom announces, MMP reports, tree announces)
  called `transport.send` directly for every active peer. For
  TCP/Tor peers whose pool entry was not yet established,
  `send_async` fell through to a synchronous connect-on-send
  branch that wrapped `TcpStream::connect` in
  `tokio::time::timeout(connect_timeout_ms, …)` — 5 seconds by
  default — and blocked the entire tick body for the duration per
  unreachable peer. Under post-restart convergence on a high-peer
  mesh, this cascaded into multi-second tick stalls; the same
  mechanism also starved the master-only per-tick control-snapshot
  republish and pushed `fipsctl show *` queries onto an mpsc
  fallback that was itself queued behind the wedged `rx_loop`,
  producing the five-second `fipsctl` head-of-line pattern
  operators observed on loaded nodes. The send path now gates on
  `transport.connection_state(addr)` before sending: proceed only
  when `Connected`; on `None`, kick off a non-blocking background
  `connect` (idempotent — deduplicates against the connecting
  pool, spawns the timeout-bounded `TcpStream::connect` inside its
  own tokio task) and fail this send fast with a clear
  `transport connection not ready` error. A subsequent tick
  retries once the pool has an entry. The existing reconnect
  lifecycle (heartbeat-dead detection in `check_link_heartbeats`,
  scheduled retries via `process_pending_retries`, background-
  connect polling via `poll_pending_connects`) is unchanged.
  The connect-on-send branch in `transport.send_async` itself
  remains in place for code paths that legitimately need
  synchronous connect (e.g., explicit operator-driven
  `fipsctl connect`); the tick path just no longer trips it.

#### Data-plane / metrics / observability

- The Tor transport now increments its `connect_refused` statistic (the
  "Refused" line in fipstop) when a SOCKS5 connection is actively
  refused, instead of recording every connect failure as a generic
  SOCKS5 error. The counter previously stayed at zero.
- MMP sender metrics now ignore duplicate or regressed receiver reports
  before updating RTT, loss, goodput, or ETX. Receiver reports also
  suppress timestamp echo when dwell time overflows, so stale reports
  cannot inflate SRTT.
- Reject-reason counters no longer double-count now that the rollout's
  interim direct increments are removed. Six discovery counters
  (`req_decode_error`, `req_duplicate`, `req_ttl_exhausted`,
  `resp_decode_error`, `resp_identity_miss`, `resp_proof_failed`), six
  bloom counters (`decode_error`, `invalid`, `non_v1`, `unknown_peer`,
  `stale`, `fill_exceeded`), and five forwarding reject packet counters
  (`decode_error_packets`, `ttl_exhausted_packets`,
  `drop_no_route_packets`, `drop_mtu_exceeded_packets`,
  `drop_send_error_packets`) were each incremented both by a direct bump
  and again through the typed reject dispatch. The redundant direct
  increments are removed — for the forwarding family the two calls are
  collapsed into a single byte-aware reject entry point — so each counter
  (and, for forwarding, its byte tally) counts once per event.
- Transport-layer mutex poisoning no longer cascades. Ten
  `Mutex::lock().unwrap()` sites across the UDP, BLE, and Ethernet
  transports would turn a single panic (poisoning the mutex) into a
  cascade of panics on every subsequent lock. Each is replaced with
  `lock().unwrap_or_else(|e| e.into_inner())`, recovering the guarded
  data with no new dependency and no call-graph change; four
  `local_addr.unwrap()` calls on the UDP start/adopt paths get a
  provably-safe sentinel fallback. The critical sections are short,
  locally-scoped, and not reachable from peer input, so this is
  robustness hardening, not a remotely-triggerable fix.

#### Peer lifecycle / gateway

- A manual `fipsctl disconnect` now notifies the peer so teardown is
  symmetric. Previously a manual disconnect tore down only the local
  side and sent the peer nothing, so the peer kept its session and never
  re-emitted its tree and filter announcements; on reconnect it was
  never re-adopted as a child and its bloom filter was never recorded.
  The local side now sends the disconnected peer a scoped `Disconnect`
  (the same message graceful shutdown sends), so both ends tear down and
  re-handshake cleanly on the next connection.
- `fips-gateway` no longer drops long-lived or DNS-cached client
  mappings while traffic is still flowing. The virtual-IP pool's TTL
  clock advanced only on DNS re-query, never on traffic, and the mapping
  TTL is wired equal to the DNS TTL, so an in-use mapping was forced to
  drain at TTL and reclaimed at the first zero-conntrack tick — breaking
  long-lived, bursty, or DNS-cached clients. The tick now refreshes the
  mapping's last-referenced time whenever conntrack reports active
  sessions, and recovers a draining mapping to active (with a fresh
  grace window) when traffic resumes; only genuinely idle mappings
  drain.

#### macOS self-traffic / resolver

- Self-addressed mesh traffic is now delivered locally on macOS instead
  of being dropped, for both `ping6` and full TCP/UDP. The point-to-point
  `utun` interface egresses self-addressed traffic into the daemon, which
  previously pushed it onto the mesh outbound path where it was dropped
  for lack of a route to self; such packets are now hairpinned back to
  the TUN for inbound delivery. macOS first routes self-addressed packets
  as loopback (a `LOCAL` route via `lo0`), which leaves their transport
  TX checksum offloaded and unfinished, so re-injecting them verbatim
  made the local stack drop every segment whose checksum MSS clamping did
  not happen to rewrite (the SYN and SYN-ACK got through, but the bare
  ACK, data, and FIN were dropped, so connections to a node's own
  `<npub>.fips` service half-opened and hung). The hairpin path now
  recomputes the TCP/UDP checksum before re-injection, so full
  self-connections — not just `ping6` — to a node's own `<npub>.fips`
  address work. Linux was unaffected (the kernel already loops
  self-traffic via `lo`). (#117)
- macOS `.fips` name resolution now works on a fresh install: the
  shipped resolver shim points at `::1`, matching the daemon's default
  IPv6 DNS listener, instead of `127.0.0.1`. The mismatched shim
  (`nameserver 127.0.0.1` while the daemon listens on `::1`) broke
  `getaddrinfo` for `.fips` on every macOS install since the resolver
  was introduced.

#### CI & test-harness reliability

- Node-level multi-node tests no longer flake under parallel CPU load.
  They previously delivered handshake packets over real localhost UDP,
  whose kernel receive buffer could overflow and drop a packet when many
  tests ran concurrently, panicking the large-network convergence tests.
  A `cfg(test)`-only loopback `TransportHandle` variant now delivers
  packets directly between nodes over an unbounded in-process channel, so
  there is no socket buffer to overflow, and the previously-quarantined
  large-network tests run in the default suite again. The shipping daemon
  build is unaffected (the variant is test-gated).
- Integration suites that wait for the mesh to converge no longer
  false-fail under concurrent CI load. The rekey, static-mesh, and
  sidecar suites replace a fixed wall-clock baseline timeout (and a blind
  sleep) with a progress-aware wait that polls the suite's own pairwise
  pings, returns as soon as every pair is reachable, extends its deadline
  while the reachable-pair count is still climbing, and gives up only
  when progress stalls.
- Rekey integration test (`testing/static/scripts/rekey-test.sh`) no
  longer false-fails on GitHub runners under packet loss and CPU
  contention. Phase 1, Phase 3, and Phase 5 strict per-pair pings retry
  up to 4 attempts (configurable via `MAX_PING_ATTEMPTS` /
  `PING_RETRY_DELAY`) — under 1% per-direction loss, single-shot 20-pair
  ping_all misses ~33% per phase from ICMP noise alone, and the
  4-attempt retry brings that floor to ~3.2e-6 per phase; the
  `wait_for_full_baseline` convergence loop stays single-shot so retries
  there cannot conflate transient ping loss with still-converging routing
  state. Phase 1 baseline-convergence headroom is bumped from 36s to 60s
  to eliminate the intermittent Phase 1 timeout that previously required
  a `gh run rerun --failed`, and a post-second-rekey settle window is
  added in Phase 5 (mirroring Phase 3's 12-second pattern) to close the
  post-rekey per-pair-ping flake from convergence exceeding the per-ping
  5-second timeout. Test scaffold only; no daemon code changes, and the
  success path is unchanged because the wait loops return as soon as all
  20 pairs converge.
- ACL-allowlist integration test (`testing/acl-allowlist/test.sh`):
  converted `assert_log_contains` from a one-shot `docker logs | grep`
  snapshot into a bounded poll with the same wait-with-timeout shape
  as `wait_for_peers_exact`. Absorbs the millisecond-to-second
  variance in the XX-handshake cross-connection tie-breaker: the
  inbound-handshake-context rejection can land tens of milliseconds
  after the test's previous one-shot grep gave up, producing a
  pre-existing flake on CI. Success-path cost is unchanged — the helper
  returns as soon as the pattern appears.

#### Packaging & deployment

- AUR packaging: the `fips` and `fips-git` PKGBUILDs now install the
  `fips-dns-setup` and `fips-dns-teardown` helpers into
  `/usr/lib/fips/`, matching the Debian package. The AUR `package()`
  step previously omitted them, so `fips-dns.service` failed to
  start on Arch installs ("Unable to locate executable
  `/usr/lib/fips/fips-dns-setup`", #98). The PKGBUILDs additionally
  opt out of the debug split package and declare the `*-debug`
  variant as a conflict, so a stale debug build cannot own installed
  files across a package switch.
- macOS package build: the `.pkg` architecture is now derived from
  the Cargo `--target` triple instead of the build host's
  `uname -m`. The arm64 and x86_64 release legs build on the same
  Apple-silicon runner, so `uname -m` named both outputs
  `fips-0.3.0-macos-arm64.pkg`; the release job's `merge-multiple`
  artifact download then interleaved the two identically named
  files into a single corrupt xar archive, and no x86_64 package
  reached the release at all. (This shipped as the broken v0.3.0
  macOS `.pkg`, GitHub #102.) The release workflow now also asserts
  the arch-named file is present and carries a SHA-256 integrity
  chain from the build runner through to `gh release upload`, so a
  recurrence fails CI instead of publishing.

#### fipstop

- `fipstop` no longer renders a garbled screen on startup or leaves
  stray bytes on quit, most visible over SSH and inside tmux. Startup
  forces a full repaint (`terminal.clear()`) before the first draw so
  prior alternate-screen contents no longer show through; quit gives the
  stdin-poll thread a stop flag and joins it before restoring the
  terminal, so post-raw-mode keystrokes or terminal query responses no
  longer echo onto the restored screen.

## [0.3.0] - 2026-05-11

### Added

#### Mesh Layer (FMP)

- Overlay-discovery and NAT-hole-punching path (opt-in via
  `node.discovery.nostr.enabled`). Nodes publish signed overlay adverts
  as Nostr kind `37195` parameterized replaceable events listing
  reachable transport endpoints to a configurable set of public relays,
  and consume peer adverts to populate fallback addresses for
  `via_nostr` peers or, under `policy: open`, for non-configured peers
  within a budget cap. The kind value is FIPS-specific: `37195` sits in
  the application-defined replaceable range `30000–39999`, and the
  digits visually spell `FIPS` (7=F, 1=I, 9=P, 5=S)
- STUN-assisted UDP hole punching for `addr: "nat"` UDP endpoints. STUN
  reflexive observation, gift-wrap (NIP-59) offer/answer signaling, and
  candidate-pair punch planner (LAN-private + reflexive paths attempted in
  parallel). Successful punches hand the live socket into the standard
  FIPS UDP transport via a bootstrap-handoff API
- New `node.discovery.nostr.*` configuration tree with operator-tunable
  resource caps, replay tracking, and punch timing; new `peers[].via_nostr`
  and per-transport `advertise_on_nostr` / `public` flags. Cross-field
  validation at startup catches mis-configured combinations
- Docker NAT lab covering cone, symmetric (TCP-fallback), and LAN
  scenarios, wired into the integration CI matrix
- One-shot startup advert sweep for Nostr open-discovery. On daemon
  startup under `node.discovery.nostr.policy: open`, after a short
  settle delay (`startup_sweep_delay_secs`, default 5s) the cached
  overlay-advert table is iterated once and recent adverts (newer
  than `startup_sweep_max_age_secs`, default 3600s) are queued for
  outbound retry, modulo the same skip-filters as the per-tick sweep
  (configured peer, already connected, retry-pending, connecting).
  Closes the gap where peers learned only through relay backlog at
  startup were not dialed until they republished.
- Diagnostic logging on the open-discovery sweep. Each `queued retry`
  now logs at info-level with the peer short-npub and advert age,
  and a one-line summary (cached count, queued count, per-reason
  skip counts) is emitted on every startup sweep and on any per-tick
  sweep that queues at least one retry. Operator-facing visibility
  into what the auto-dial path is doing.

#### Platform Support

- Windows platform support: wintun TUN device, TCP control socket on
  `localhost:21210` (in place of the Unix domain socket), Windows
  Service lifecycle (`--install-service`, `--uninstall-service`,
  `--service`), ZIP packaging with PowerShell install/uninstall scripts,
  and CI build/test matrix entry
  ([#45](https://github.com/jmcorgan/fips/pull/45))
- macOS platform support: native `utun` TUN interface management, raw
  Ethernet transport via BPF, `.pkg` packaging with launchd plist and
  uninstall script, x86_64 cross-compile from arm64, and CI build/unit
  test jobs
- MIPS atomic ABI support: `std::sync::atomic` replaced with
  `portable_atomic` so 32-bit MIPS targets without native atomics
  link cleanly
  ([#62](https://github.com/jmcorgan/fips/pull/62),
  [@andrewheadricke](https://github.com/andrewheadricke)).

#### Mesh Peer Transports

- Bluetooth Low Energy (BLE) L2CAP Connection-Oriented Channel
  transport (Linux only, requires BlueZ): per-link MTU negotiation,
  continuous scan/probe peer discovery with cooldown-based
  deduplication, continuous advertising, deterministic NodeAddr
  cross-probe tie-breaker, and a configurable connection pool with
  eviction.
- `transports.udp.outbound_only` (default `false`). When true, the UDP
  transport binds a kernel-assigned ephemeral port (`0.0.0.0:0`) instead
  of the configured `bind_addr`, refuses inbound handshakes, and is
  never advertised on Nostr regardless of `advertise_on_nostr`. Use
  this to participate in the mesh as a pure client — initiate outbound
  links without exposing an inbound listener on a known port.
  Implements the long-form fix for `udp.bind_addr: "127.0.0.1:..."`
  not actually working as a workaround (Linux pins the loopback source
  IP, dropping outbound flows to external peers at the routing layer)
- `transports.udp.accept_connections` (default `true`). Mirrors the
  Ethernet/BLE knob; setting to `false` produces a "client" posture
  (initiate outbound, refuse inbound msg1 from new addresses). The
  Node-level handshake gate carves out msg1 from peers already
  established on this transport so rekey continues to work. Affects
  every transport via the `Transport` trait
- Startup validation now rejects `transports.udp[*].bind_addr` set to a
  loopback address when at least one peer has a non-loopback UDP
  address. Replaces the silent "peer link won't establish" failure
  mode where Linux's source-address routing check dropped outbound
  flows from the loopback-bound socket. `outbound_only: true` is
  exempt from the check (it overrides `bind_addr` to `0.0.0.0:0`)

#### Security

- Mesh-interface nftables baseline (Linux). Ships `/etc/fips/fips.nft`
  as a documented operator conffile and `fips-firewall.service`
  (disabled by default) for default-deny inbound on the `fips0` mesh
  interface. Operators enable explicitly with
  `systemctl enable --now fips-firewall.service`. Drop-ins in
  `/etc/fips/fips.d/*.nft`. See `docs/fips-security.md`.
- Peer access control list enforcement: optional
  `/etc/fips/peers.allow` and `/etc/fips/peers.deny` files
  (TCP-Wrappers style) gate outbound connect, inbound msg1, and
  outbound msg2 against npub, hex pubkey, host alias, or `ALL`.
  Files are reloaded automatically on mtime change. New
  `fipsctl acl show` query reports the effective rule set
  ([#50](https://github.com/jmcorgan/fips/pull/50),
  [@alexxie16](https://github.com/alexxie16)).

#### LAN Gateway

- New `fips-gateway` binary that lets unmodified LAN hosts reach FIPS
  mesh destinations via DNS-allocated virtual IPs and kernel nftables
  NAT. Virtual-IP pool (`fd01::/112` by default) with state-machine
  lifecycle and TTL-based reclamation; conntrack-backed session
  tracking; proxy NDP on the LAN interface; control socket at
  `/run/fips/gateway.sock` with `show_gateway` and `show_mappings`;
  fipstop Gateway tab with pool gauge and mappings table; design doc
  at `docs/design/fips-gateway.md`; integration test harness
- Inbound mesh port forwarding on `fips-gateway`: new
  `gateway.port_forwards` config (list of `{ listen_port, proto,
  target }` entries, IPv6 targets only) installs prerouting DNAT
  rules so mesh peers can reach a configured host:port on the
  gateway's LAN. A LAN-side masquerade is added when any forwards
  are configured so replies flow back through conntrack.
- Gateway packaging: systemd service unit with `After=fips.service`,
  Debian and AUR package entries, OpenWrt procd init with dnsmasq
  forwarding, proxy NDP, RA route advertisements, and IPv6 forwarding
  sysctls. Gateway enabled by default on OpenWrt
- `fips-gateway` DNS upstream probe now retries up to 5 times with a
  1-second per-attempt timeout and a 1-second delay between attempts
  (~10 second worst-case wait), instead of a single 3-second hard-fail.
  Covers the cold-boot race where the daemon's TUN is up (the systemd
  ExecStartPre wait gates on that) but the DNS responder is still
  binding `[::1]:5354`. Without retry the gateway exited and relied on
  `Restart=on-failure` for recovery (5-second blip + spurious error
  log line per cycle); with retry the gateway recovers gracefully
  without a unit restart

#### IPv6 Adapter

- Overhauled `.fips` DNS handling for systemd-based hosts. The
  default `dns.bind_addr` is `::1` (IPv6 loopback) and the setup
  script picks one of five backends in priority order: a global
  drop-in at `/etc/systemd/resolved.conf.d/fips.conf`, the systemd
  dns-delegate path, `resolvectl` per-link, standalone dnsmasq, or
  NetworkManager's dnsmasq plugin. Teardown reverses only what was
  applied. New `testing/dns-resolver/` harness exercises every
  backend across Debian 12, Debian 13, Ubuntu 22.04, Ubuntu 24.04,
  and Ubuntu 26.04
  ([#58](https://github.com/jmcorgan/fips/pull/58),
  fixes [#52](https://github.com/jmcorgan/fips/issues/52),
  [#77](https://github.com/jmcorgan/fips/issues/77)).

#### Operator Tooling

- `node.log_level` config field (case-insensitive, default `info`)
  replaces the hardcoded `RUST_LOG=info` previously baked into
  systemd units and the OpenWrt procd init script. The daemon now
  loads config before initializing tracing so the configured level
  takes effect; `RUST_LOG` still overrides when set
- `fipsctl show identity-cache` lists every cached node identity
  (npub, IPv6 address, display name, LRU age) alongside the
  configured cache capacity
- `fipsctl show peers` extended with per-peer security signals
  (replay suppression count, consecutive decrypt failures), Noise
  session counters, session indices, and rekey lifecycle state
- `fipsctl show sessions` extended with handshake resend count
  during establishment and rekey/session health fields when
  established (session start, K-bit epoch, coords warmup remaining,
  drain state)
- `fipsctl show cache` now includes individual coordinate cache
  entries (tree coordinates, depth, path MTU, age). The top-level
  count field was renamed from `entries` to `count` for clarity
- `fipsctl show routing` expands `pending_lookups` from a count to
  per-target detail (attempt, age, last sent), adds pending TUN
  packet queue depth, and adds per-peer connection retry state
  ([#42](https://github.com/jmcorgan/fips/pull/42),
  [@osh](https://github.com/osh))
- Historical node and per-peer statistics: in-memory time-series
  rings on the daemon, surfaced through new control-socket queries,
  `fipsctl stats` subcommands, and a `fipstop` Graphs tab with
  btop-style sparklines
  ([#64](https://github.com/jmcorgan/fips/pull/64)).
- `fipstop` Node tab now carries a "Listening on fips0" panel
  (right-half of the Traffic block) that lists local IPv6 listening
  sockets reachable from the mesh interface, paired with the
  `inet fips` baseline filter classification for each (proto, port).
  Rows render in default White (`OPEN` — the chain has a canonical
  unrestricted accept rule), DarkGray (`filt` — chain falls through
  to `counter drop`), or DarkGray with a `?` State suffix (`filt?` —
  the chain references the port but with matchers the panel cannot
  fully decompose, e.g. saddr filters or jumps). When the
  `fips-firewall.service` is not active, the panel renders a yellow
  banner reminding the operator that all listeners are
  mesh-exposed. Wildcard binds (`local_addr == ::`) carry a `*`
  suffix in the Process column. Powered by a new
  `show_listening_sockets` control query (Linux-only).

#### Packaging and Deployment

- Arch Linux AUR packaging for `fips` (release) and `fips-git`
  (development) packages with sysusers.d/tmpfiles.d integration
  ([#21](https://github.com/jmcorgan/fips/pull/21),
  [@dskvr](https://github.com/dskvr))
- `packaging/debian/fips-gateway.service` now waits up to 30 seconds
  for the daemon's `fips0` TUN to appear before exec'ing the gateway
  binary (`ExecStartPre` poll loop). Eliminates the cold-boot race
  where `fips-gateway` exits with `fips0 interface not found` and
  recovers via `Restart=on-failure`, producing a 5-second blip and a
  spurious error log line per restart cycle. If `fips0` never appears
  within 30 seconds, the existing error path runs as before
- `packaging/debian/build-deb.sh` now auto-derives a per-commit Debian
  Version field for dev builds (Cargo.toml version ending in `-dev`)
  using the form `<base>~dev+git<YYYYMMDD>.<sha>[.dirty]-1`, e.g.
  `0.3.0~dev+git20260429.6def31b-1`. Each commit produces a uniquely-
  comparable Version string so `apt install ./*.deb` and
  `ansible.builtin.apt: deb:` no longer silently no-op when one dev
  build is installed on top of another. The `~dev` marker sorts
  pre-`0.3.0` so a tagged release supersedes any prior dev .deb.
  Tagged release builds (no `-dev` in Cargo.toml) keep the clean
  `<version>-1` form. Operator override via `--version` still wins

#### Examples

- macOS WireGuard sidecar: run FIPS in a local Docker container and
  route `.fips` traffic from the macOS host through a WireGuard tunnel
  to the container's `fips0` interface. Only traffic destined for
  `fd00::/8` transits the sidecar; regular internet traffic continues
  to use the host network
  ([#51](https://github.com/jmcorgan/fips/pull/51))

#### Documentation

- `docs/design/port-advertisement-and-nat-traversal.md` documents
  how nodes find each other through Nostr relays and the
  STUN-assisted UDP hole punch

### Changed

- Noise session ChaCha20-Poly1305 backend switched from RustCrypto's
  `chacha20poly1305` to `ring 0.17`. ring wraps BoringSSL's
  hand-tuned ChaCha20-Poly1305 implementation, dispatching to NEON
  on aarch64 and AVX2 / AVX-512 on x86_64 — typically 3-5 GB/s/core
  vs the ~600-800 MB/s/core RustCrypto soft path on the same
  hardware. Wire format unchanged: ChaCha20-Poly1305 is
  byte-deterministic for a given `(key, nonce, plaintext, aad)`,
  so any correct AEAD produces identical ciphertext and a mixed
  pre-swap / post-swap mesh interoperates without protocol
  awareness. The keyed AEAD is now cached on `CipherState` instead
  of being re-derived per packet (the cached Poly1305 key state is
  the actual perf win); `EndToEndState` grew from ~600 B to
  ~1.5 KB as a consequence and is annotated
  `#[allow(clippy::large_enum_variant)]` since boxing would re-add
  a per-packet indirection on every encrypt/decrypt. aarch64
  measurements (Apple Silicon docker, two nodes): TCP 1-stream
  437 → 1097 Mbps (~2.5×); UDP at 1000 Mbit goes from
  599 Mbps / 40 % loss to lossless line-rate; 3-node ping under
  load 7.68 ms avg / 215 ms max → 0.72 ms / 3.6 ms max as the
  relay path stops being crypto-bound
  ([#80](https://github.com/jmcorgan/fips/pull/80),
  [@mmalmi](https://github.com/mmalmi))
- Linux UDP receive path uses `recvmmsg(2)` with a 32-packet batch
  in place of single-packet `recvmsg(2)`. A single `readable()`
  wakeup drains up to 32 datagrams in one syscall before yielding
  back to the reactor, eliminating the per-packet scheduler-hop +
  futex cost that previously capped inbound rate at one event per
  scheduler quantum independent of CPU. `SO_RXQ_OVFL` is sampled
  once per batch from the cmsg chain of `msgs[0]` and surfaced
  through `AsyncUdpSocket::recv_batch` so the 1Hz
  `sample_transport_congestion()` detector continues to feed the
  per-transport `dropping` flag. macOS / Windows fall through to
  the per-packet path; `recvmmsg` is Linux-specific
  ([#81](https://github.com/jmcorgan/fips/pull/81),
  [@mmalmi](https://github.com/mmalmi))
- `Node::run_rx_loop` drains up to 256 additional ready items via
  `try_recv()` after each `tokio::select!` await fires on
  `packet_rx` / `tun_outbound_rx`, in a tight inner loop before
  yielding. Previously the select cost a full scheduler hop +
  futex per packet, capping throughput at one event per scheduler
  quantum with the worker near-idle. `biased` ordering keeps
  data-plane branches priority over tick / control / DNS under
  sustained load; the 256 cap is empirically tuned to keep the
  worker on a busy stream between yield points (≈ 400 KB of
  contiguous traffic) while still bounding the inner loop so a
  flood on one branch can't starve the periodic tick or control
  socket. Pairs with the UDP `recvmmsg` change above
  ([#81](https://github.com/jmcorgan/fips/pull/81),
  [@mmalmi](https://github.com/mmalmi))
- `PeerIdentity::pubkey_full()` now precomputes the parity-aware
  full public key at construction in `from_pubkey`. Previously the
  method fell through to a secp256k1 EC point parse (`fe_sqrt` +
  `fe_mul` + `ge_set_xo_var`) on every call when the full key
  wasn't passed at construction (i.e. for every peer constructed
  from an npub or x-only key) — ~6% of per-packet CPU on the
  bulk-data send path for a value that never changed after
  construction. The same EC point parse already runs at
  construction inside `NodeAddr::from_pubkey`, so the cost is paid
  once where it would be paid anyway
  ([#81](https://github.com/jmcorgan/fips/pull/81),
  [@mmalmi](https://github.com/mmalmi))
- Cargo feature flags `tui`, `ble`, `gateway`, and
  `nostr-discovery` removed; subsystem inclusion is now driven by
  platform `cfg` gates so plain `cargo build` compiles everything
  available on the target
  ([#79](https://github.com/jmcorgan/fips/pull/79))
- MMP link-layer report intervals retuned for constrained transports:
  steady-state floor raised from 100ms to 1000ms, ceiling from 2000ms
  to 5000ms. Cold-start uses a 200ms floor for the first 5 SRTT samples
  before switching to steady-state. Reduces BLE overhead ~10× while
  keeping reports well above the EWMA convergence threshold.
  Session-layer intervals unchanged
- 35 info-level log messages demoted to debug (handshake
  cross-connection mechanics, periodic MMP telemetry, TUN/transport
  shutdown, retry scheduling). Info output now focuses on
  operator-relevant state changes: lifecycle events, peer promotions,
  session establishment, parent switches, transport start/stop
- **Breaking (control socket JSON):** `show_cache` response field
  `entries` has changed type from a `u64` count to an array of entry
  objects; a new `count` field carries the previous scalar value.
  `show_routing` response field `pending_lookups` has changed type
  from a `u64` count to an array of per-target lookup objects.
  External consumers parsing these fields as numbers must be
  updated. In-tree `fipstop` is adjusted to the new schema. The
  control socket interface is still pre-1.0 and not covered by
  stability guarantees
- Discovery rate limiting retuned to be less aggressive at cold start.
  The previous defaults (30s base post-failure suppression, doubling
  to a 300s cap, with reset only on parent change / new peer / first
  RTT / reconnection) reliably outlasted initial mesh convergence: a
  single timed-out lookup during bloom-filter propagation suppressed
  any retry for 30s while none of the reset triggers fired on a
  stable post-handshake topology. The suppression window dictated
  effective time-to-converge instead of bounding repeat traffic.
  Replaces the single-lookup-with-internal-retry model
  (`timeout_secs`/`retry_interval_secs`/`max_attempts`) with a
  per-attempt timeout sequence in
  `node.discovery.attempt_timeouts_secs` (default `[1, 2, 4, 8]`).
  Each attempt sends a fresh `LookupRequest` with a new `request_id`,
  which lets successive attempts take different forwarding paths as
  the bloom and tree state evolve. The destination is declared
  unreachable only after the full sequence is exhausted (15s total
  at the default). Disables post-failure suppression by default
  (`backoff_base_secs`/`backoff_max_secs` now both `0`); operators
  with chatty apps generating repeat lookups against unreachable
  destinations can opt back in
- The `docs/` tree is reorganised so readers can find content by
  what they're trying to do: tutorials for new users, how-to guides
  for specific tasks, reference material for configuration and
  protocol details, and design discussion for architectural
  background. New top-level `getting-started.md` and per-section
  landing pages anchor the entry points. Content was reconciled
  against current source: protocol layer details, wire-format
  diagrams, configuration knobs, and CLI references were brought
  back into agreement with the implementation. Gateway feature-set
  documentation was rewritten end-to-end.
- Test coverage was substantially expanded for the new release
  surface (discovery state machine, control-socket query handlers,
  decrypt-failure thresholds, STUN parser, gateway, NAT traversal,
  packaging install paths) alongside CI-side hardening for the new
  Windows and macOS platforms.
- Gateway `dns.listen` source default changed from `[::]:53` to
  `[::1]:5353` to match the canonical deployment model (a host
  already serving DHCP/DNS to a LAN segment, where port 53 is
  taken by the existing resolver and `.fips` queries are forwarded
  to the gateway over loopback). The OpenWrt ipk previously
  overrode this in its packaged config; the override is now
  redundant and has been dropped. Operators on a host without a
  pre-existing resolver on port 53 can opt back into the wildcard
  bind by setting `dns.listen: "[::]:53"` explicitly. The new
  default binds IPv6 loopback only — forwarders that reach the
  gateway over IPv4 loopback need an explicit IPv4 listen address.
- Generic systemd install tarball brought to feature parity with
  the `.deb` and AUR packages. The tarball now ships the
  `fips-gateway` binary with its (operator-opt-in)
  `fips-gateway.service`, a `fips-firewall.service` unit with the
  `/etc/fips/fips.nft` mesh-interface nftables baseline (also
  opt-in), an `/etc/fips/fips.d/` operator drop-in directory for
  per-service nft rules, and the multi-backend `fips-dns-setup` /
  `fips-dns-teardown` helpers. `install.sh` and `uninstall.sh`
  handle the new units and conffile (preserve-on-upgrade for
  `fips.nft`, like `fips.yaml`). `README.install.md` documents
  the gateway, firewall, and DNS-routing services. Closes the
  longest-standing parity gap for non-Debian / non-Arch systemd
  Linux distros (Fedora, RHEL/CentOS, openSUSE, etc.) installing
  from the release-distribution tarball.

### Fixed

- Generic systemd install tarball: `install.sh` now correctly
  resolves the `fips-dns-setup` and `fips-dns-teardown` helpers
  from the tarball staging directory. Previously the script
  referenced them at `${SCRIPT_DIR}/../common/`, a path that
  exists only in the source-repo layout, not in the extracted
  tarball. Bug latent since the multi-backend DNS helpers
  landed in `7260ad2`; only manifested when operators ran
  `install.sh` from an extracted tarball rather than from a
  source checkout.

- Adopted NAT-traversed UDP transports inherit the primary listener's
  MTU and buffer config. `Node::adopt_established_traversal`
  constructed the adopted UDP transport with `UdpConfig::default()`
  (MTU 1280, default recv/send buffer sizes, default accept/advertise
  flags) regardless of the operator's primary `[transports.udp]`
  listener. Operators who set the primary MTU higher (e.g. 1500 on
  a known-clean LAN path) silently dropped full-sized tunnel
  datagrams over the NAT-traversed link with no log explaining why
  throughput collapsed. Lookup now tries `transport_name` first (so
  multiple named listeners pick up inheritance from the matching
  one) and falls back to the unnamed `Single` listener; bind /
  external-address fields are cleared since the adopted socket is
  already bound. The 1280 default was deliberately the IPv6 minimum
  (the only value guaranteed across arbitrary middlebox paths);
  with this change, operators who raise the primary MTU accept the
  tradeoff that NAT-traversed flows initially attempt the higher
  MTU and may black-hole on tighter paths until reactive
  `MtuExceeded` recovery kicks in
  ([#83](https://github.com/jmcorgan/fips/pull/83),
  [@mmalmi](https://github.com/mmalmi))
- TreeAnnounce ancestry on self-root transitions. When a node had
  no smaller-NodeAddr peer to use as a parent, the spanning-tree
  state correctly promoted it to root, but the ancestry it
  advertised on the next `TreeAnnounce` still referenced its
  previous parent's path. Receiving peers rejected the announce
  with `invalid ancestry: advertised root X is not the minimum
  path entry Y`, blocking mesh transit on any path that needed to
  traverse the node. The self-root transition is now detected
  explicitly in `TreeState::become_root` and the advertised
  ancestry rebuilt to start from self. The MMP receive handler
  surfaces the same path so stale ancestry inherited across
  reconnect is corrected eagerly rather than waiting for the next
  observation tick
  ([#82](https://github.com/jmcorgan/fips/pull/82),
  [@mmalmi](https://github.com/mmalmi))
- Auto-connect retry refetches the cached overlay advert
  unconditionally before each retry attempt, not only when
  `fetch_advert` returns zero endpoints (`NoTransportForType`).
  The much more common stale-cache failure was: cache returned an
  endpoint that *looked* valid (the address learned before the
  peer's NAT rebound), the dial succeeded at the IP layer, the
  handshake timed out, MMP fired, the next retry hit the same
  cached endpoint, looped forever — no `NoTransportForType` ever
  fired because the cache had data, just dead data. Refetch now
  runs unconditionally before each retry attempt (one Filter query
  against `advert_relays` with a 2s per-attempt timeout, bounded
  by the retry backoff cadence). Keeps the retry loop pinned to
  relay ground truth instead of whatever the cache happened to
  learn at startup
  ([#82](https://github.com/jmcorgan/fips/pull/82),
  [@mmalmi](https://github.com/mmalmi))
- Stale overlay-advert eviction on `NoTransportForType`. Mirrors
  the existing stale-advert sweep that ran from the
  `BootstrapEvent::Failed` (NAT-traversal-streak) path, but covers
  the case where `initiate_peer_connection` / a retry tick returns
  `NodeError::NoTransportForType` — the cache had no addresses for
  the peer at all. A fire-and-forget `refetch_advert_for_stale_check`
  against the peer's npub re-fetches kind `37195` from
  `advert_relays`; if the relay has a newer advert it replaces the
  cached entry, if it has nothing it evicts the entry. Either way
  the next retry tick goes to fresh data instead of looping on the
  same dead endpoint. Resolves a deployment regression where a
  macOS daemon's view of a Linux peer would flap after NAT rebind
  with no recovery short of a daemon restart
  ([#82](https://github.com/jmcorgan/fips/pull/82),
  [@mmalmi](https://github.com/mmalmi))
- Schedule retry on startup peer-init failure. When
  `initiate_peer_connections()` ran at boot, an address-resolution
  failure (no operational transport for the configured transport
  types, all addresses unreachable, NAT rebind invalidating cached
  endpoints) was logged and silently forgotten — the peer entry
  stayed in a dead state forever, accepting incoming pings but
  unable to answer them, until the daemon was manually restarted.
  Now mirrors the `BootstrapEvent::Failed` path: on a startup
  peer-init error, parse the peer's npub and call `schedule_retry`
  so the peer recovers without operator intervention
  ([#82](https://github.com/jmcorgan/fips/pull/82),
  [@mmalmi](https://github.com/mmalmi))
- Default control-socket path resolution: daemon and client tools now
  use a shared resolver, eliminating a divergence where `fipsctl` /
  `fipstop` could connect to a socket the daemon never bound (notably
  on dev runs with `XDG_RUNTIME_DIR` set, or after a prior packaged
  install left a root-owned `/run/fips` behind). Canonical order is
  `/run/fips` → `$XDG_RUNTIME_DIR/fips/` → `/tmp/fips-<name>`. The
  `/run/fips` arm is selected by directory existence; the kernel
  enforces actual access at `connect(2)` time, surfacing a clear
  `EACCES` for users not yet in the `fips` group rather than silently
  steering them to a path the daemon never bound. `XDG_RUNTIME_DIR` is
  validated as an existing directory before being used so stale
  post-logout values are treated as missing. The deployed fleet is
  unaffected: packaged configs set `node.control.socket_path`
  explicitly.
- UDP transport with `advertise_on_nostr: true` + `public: true` +
  a wildcard `bind_addr` (e.g. `0.0.0.0:2121`) is now advertised
  with its STUN-discovered public IPv4 instead of being silently
  dropped from the published Kind 37195 advert. Previously the
  advert builder filtered the wildcard out (since `0.0.0.0` is
  not a valid endpoint), but emitted no log explaining what
  happened — operators saw the daemon up, both flags set, and
  no UDP endpoint in the advert. The fix runs a one-shot STUN
  observation against an ephemeral socket on the daemon's
  configured `stun_servers` and combines the reflexive IPv4 with
  the configured listener port for the advert (`udp:<eip>:<port>`).
  Successful STUN observations are cached per-transport for one
  `advert_refresh_secs` cycle (default 30 min) so we don't re-STUN
  every refresh. Failed observations are cached for only 60s, so
  a transient STUN flake at startup retries within ~a minute and
  grows the advert with UDP as soon as STUN starts working —
  rather than waiting the full 30-min cycle. Per-server STUN
  response timeout is 5s for the advert-publish path (vs. 2s for
  the latency-sensitive per-traversal path), giving slow
  first-call STUN time to complete without giving up. On STUN
  failure, the wildcard-bind path still skips, but now logs a
  loud `warn!` pointing at the operator-side fixes (set
  `external_addr`, bind to a specific IP, or ensure `stun_servers`
  reachable). Restores zero-config public-IP autodiscovery on
  AWS EIP / GCP / Azure setups where binding to the public IP
  directly is impossible (1:1 NAT)
- New `external_addr` field on `transports.udp.*` and
  `transports.tcp.*` for explicit advertise-as override. Accepts
  either a bare IP (`"198.51.100.1"` — the configured `bind_addr`
  port is appended) or a full `host:port`
  (`"198.51.100.1:8443"`). Takes precedence over both the bound
  address and any STUN-derived autodiscovery. Required for TCP
  on cloud-NAT setups (AWS EIP, GCP/Azure external IPs) where
  binding to the public IP directly fails with `EADDRNOTAVAIL`
  (the EIP isn't on a host interface). Optional but useful for
  UDP as a deterministic alternative to STUN — operators who
  want to skip STUN egress (or whose STUN is blocked) can
  specify it explicitly. Without `external_addr`, TCP with a
  wildcard `bind_addr` + `advertise_on_nostr: true` now logs a
  loud `warn!` pointing at the two fixes instead of silently
  skipping
- Nostr-discovery now tolerates ±60s of clock skew on offer/answer
  freshness checks so a responder whose wall clock leads the
  initiator's by less than that no longer silently rejects every
  offer. Previously, a public-test daemon with un-NTP'd peers (or
  long uptime — `now_ms()` anchors to `SystemTime` once at startup,
  then advances monotonically; post-startup NTP step adjustments
  don't propagate) would see ~100% signal-timeout rate against
  skewed peers, indistinguishable from "peer is offline." New
  optional `offerReceivedAt` field on the answer payload lets the
  initiator log per-peer NTP-style skew estimates (DEBUG when ≥30s)
  for operator visibility. Backward-compatible — older responders
  that don't fill the field still produce valid answers
- Nostr-discovery NAT-traversal failure suppression: per-npub
  consecutive-failure counter triggers a 30-min extended cooldown
  after 5 failures, preventing the daemon from hammering Nostr
  relays with offers to peers that have gone away. WARN log lines
  rate-limited to one per peer per 5 min (subsequent failures
  emit DEBUG with `consecutive_failures` + remaining `cooldown_secs`).
  Threshold-crossing also fires a one-shot active re-check of the
  peer's Kind 37195 advert against `advert_relays`; absent →
  evict cache; newer → refresh + reset streak; same → cooldown
  stands. New `failure_streak_threshold`, `extended_cooldown_secs`,
  `warn_log_interval_secs`, `failure_state_max_entries` config
  fields under `node.discovery.nostr`. Per-peer state visible in
  `fipsctl show peers` JSON under `nostr_traversal`
- Tor onion adverts published over Nostr overlay discovery now
  include the public-facing port (`<onion>.onion:<port>`) instead of
  just the bare onion hostname. The publisher previously emitted a
  bare onion that the parser refused (`expected host:port`),
  producing a persistent retry-fail loop on any peer whose Tor
  advert was the only entry in the discovery cache. New
  `transports.tor.advertised_port` config field (default `443`,
  matching the Tor `HiddenServicePort` convention) controls the
  advertised port; operators with non-default virtual ports can
  override.
- TCP-over-FIPS reliability on mesh paths with mixed transport
  MTUs (e.g. a UDP-1280 hop in the picker set) improved. Three
  interlocking changes: `Node::transport_mtu()` is now deterministic
  across restarts (min across operational transports rather than
  insertion-order-dependent); the TCP MSS clamp at the TUN boundary
  reads per-destination path MTU instead of a single global ceiling;
  and reactive `MtuExceeded` from forwarders is mirrored back into
  the TUN-side `path_mtu_lookup` so later flows pick up forward-path
  bottlenecks without re-discovery. Windows TUN reader receives the
  same per-destination plumbing.
- Proactive end-to-end `PathMtuNotification` now mirrors into the
  TUN-side `path_mtu_lookup` (TCP MSS clamp store), parallel to the
  reactive `MtuExceeded` mirror that already existed. Previously the
  proactive handler only updated the session-canonical
  `MmpSessionState.path_mtu`; on stable long-lived paths where the
  destination's echo had tightened the session MTU but no transit
  router had emitted a fresh `MtuExceeded` (because all current
  traffic was already sized by the tighter session value), new TCP
  flows opened in that window kept getting clamped by the staler
  discovery-time value. The proactive mirror closes that gap with
  the same tighter-only semantics — never loosens the clamp.
- Nostr-discovered peers running an FMP-protocol version we cannot
  speak no longer trigger an indefinite retraversal storm. Open-
  discovery NAT-traversal succeeds at the UDP layer regardless of
  protocol version, so the daemon would adopt the punched socket,
  drop every incoming packet at `Unknown FMP version`, idle out
  after 31s, and re-fire the full STUN-offer-answer-punch sequence
  ~30s later — every minute, forever, against peers the handshake
  literally cannot complete with. The rx loop now detects mismatched-
  version packets arriving on adopted bootstrap transports, reverse-
  maps to the originating npub, and applies a long structural
  cooldown to the discovery layer's `failure_state` so the next
  open-discovery sweep skips the peer until either side upgrades.
  One-shot WARN per fresh observation; subsequent mismatches inside
  the cooldown window are silent. New `protocol_mismatch_cooldown_secs`
  config field under `node.discovery.nostr` (default 86400 = 24h),
  separate from the transient-failure `extended_cooldown_secs`.
- `fipstop` now uses `ratatui::try_init()` instead of `ratatui::init()`,
  so terminal initialization failures (e.g. Docker on macOS Sequoia,
  or environments without a usable tty) produce a clean error message
  instead of a hard crash
- Spanning-tree updates that change only the internal path between
  root and leaf — without changing the root or the depth — now
  propagate to leaves correctly. Previously a leaf could continue
  routing against a stale internal path until the parent or depth
  also changed.

## [0.2.1] - 2026-05-11

### Added

- Linux release artifact workflow: builds x86_64 and aarch64 tarballs
  and `.deb` packages on `v*` tag push, with SHA-256 checksums
- AUR publish workflow for tagged stable releases

### Changed

- Validate bloom filter fill ratio on FilterAnnounce ingress.
  Inbound FilterAnnounce messages whose derived false-positive
  rate exceeds `node.bloom.max_inbound_fpr` (new config field,
  default 0.05) are rejected silently on the wire, logged at WARN,
  and counted in a new `bloom.fill_exceeded` counter. A
  rate-limited WARN also fires if our own outgoing filter's FPR
  exceeds the cap. `BloomFilter::estimated_count` now takes
  `max_fpr` and returns `Option<f64>`, returning `None` for
  saturated filters; this propagates through `compute_mesh_size`
  into `estimated_mesh_size` (already `Option<u64>`)

### Fixed

- Control socket path detection in fipsctl and fipstop now checks for
  the `/run/fips/` directory instead of the socket file inside it, so
  users not yet in the `fips` group get a clear "Permission denied"
  error instead of a misleading "No such file" fallback to
  `$XDG_RUNTIME_DIR` ([#30](https://github.com/jmcorgan/fips/issues/30),
  reported by [@Sebastix](https://github.com/Sebastix))
- OpenWrt ipk build excluded BLE feature that requires D-Bus, which is
  unavailable on OpenWrt targets
- IPv6 routing policy rule added at TUN setup to protect `fd00::/8`
  from interception by Tailscale's table 52 default route
- Bloom filter routing no longer swallows traffic when no bloom
  candidate is strictly closer than the current node. `find_next_hop`
  now falls through to greedy tree routing in that case instead of
  returning `NoRoute`, which previously caused dropped packets in
  topologies where the tree parent was closer but not a bloom
  candidate
- Auto-connect peers now reconnect after a graceful `Disconnect`
  notification from the remote side. `handle_disconnect` previously
  removed the peer without scheduling a reconnect, orphaning the
  entry on a clean upstream shutdown; the other removal paths
  (link-dead, decrypt failure, peer restart) already scheduled
  reconnect ([#60](https://github.com/jmcorgan/fips/issues/60),
  reported by [@SwapMarket](https://github.com/SwapMarket))
- `fipsctl connect` now rejects FIPS mesh (`fd00::/8`) addresses for
  `udp`, `tcp`, and `ethernet` transports with a clear error message
  instead of echoing success while the daemon silently failed the
  bind with `EAFNOSUPPORT`
  ([#61](https://github.com/jmcorgan/fips/issues/61),
  reported by [@SwapMarket](https://github.com/SwapMarket))
- Tighten TreeAnnounce ancestry validation to match the spanning
  tree specification. The receive path now verifies that the
  ancestry is structurally consistent with the signed parent
  declaration before mutating tree state.
- Make the tree ancestry acceptance unit test deterministic.
  `test_tree_announce_validate_semantics_accepts_valid_non_root`
  generated a random signing identity while pinning the fixed root
  to `node_addr[0] = 0x01`; about 2 in 256 random identities were
  numerically smaller than the claimed root, triggering
  `AncestryRootNotMinimum`. The test now regenerates the identity
  until its `node_addr` is strictly larger than both the fixed
  parent and root.

## [0.2.0] - 2026-03-22

### Added

#### Operator Tooling

- `fipsctl connect` and `disconnect` commands for runtime peer
  management via control socket, with hostname resolution from
  `/etc/fips/hosts`

#### IPv6 Adapter

- Pre-seed identity cache from configured peer npubs at startup, so TUN packets can be dispatched immediately without waiting for handshake completion ([@v0l](https://github.com/v0l))

#### Mesh Peer Transports

- New Tor transport with SOCKS5 and directory-mode onion service for anonymous inbound and outbound peering
- DNS hostname support in peer addresses for UDP and TCP transports
- Non-blocking transport connect for connection-oriented transports (TCP, Tor)

#### Packaging and Deployment

- Reproducible build infrastructure: Rust toolchain pinning via
  `rust-toolchain.toml`, `SOURCE_DATE_EPOCH` in CI and packaging
  scripts, deterministic archive timestamps
- Top-level packaging Makefile for unified build across formats
- Kubernetes sidecar deployment example with Nostr relay demo
- Nostr release publishing in OpenWrt package workflow
- SHA-256 hash output in CI build and OpenWrt workflows

#### Testing and CI

- Maelstrom chaos scenario with dynamic topology mutation and
  ephemeral node identities via connect/disconnect commands
- Consolidated Docker test harness infrastructure

### Changed

- Discovery protocol: replace flooding with bloom-filter-guided tree
  routing. Includes originator retry (T=0/T=5s/T=10s), exponential
  backoff after timeouts and bloom misses, and transit-side per-target
  rate limiting. Removed 257-byte visited bloom filter from LookupRequest wire format. *This is a breaking change; nodes running versions prior to this release will not be compatible.*

### Fixed

- DNS responder returned NXDOMAIN for A queries on valid `.fips` names,
  causing resolvers to give up without trying AAAA. Now returns NOERROR
  with empty answers for non-AAAA queries on resolvable names.
  (#9, reported by [@alopatindev](https://github.com/alopatindev))
- Stale end-to-end session left in session table after peer removal blocked session re-establishment on reconnect — `remove_active_peer` now cleans up `self.sessions` and `self.pending_tun_packets`. (#5, [@v0l](https://github.com/v0l))
- `schedule_reconnect` reset exponential backoff to zero on each link-dead
  cycle instead of preserving accumulated retry count.
  (#5, [@v0l](https://github.com/v0l))
- FMP/FSP rekey dual-initiation race on high-latency links (Tor): both
  sides' timers fired simultaneously, both msg1s crossed in flight, each
  side's responder path destroyed the initiator state. Fixed with
  deterministic tie-breaker (smaller NodeAddr wins as initiator).
- Parent selection SRTT gate bypass: `evaluate_parent` used default cost
  1.0 for peers filtered out by `has_srtt()`, defeating the MMP eligibility
  gate. Now skips unmeasured candidates when any peer has cost data.
- FSP rekey cutover race: initiator cut over before responder received msg3,
  causing AEAD failures. Fixed by deferring initiator cutover by 2 seconds.
- MMP metric discontinuity after rekey: receiver state carried stale
  counters across rekey, inflating reorder counts and jitter. Fixed via
  `reset_for_rekey()`.
- Auto-connect peers exhausted `max_retries` on initial connection failures
  and were permanently abandoned. Now retry indefinitely with exponential
  backoff capped at 300 seconds.
- Control socket permissions: non-root users couldn't connect. Daemon now
  chowns socket and directory to `root:fips` group at bind time.
- Post-rekey jitter spikes: old-session frames arriving via the drain window
  produced 2,000–7,000ms jitter spikes that corrupted the EWMA estimator.
  Added a 15-second grace period after rekey cutover that suppresses jitter
  updates until drain-window frames have flushed. (#10)
- ICMPv6 Packet Too Big source was set to the local FIPS address, which
  Linux ignores (loopback PTB check). Now uses the original packet's
  destination so the kernel honors the PMTU update.
  (#16, [@v0l](https://github.com/v0l))
- Reverse delivery ratio used lifetime cumulative counters instead of
  per-interval deltas, making ETX unresponsive to recent loss. (#14)
- MMP delta guards used `prev_rr > 0` to detect first report, conflating
  it with a legitimate zero counter. Replaced with `has_prev_rr`. (#14)

## [0.1.0] - 2026-03-12

### Added (Initial Release)

#### Session Layer (FSP)

- End-to-end encrypted datagram service between mesh nodes addressed by Nostr npub
- Noise XK sessions with mutual authentication, replay protection, and forward secrecy
- Automatic session rekeying with configurable time/message thresholds and drain window for in-flight packets
- Port multiplexing for multiple services over a single session
- Session-layer metrics: sender/receiver reports with RTT, jitter, delivery ratio, and burst loss tracking
- Passive RTT measurement via spin bit

#### IPv6 Adapter

- IPv6 adapter interface allowing tunneling TCP/IPv6 through FIPS mesh
  for traditional IP applications (TUN interface)
- DNS resolver allowing IP applications to reach nodes by npub.fips name
- Host-to-npub static mappings: resolve `hostname.fips` via host map
  populated from peer config aliases and `/etc/fips/hosts` file

#### Mesh Layer (FMP)

- Self-organized core mesh routing protocol with adaptive least cost forwarding
- Noise IK hop-by-hop link encryption with mutual authentication and replay protection between peer nodes
- Distributed spanning tree construction with cost-based parent selection and adaptive reconfiguration
- Destination route discovery via bloom filter-based directed search protocol
- Path MTU discovery with per-link MTU tracking and MtuExceeded error signaling
- Link-layer MMP: SRTT, jitter, one-way delay trends, packet loss, and ETX metrics
- Link-layer heartbeat with configurable liveness timeout for dead peer detection
- Epoch-based peer restart detection
- Automatic link rekeying with K-bit epoch coordination and drain window
- Static peer auto-reconnect with exponential backoff
- Multi-address peers with transport priority-based failover
- Msg1 rate limiting for handshake DoS protection

#### Mesh Peer Transports

- UDP overlay transport with inbound and static outbound peer configuration
- TCP overlay transport with listening port and static outbound peer support
- Ethernet/WiFi transport (MAC address based, no IP stack) with optional automatic peer discovery and auto-connect

#### Operator Tooling

- Ephemeral or persistent node identity with key file management
- Unix domain control socket for runtime observability
- `fipsctl` CLI tool for control socket interaction and node management
- Comprehensive node and transport statistics via control socket
- `fipstop` TUI monitoring tool with real-time session, peer, and transport configuration and metrics display

#### Packaging and Deployment

- Debian/Ubuntu `.deb` packaging via cargo-deb
- Systemd service packaging with tarball installer
- OpenWRT package with opkg feed and init script
- Docker sidecar deployment for containerized services
- Build version metadata: git commit hash, dirty flag, and target triple
  embedded in all binaries via `--version`

#### Testing and CI

- Comprehensive unit and integration tests covering all protocol layers and transports
- Docker test harness with static and stochastic topologies
- Chaos testing with simulated severe network conditions: latency, packet loss, reordering, and peer churn
- CI with GitHub Actions: x86_64 and aarch64, integration test matrix, nextest JUnit reporting
- Local CI runner script (`testing/ci-local.sh`)

#### Project

- Design documentation suite covering all protocol layers
- CHANGELOG.md following Keep a Changelog format
- Repository mirrored to [ngit](https://gitworkshop.dev/npub1y0gja7r4re0wyelmvdqa03qmjs62rwvcd8szzt4nf4t2hd43969qj000ly/relay.ngit.dev/fips)

<!-- markdownlint-configure-file { "MD024": { "siblings_only": true } } -->
