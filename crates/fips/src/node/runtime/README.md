# crates/fips/src/node/runtime

The plumbing a node runs on, held apart from its protocol state. The module is
`node::runtime`, private to `../mod.rs`, whose `Node` holds one `Runtime` in
its `runtime` field. The start in `../lifecycle/` fills it, and the receive
loop in `../dataplane/rx_loop.rs` takes its receivers. A stop takes the Nostr
engine, the mDNS handle and the transports out, drops the ends of the packet
channel still held here, detaches the IPv6 adapter, takes the watched UDP
sockets to wait on them, ends the network detector's task and drops its
receiver if the loop has not taken it. It leaves what is held here of the exit,
adapter-exit and presence channels, which the next start replaces, and the
detector's trigger, the armed seams, the peer access list and the last
published snapshots, which last as long as the node. The crypto workers run on
through a stop: a pool lasts until the next start puts another in its place, or
drops it because decrypt workers are turned off, or the node goes.

## Files

- `mod.rs`: `Runtime`, the struct of the parts, with two things beside them
  that have types of their own elsewhere: the shared queue of the counters of
  frames that never left the node (`../unsent.rs`), and the peer access list
  (`../acl.rs`), which the tick reloads and `Node::authorize_peer` asks.
- `adapter.rs`: `Adapter`, what the node holds of the IPv6 adapter: the handles
  of its TUN device and DNS responder (`../../ipv6tun/lifecycle.rs`), made with
  the node; the node's end of the link to it and the two receivers of what it
  sends, from the attach until the loop takes them or a stop drops them; and
  what the node last published of its payload limit. `tell` sends the adapter
  what an owner of the node returned for it. `fit` and `reclamp` judge a
  datagram by a path's limit: what it is sent as, and a held TCP SYN's segment
  size. The attach, the detach
  and the order inside each are in `../handlers/host_link.rs`.
- `adopted.rs`: `Adopted`, a field of `Transports`: which transports were
  adopted from a NAT traversal, the peer and address each was adopted for, and
  since when nothing has been on it. From the peer and address it judges what a
  datagram of an unknown version is evidence of (`MismatchEvidence`): it counts
  against the peer only from the traversed address and before any link to that
  peer. The Nostr poll notes such a link, and only while the engine runs. The
  tick (`../handlers/timeout.rs`) drops a transport that has had nothing on it
  for the link-dead timeout. A stop leaves the record as it is.
- `features.rs`: `Features`, the handles of the Nostr and mDNS rendezvous: the
  Nostr driver (`../../nostr/driver.rs`), made with the node, and the mDNS
  engine (`../../mdns/`), from the start that brings it up to the stop that
  takes it. It is a container and nothing more. The start and stop of both, and
  the task that reports when one ends on its own, are in `../lifecycle/mod.rs`.
- `inlets.rs`: `Inlets`, the ends the node holds of channels its receive loop
  reads: the packets of every transport, the supervised children's exits, the
  interface presence of its transports, the IPv6 adapter's exits and the
  network detector's changes. A start opens the first three and is handed the
  receivers of the others; the loop takes all five at once (`take`), or none
  where there is no packet channel. It keeps the sender of each channel it
  opens, so the channel stays open after the loop has taken the receiver. A
  transport's receive loop therefore has no reason of its own to end while the
  node runs, and one that does is reported as a fault.
- `pools.rs`: `Pools`, the encrypt and decrypt worker pools and the receivers
  of what their workers send back: the frames a decrypt worker opened or could
  not, and the sends an encrypt worker found unreachable. The decrypt channel
  is made with the node, and again by the first start after a receive loop has
  taken its receiver. The reports channel is made with each spawned encrypt
  pool, whose workers hold its only senders. A test can stage a pool for the
  next start to install. The threads are `../encrypt_worker.rs` and
  `../decrypt_worker.rs`; `../lifecycle/workers.rs` judges how many started
  and how many are left, and logs it. The pools exist on Unix only.
- `published.rs`: `Published`, the snapshots the tick publishes for readers off
  the receive loop: statistics, routing, entities (peers, sessions, links,
  handshakes and transports) and the native API's flows. `../mod.rs` builds each
  and stores it whole. The control socket's read handle holds a clone of every
  cell, and the network detector one of the entities'. The snapshot types are
  `../../control/snapshot.rs`.
- `seams.rs`: `Seams`, what an embedder or a test arms on the node before its
  start: the sender of each UDP listen socket's descriptor (Unix), the slot of
  the BLE radio the embedder supplies (Android, and test builds), and the tick
  period a test sets. A test build also keeps the list of the sessions that ended
  there. What each promises an embedder is on the `Node` methods that arm it. In a
  build with neither seam the struct is empty.
- `transports.rs`: `Transports`, the node's transports by id, with four things
  kept beside them: the allocator of the ids; the record of adopted transports
  (`adopted.rs`); the last sample of each one's kernel drops, which the tick
  takes and forwarding reads to mark congestion; and a watch on each UDP socket
  that can hold a listen port past its transport's stop. A stop takes the
  transports out one by one and then waits on the watched sockets, so the next
  start of the same node can bind the same port. `finished` names the
  transports whose listening task has ended by itself, which
  `../lifecycle/mod.rs` reports on each tick. Taking a transport out leaves
  both its drop sample and the record of its adoption. The cleanup of an
  adopted transport drops the record, then the sample, then the transport; a
  failed adoption drops the record first, the transport after every path on it,
  and leaves the sample. `../tests/bootstrap.rs` checks what a stop and a failed
  adoption leave, and when a link is noted. `../dataplane/connected_udp.rs`
  waits, and `../dataplane/forwarding.rs` counts and logs a drop first seen.
- `watch.rs`: `Watch`, the network change detector's task and the trigger an
  embedder wakes it with (`Node::netmon_trigger`). The detector itself is
  `../netmon/`.
- `tests/`: unit tests of the parts, one file per source file. It has its own
  README.

## Rules for this level

- `Runtime`'s own fields are visible inside `node`, so one method can borrow a
  part while it changes another. A part's fields are private to its file, and
  the rest of the node uses its methods.
- The parts log nothing; the access list, which is not one of them, logs from
  `../acl.rs`. The daemon prints a log line's module and the
  documentation names some of them, so a line about a start or a stop stays in
  the module that makes it.
- Every frame sent or received reads its worker pool, and a received one the
  sender its worker answers on. Those accessors take `&self` and return a
  reference: the one clone a frame needs is made where it is dispatched. The
  same holds for the lookup of a transport, which every frame makes.
- The payload limit is published for every datagram from the host, so
  `Adapter::publish` reads it first and writes only when it moved.
- A node dropped without a stop drops the parts in the order `Runtime` declares
  them, so the transports are dropped after the node lets go of the channel of
  the UDP seam and those of the adapter. A listen socket its receive task still
  holds is released later, when the async runtime drops that task, so whoever
  waits for one of these channels to close can rely on neither order. A part
  that is moved or added keeps the seams first, then the rendezvous, then the
  workers and the adapter, and the transports between those and the channels.
- What a loop takes (`take` of `Inlets`, `Adapter` and `Pools`) stands in an
  idle channel for a receiver that is not there, and hands out that channel's
  sender with it. The loop holds each such sender, under a name of its own, for
  as long as it runs: an arm that acts on whatever `recv` returns is ready in
  every round once its channel is closed, and starves the arms after it.
  `../tests/order.rs` checks that the loop of a node never started still
  reaches its tick.
- The parts decide no order. When a channel is opened, taken or dropped is
  written where the start, the stop and the loop are. A step a part carries out
  has its mark inside the part.
- Tests check only some of that order. `../tests/order.rs` checks that both
  ends of the packet channel are gone before the IPv6 adapter is detached, and
  at which step of a stop the detector is aborted; `../tests/udp_iface.rs`
  checks that the presence channel is open before the transports are made;
  `../tests/unit.rs` checks that the adapter's exit channel is open before its
  DNS responder starts; and `../tests/app_tun.rs` checks that a node dropped
  without a stop drops the workers' channel, then the adapter, then the
  transports, then the packet channel. No test checks that a stop keeps the
  packet channel until the transports have stopped, that the exit channel is
  open before the task that reports the discovery children's exits is spawned,
  that the detector is aborted before its receiver is dropped, or that a node
  dropped without a stop drops the seams and the rendezvous before the rest.
  Nor does one check the order in which the cleanup of an adopted transport
  drops what is kept of it, while `../tests/order.rs` checks that of a failed
  adoption. Nor does one check that `Node::rebase_aliases` replaces the host
  map's aliases, then the access list's, then the adapter's, or that the
  adapter takes back what an exited child had published before the node's
  health is published again.
- A test reaches a part's state through a `#[cfg(test)]` method on it, never
  through a field made visible for the test.
- A new field, here or in a part, takes a line in
  `../settle/tests/census.rs` in the same change.
- New tests go in `tests/`; one that opens a socket goes in `../tests/`.
