# One peer, several paths: switchover without a second handshake

> **Status.** This describes the node's multipath as it is built: the
> switchover feature of the FIPS multipath version 1 draft. It is on by
> default, and `node.path.enabled: false` turns it off. Aggregation, the
> draft's second feature, is not implemented.
>
> **Conformance.** The node follows the draft's **switchover** level:
> Sections 4, 5, 7 and 8 and Appendix A, with every `PathAck` field filled
> as Section 6.5 requires. That draft is written for FMP version 0 and its
> IK handshake. This node runs FMP version 1 and the XX handshake, the
> subject of the version 2 draft, and it differs from both in two ways:
>
> - It learns capability by probing, as the version 1 draft does. The
>   version 2 draft replaces probing with a feature bit, which the node
>   neither sets nor reads.
> - It takes a msg1 as the established link's only from a pair the link has
>   been active on, where both drafts also take any Live or acked path. The
>   same pairs make a handshake a candidate rekey, whose msg3 it takes on
>   any path of the bundle (see [Rekey across a switch](#rekey-across-a-switch)).
>
> It also departs from the version 1 draft in one rule. The path that
> carried the link when it went silent is probed every second for 30
> seconds before its gaps double (Liveness, below), where Section 5.6 has
> every path that has stopped answering double its gaps from one second up
> to 30 seconds. Holding a probe's verdict while the peer's session
> datagrams still arrive on its path conforms as written, since the draft
> leaves the probe timeout to the node. Taking a path's MTU from a smaller
> size the path has proven it carries (Proving a path, below) is not yet
> described in the draft's Section 5.11, and whether FRC-1201's path-MTU
> rules (Section 3.6) admit it is still open.
>
> The draft is the reference for what a peer can observe. This document
> explains why the design is what it is and records the choices the draft
> leaves to a node. The constants the draft marks "value proposed" are not
> calibrated, here or there.

**Component:** `crates/fips-core/src/proto/path` (the machine of one link's paths, its
wire format and its rules, with no I/O), `crates/fips/src/node/handlers/path.rs` and
its neighbours (the shell that feeds the machine and carries out what it
decides), `crates/fips/src/config` (`node.path.*` and each transport's `role` and
`kind`).

**Goal:** an FMP peer that can be reached over more than one transport
keeps one Noise session, and moves its traffic between paths on failure or
degradation, with no handshake and with loss bounded to what was in flight
on the path that went. This is not aggregation: one direction of a link's
traffic is on one path at a time. The two directions need not be on the
same path.

**The motivating setup:** two nodes joined by a direct Ethernet cable and a
shared Wi-Fi network, as raw Ethernet on `wlan0` or as UDP over the access
point's IP network. The cable should carry traffic while it works. When it
is unplugged, traffic should be on Wi-Fi within about a second, and stay
there until the cable has come back and proved itself.

## The model

A **bundle** carries one link. Everything FMP defines per link stays per
link: the key epochs, the Noise session and its keys, the two session
indices, the counter space of each direction, the anti-replay window, and
rekey. A frame carries the same receiver index on every path, and the
sender's counter is one sequence across all paths.

A **path** is a local transport and a remote address. Identity is that
pair, not the transport, so a peer with one socket and a node with two
interfaces still give each side two distinct paths. A link holds at most
eight paths, at most four on one transport, and at most one on one BLE
binding. Each node keeps its own `path_id` for each path, a random non-zero
number stable for the path's life, and learns the peer's.

Two facts follow from demultiplexing by receiver index alone. A frame of
the link is accepted on any path, whichever the receiver is sending on, so
each end chooses its active path alone and a link may be asymmetric. And
the arrival transport and source address say which path a frame came on,
which is how per-path counters are kept without a field on the wire.

The machine is sans-I/O. `Bundle` takes one input at an instant (a path
message, a tick, a report, a carrier edge, an operator's pin) and returns
the outputs for the shell to execute. It reads no clock and allocates
nothing, so every rule below is tested in `fips-core` on a stepped clock.

## Learning that a peer is capable

The FMP negotiation payload has no feature bit assigned to multipath, so a
node learns that a peer implements multipath from its answer to a probe.

A node sends capability probes only while it holds a candidate for the peer
that its path policy allows, so a link with nowhere else to go sends none.
They go on the link's original path, at the smallest size, 27 bytes. The
first round is at most three probes spread over 30 seconds. After that the
gap starts at 30 seconds and doubles to a cap of 10 minutes, which comes to
twelve probes in a link's first hour and six in each hour after.

A node without multipath authenticates such a frame, counts it for
liveness as any frame of the link, and discards the message. So it sees a
few small messages it already ignores, and the pair behaves as two nodes
without multipath: one path, the link-dead timeout, and a new handshake
after a failure. A node with multipath disabled does the same, and sends no path
message at all.

Any authenticated path message marks the peer capable. Until then nothing
but capability probes is sent, and every connection is kept, as FMP
does.

## Where paths come from

A **candidate** is an address a node might probe. It comes from the
configuration, the peer's Nostr advert, local discovery, an address the
peer was heard from, an operator's `connect`, or a dial to the peer that
timed out after the peer came up on another link. A candidate proves nothing
and changes no existing path. An address learned from an unauthenticated
source, such as an mDNS advert, stays a candidate until a probe
exchange proves it.

**A handshake never adds a path.** A dial to, or a msg1 from, a peer the
node already holds is resolved by FMP as it would be without multipath.
When that resolution moves the link to another session, the bundle starts
again at the pair FMP chose: the peer is no longer known to be capable
and the other paths go. A handshake that would establish a new link stays
bound to its transport, so a response on another transport is discarded
before any state changes. A rekey's msg2 is not bound that way.

A node does not dial a capable peer whose link is live: it adds paths by
probing. A peer not known to be capable is dialled as it would be without
multipath.

An Ethernet or BLE beacon carries no key, so it names nobody and offers no
candidate. At a pair a capable peer holds as a proven path it is taken as
that peer's. At a pair held as a Probing path it brings that path's next
probe forward, once while the path is Probing. Neither is dialled while the
link is live. Any other beacon is dialled where the transport auto-connects,
since only the handshake can say who sent it, even if a capable peer did.

A known defect: after a crossed handshake moves a link, the pair it left has
no entry in the link index. For a peer not known to be capable, which is
every peer with multipath off, each further beacon at that pair is then
dialled, and each dial settles as a crossing that moves the session.

## Proving a path

The prober sends a `PathProbe` on the candidate's transport to its address,
as an established frame of the link. The receiver authenticates it, checks
the anti-replay window, finds or creates the path it concerns, and answers
with a `PathAck` on the arrival transport to the address the probe came
from. The prober matches the answer on (`echo_path_id`, `probe_id`), on any
transport, and only a match teaches it the peer's `path_id`, samples a
round trip and makes the path Live.

A path created by a received probe stays Probing and carries nothing but
path messages until the receiver's own probe on it has been answered. The
proof is two-way on purpose: a probe an attacker redirects can create a
Probing entry at most, and that never carries data. Once a link has two
paths, a path's address moves only on its own authenticated probe or
matching ack, from a pair no other path holds.

Probes on a Probing or Dead path start padded to the link MTU, so a path
that carries small frames and drops large ones does not prove itself at
that size. Padding is a local choice. A padded probe that goes unanswered
is followed by a short ladder of sizes, three quarters and half of the
padded size and then the smallest, and the first size answered is the size
the path is proven to carry. Since each end's link MTU is its own, a path
to a peer with a smaller MTU, or across a hop narrower than both, still
proves itself, at the size it carries; one that carries only the smallest
size proves no size. On a connectionless transport a Live path proven
below its link MTU searches upward with padded probes whose loss counts
neither as a miss nor in its ETX. An ack is padded to the smaller of the
probe and the answerer's own link MTU.

On a connectionless transport the node takes the smaller of a path's link
MTU and the size the path is proven to carry in three places: the peer's
path MTU entry, which the TUN reader and the TCP clamp read, seeded at
link setup, at a switch and whenever the active path's proven size
changes, up or down; the MTU folded into session datagrams and lookup
responses sent through the peer; and whether the path carries a
`FilterAnnounce`. The top of the ladder and of the search stays the link
MTU. A path on a connection-oriented transport is judged by its link MTU
alone, since no search runs there to undo a step down the ladder that a
lost probe caused, so a smaller size proven on a stream may say only that
one probe was lost.

On a connection-oriented transport the node opens a connection to a
candidate before probing it. When a path goes, the node closes that
connection, except one the peer still sends frames of the link on.

## Liveness

Each node watches each path with its own probes. The peer's probes are
answered but do not decide this node's view.

- **Probing:** not proven, or back after Dead. Probed from 200 ms, doubling
  to the heartbeat interval, at most eight times.
- **Live:** answering. Probed every 200 ms if it is the path either end
  has selected, whether or not it is carrying data, and every second
  otherwise.
- **Suspect:** three probes in a row unanswered. Probed at the same cadence.
- **Dead:** ten more unanswered, or given up. An acked path is probed from
  one second, doubling to 30 seconds. The path that carried the link when
  it went silent is probed every second until 30 seconds after it went
  silent, and doubles from there, so after a silent outage, one that
  neither end sees as a carrier change, it is found again within about a
  second of the outage's end. On a connection-oriented transport those
  probes go at the size the path proved, so none closes the connection.
  A path never acked is not probed.

On a connection-oriented transport a path also needs its connection. When a
send finds it gone, a Live path becomes Suspect at once, and the node opens
another if its configuration, an advert, local discovery or the operator
gives the address as one the peer may be dialled at. An address the node
only heard the peer from is the source port of a connection the peer
opened, where nothing listens, so there the node waits: the peer opens the
new connection, and its probe over it moves the path to the new port. The
first reconnection is made at once. A connection that opened less than 30
seconds before it dropped is not replaced until a gap after it opened, one
second at first and doubling to 30 seconds, whether or not a probe was
answered on it. A connection that fails to open counts as an unanswered
probe, and once the path is Dead another is asked for in place of each probe
of the Dead cadence. A connection that broke without a close or reset is
found only when the operating system gives it up; until then the path's
probes go unanswered. Bluetooth differs in one thing: a send that finds no
connection starts one itself, whatever the address.

A probe goes unanswered at the largest of 400 ms, three times the latest
round trip, and three times the largest round trip in the path's window,
that last term capped at 3 s. A probe whose time passes after the peer's
session datagrams have arrived on the path since it went is judged only 3 s
after it went: under load the probes wait behind the data in the send queue,
and the peer's traffic still arriving shows the path carries it. The peer's
probes, heartbeats and reports do not count, so on an idle link a failure in
this node's own direction is still found in about a second; under load it
takes up to the cap, or three times the latest round trip where that is
longer. A late answer gives a round-trip sample and nothing else: it does
not revive a path or end a backoff. A path keeps its last 32 timed-out
probes for this, and gives up one sent more than 10 seconds before its
answer, so a path whose round trip is several times the 400 ms floor
still learns it, while a late answer cannot raise the probe timeout
above 30 seconds. The standby interval is fixed; it does not stretch
with a path's round trip. A link whose one path is Live is not probed,
because the FMP heartbeat already covers it and there is nowhere to move
to.

A transport that queues frames for a writer task, as BLE, TCP, Tor and Nym
do, keeps path messages in a queue of their own beside each connection's
data queue, and its writer sends them first. A data queue full of the
node's own traffic therefore neither refuses a probe nor holds it behind
the data, so a loaded path is not read as failing for that reason alone.
The path queue is bounded, holding eight messages, the probes a path keeps
outstanding. A connection that has stopped draining still refuses its
probes, they go unanswered, and the path fails as any other would. A
refused probe counts as unanswered, as before. The node marks a frame as a
path message where it builds one; the transport sees only ciphertext.
Transports that send at once, with no queue of their own, are unaffected.

The other inputs are faster than timeouts where the node has them. On
Ethernet, the one transport that reports carrier, the node reads it for the
links of more than one path that use the transport. A loss makes each Live
path on that transport Suspect and tells the peer with a `PathClose` on
another path, and a return brings Dead paths back to Probing. An
unreachable error on a send, or one saying the path's connection has gone,
makes a Live path Suspect. A link of one path ignores all of these and is
left to the heartbeat. A carrier reading is kept per link and transport,
because the rule it serves is about a link: a link that gains its second
path after another link saw the loss still sees it.

A return also releases the pairs held back on the transport, and for those
the node reads carrier whatever the link's paths are, as long as the peer
is capable and the transport has its socket. So a cable out for longer than
a Dead path is kept is tried again when it returns, though the link has had
one path since. An interface that went away releases them too, once it is
back and its socket is bound. Carrier is read on this node's own interface:
a cable pulled beyond a switch changes nothing here. A first reading of
carrier is not a return, so a pair held back where no reading of the loss
was taken stays held until its source reports it again.

Authentication failures are counted per path, on the original path or an
acked one only, and an authentic frame on that path clears the count. Twenty
in a row make that path Dead if another path is Live or acked Suspect, and
otherwise log one warning and change nothing, so a stranger cannot take a
link's last path. A frame from any other pair counts against nothing, since
index-only demux means anyone who has seen an index can send one.

A Dead path that is not active is discarded after 600 seconds if it was
never acked or a path is Live. Its pair is then held back until the
transport's interface or carrier returns, a source reports the pair afresh,
or local discovery finds the peer afresh on the transport. A report is
fresh only from a source that did not list the pair, so the node takes note
when a source stops listing one:

- A beacon not heard for two minutes, or an address gone from the
  configuration or the peer's Nostr advert, is no longer listed.
- An mDNS address is no longer listed once its advert is withdrawn, expires
  or leaves it out. mDNS adverts are not authenticated, so one that comes
  back is offered again at most once a minute.
- An address the peer is heard from is no longer listed after two minutes
  of silence. That silence never comes while the peer keeps sending, so
  when the link's path there ends or moves to another address, the peer's
  next frame from the old one offers it again, at most once every five
  seconds. A peer that moves away and back therefore gets a path at its
  first address again.

The link itself dies only when nothing
authenticated has arrived on any path for the link-dead timeout, or when
neither the original path nor an acked path remains.

## The active path

A node sends every link message on its active path, except path messages
and, as below, rekey messages. It may change that path at any time with no
handshake and no notice. The `ACTIVE` flag in its path messages tells the
peer which path it is on, and the peer then probes that path at the active
cadence.

**Failure is immediate.** When the active path becomes Suspect or Dead, or
is discarded, the node moves to a Live path if it has one, with no dwell.
If none is Live, it uses an acked Suspect path and probes it, and probes at
once every acked Dead path and acked Probing path, so a link that has lost
its good path finds whichever answers first. With nothing better the
Suspect or Dead active path stays active and the node keeps sending on it,
which is why a link does not go silent while a peer can still hear it.

**Choosing among Live paths** is local policy, and no peer can observe how
it is done. This node ranks them in order:

1. An operator's pin comes first: while a Live, acked path it names is
   held, only the paths it names are ranked.
2. Then the tier of the transport's `role`. A `backup` path ranks below a
   `normal` or `preferred` one, and a path held on a transport since set to
   `never` ranks below them all.
3. Within the top tier present, a path that carries a `FilterAnnounce`,
   by its link MTU or, on a connectionless transport, the smaller size it
   is proven to carry, is taken over one that does not, whatever their
   scores.
4. Among those, a `preferred` path is taken over a better-scoring one while
   its score is within the switch margin of the best.
5. Then, among the scored paths within the switch margin of the best score,
   preferred ones only when step 4 took one, a path on a faster known
   medium: a cable before a wireless network, and a wireless network before
   BLE. A move to a faster medium waits for the dwell like any other
   discretionary move. A path whose medium the node does not know is
   ranked by step 6 alone.
6. Otherwise the best score, where a path is scored only once it has
   `node.path.min_samples` round trips. A move on score away from the
   active path is held while the active path is the faster of the two at
   its best over the last 60 seconds, unless the other path also beats the
   score the active path had at that best. A return to the path a failure
   moved the link off needs no margin: once it is Live again, a better
   score is enough.

A path's score is the quality index the spanning tree costs a link by: ETX
times one plus the least round trip over 100 ms, lower being better. A
discretionary move needs another path to beat the active one by the margin
(1.3) for the dwell (2 seconds), so two similar paths do not swap. Whole
millisecond round trips on a LAN put a cable and Wi-Fi inside that margin,
so round trip alone leaves the link on whichever path the handshake race
gave it, and the medium decides between them instead.

**The medium of a path** is that of its local transport, as the node reads
it. An interface-bound transport reads its interface's medium when it binds
the interface, at start and again after the interface changes, never on the
send path. On Linux an interface with a `wireless` directory, a `phy80211`
link or `DEVTYPE=wlan` under `/sys/class/net/<interface>` is wireless, and
an Ethernet-framed interface backed by hardware that names no device type
is wired. On macOS the node reads the interface's media type
(`SIOCGIFMEDIA`), 802.11 or Ethernet. Read on one Mac (macOS 14, arm64) by
a test program making the same request, Wi-Fi reports 802.11 and a USB
Ethernet adapter reports Ethernet; the node's own read has not been run on
a Mac. A bridge, a VLAN, a veth, a tunnel or anything else these facts do
not settle is unknown, since what lies under it may be a radio. A BLE
binding is BLE. UDP and TCP paths are unknown: where a cable and Wi-Fi
share a subnet, as on most home LANs, the paths to a peer's two addresses
leave by the same interface, so a route lookup could not tell them apart.
For them, and for any transport that does not report a medium,
`role: preferred` remains the way to put one path ahead of another within
the margin.

**Load on the active path does not move the link.** The least round trip
in a score is taken over the last 32 samples, about 6.4 seconds on the
active path, so a queue that the link's own traffic builds lifts the active
path's score within seconds while an idle standby keeps its own. Moving on
that alone hands the link to a path that is slower at its best; the traffic
follows it, the standby's score rises, the old path's falls, and the link
moves back, reordering the frames in flight each time. So each path also
keeps its least round trip over a longer horizon (60 seconds), and a move
on score away from the active path waits while the active path is the
faster of the two over that horizon, unless the other path also beats the
active path's score at its best. A load that lasts the whole horizon can
still move the link, once per horizon. A move on score to a path that is
faster at its best is not held, so the return to the fast path after an
outage under load keeps its timing, except a move off a path on a faster
known medium that is within the margin of the other at their best, a
loaded cable beside Wi-Fi: the cable's medium would take the link back one
dwell later, so that move waits out the horizon too. A move to a faster
known medium waits the same way while the path it would take scores
outside the margin of the active path's score over the horizon. A
horizon at least as long as the round-trip window, as at the draft's
values, holds every sample the window does, so that score is never above
the one over the window. Idle on a steady round trip the two are equal,
and a cable within the margin of Wi-Fi takes the link after the dwell. On
a Wi-Fi path whose round trip jitters they differ even idle: the least
round trip over the horizon is the lower, so a cable within the margin of
Wi-Fi's score over the window still waits while it is outside the margin
of Wi-Fi's score over the horizon, which can last as long as the jitter
does. Load on Wi-Fi that is faster at its best than a cable outside the
margin of it would rank the cable first within seconds, and the Wi-Fi
would take the link back once the load followed. Failure, the pin, the
tier, the `FilterAnnounce` size and `role: preferred` move the link as
before. The cost is that a path whose base round trip really rises, after
a route change for example, keeps the link for up to the horizon unless it
fails.

**The return after a failure needs no margin.** When the active path fails
and the link moves to a slower one, the traffic follows it, but the slower
path's score still comes from the round trips it measured idle until its
own loaded ones fill its window, about 6.4 seconds. Held to the margin, the
return to the recovered path waited out that window, over 7 seconds after a
2 second outage under load. So once the path the failure left is Live
again, the link returns to it as soon as it scores better than the path
taken, by any amount, for the dwell. Only that path is exempt, and only
until the link changes path again; any other move still needs the margin.

## The link's cost and the tree

Selection does not consult the spanning tree, and the tree does not follow
a path: it sees one link cost per peer. That cost is the quality index of
the link's own measurements, and for a link of one path it is exactly that.
When the active path changes, the measurements are about to shift to a
different medium, so the node holds the cost at its value from before the
change until the switch dwell has passed and two receiver reports have
arrived since. Without the hold one switch could reparent the tree. The
hold is this node's choice: the draft leaves a bundle's link cost to the
node.

MMP stays per link. One-way delay and jitter are sampled only from
frames on the peer's active path, the path of its latest link message that
is neither a session datagram nor a path message, since a mix of two paths'
samples describes neither. Per-path quality comes from the probes instead:
each path has its own least round trip and its own ETX, where only a Live
path's timeouts count as losses.

## Rekey across a switch

Rekey is unchanged, but its messages go where the link is now. The
initiator sends each rekey message, each resend included, on its active
path as it stands when that message goes, so a msg1 is not pinned to the
transport it first went out on. The responder treats a msg1 as arriving on
the established link when it comes from the active path, or from a pair the
link has been active on and still holds. From any other path, an acked
standby included, it is taken as any other msg1: it draws on the stranger
rate limit, and a transport that does not accept connections refuses it.

A rekey's msg2 is matched by its receiver index and not by the pair, so a
change of active path between msg1 and msg2 does not abandon the rekey at
the initiator. The initiator then sends its msg3 on the new active path,
on another transport than the msg1's. The responder classifies the
handshake when its msg1 arrives, as the version 2 draft's Section 5.7
does: a msg1 from the established link is a candidate rekey of that link,
and the leg records the peer. A candidate rekey's msg3 is taken on the
msg1's transport or from any pair the peer's bundle holds as a path, and
the identity check at msg3 still decides whether it is a rekey of that
link. Every other handshake stays bound to its msg1's transport: its msg3
from anywhere else is dropped and its leg kept.

## One replay window, several paths

All paths of a link share the epoch's anti-replay window of 8192 counters.
That is a real limit. A frame on a slow path falls behind the window once
the fast path has carried 8192 frames past it, which at 1 Gbit/s of
full-size frames is about 90 ms of path skew. A standby is the slow path by
construction: under bulk load its probes can be refused as replays, it goes
Suspect, and it recovers once the load falls.

The width is set by the receiver's own queues. A link whose paths end on
different sockets of the receiver is reordered by them: under load the busy
socket's kernel queue fills to its buffer, and a probe arriving on an idle
socket is read ahead of all of it. A default UDP receive buffer holds about
4400 of the smallest frames on Linux, and the sender's encrypt queue for
another destination can add up to 1024 between the two, so the window is
wide enough for both. A node configured with a larger `recv_buf_size` can
queue more than the window covers, and then a probe on an idle path can
cause the loaded path's own queued frames to be refused.

The node handles this at two points. A link whose only remaining path is
such a starved standby switches to an acked Suspect path and probes it
rather than reaping the peer. And the receiver does not add skew of its own:
the receive loop gives the runtime thread back once per round of its
select, so a socket reader waiting behind a busy receive path falls behind
by about one channel's worth of frames and not by a whole scheduler budget.
Refused replays are counted per peer, on either receive path, in `show_peers`
as `replay_suppressed` since the last session reset and
`replay_suppressed_total` for the peer's life.

The yield frees spawned tasks, not the later arms of the receive loop's
biased select: while an early arm stays ready, the path tick and the other
arms after it wait for that arm to read empty. That has been shown only
with a constructed feeder that outruns the loop, not with a real sender.

## Path policy

All paths of a bundle run over transports of one anonymity class. A link
reached over Tor gains no path over a clear transport or over Nym, and the
other way round, whether the node would be probing or answering. The node
does not create a path from a probe on a transport where it would refuse
that peer's handshake, and it does not probe where it would not initiate
one.

Beyond that, each path has a **kind**, local or Internet. Ethernet and BLE
are local; Tor and Nym are Internet. UDP and TCP take the kind of the
peer's address: loopback, link-local, RFC 1918 and ULA addresses are local,
and everything else is Internet, `100.64.0.0/10` included. By default a link
may hold paths of both kinds (`node.path.mix_kinds: true`), so a link that
came up over BLE or the LAN can move onto the peer's Internet address, as a
phone leaving home does, with no new handshake, if that address answered
while the phone was still at home. That peering then becomes visible to
parties on the Internet path. Many home routers do not route their own
public address back inside (NAT loopback); then the Internet path is never
proven, and when the phone leaves, the link ends at the link-dead timeout
and is redialed. Setting `mix_kinds: false` at either end keeps a link to
its original path's kind, so a LAN peering never moves onto the Internet: a
node with it off neither probes nor admits a path of the other kind. A
transport's `kind` overrides what the address implies: a VPN on RFC 1918
space needs `kind: internet`, or it reads as local.

## Watching it

`fipsctl path show <peer>` gives a link's whole state: whether multipath is
on, whether the peer is capable, the pin, the cost and whether it is held,
and each path's state, score, age and counters. `fipsctl show peers` lists
each peer's paths. A switch is logged at info as `Path switched`, with its
reason. Each change of a path's state (`Path state changed`) and each path
message (`Path message sent`, `Path message received`) is logged at debug by
the node's path handler.

## What it does not do

- It does not spread traffic across paths. That is aggregation, the draft's
  Section 6.
- It does not move a session between peers or across a restart. A restart
  is a new handshake, and the bundle starts again.
- It adds nothing a peer without multipath must understand, and nothing to
  the handshake. The three path messages are link message types `0x52` to
  `0x54`, carried inside the existing encrypted link.
- It adds no failure detection to a link of one path, which keeps FMP's
  heartbeat and link-dead timeout.

## See also

- [fips-mesh-layer.md](fips-mesh-layer.md): the link this runs on
- [fips-mmp.md](fips-mmp.md): what is measured per link
- [../reference/configuration.md](../reference/configuration.md):
  `node.path.*`, `role` and `kind`
- [../reference/cli-fipsctl.md](../reference/cli-fipsctl.md): `fipsctl path`
- [../reference/control-socket.md](../reference/control-socket.md): the
  control commands and `connect`
