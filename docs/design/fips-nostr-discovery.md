# FIPS Discovery: Nostr-Mediated and LAN/mDNS

FIPS nodes have two discovery mechanisms beyond the static `peers[]`
list. The bulk of this document describes **Nostr-mediated discovery**,
which works across the internet using public Nostr relays as a
signaling channel and can punch through UDP NAT. A second, much
simpler mechanism — **LAN/mDNS discovery** — finds peers on the same
local link with no relay, STUN, or NAT traversal at all; it is
described in its own section near the end. The two are independent: a
node can enable either, both, or neither.

Nostr-mediated discovery lets FIPS nodes find each other, and if
necessary, punch through UDP NAT, using public Nostr relays as the
signaling channel. A node publishes its reachable transport endpoints to
a small set of relays under its own Nostr identity (which is also its
FIPS identity), and peers resolve those endpoints at dial time by npub.
For peers behind UDP NAT, the same relay channel carries an encrypted
offer/answer exchange, and STUN supplies the reflexive address used for
a coordinated hole-punch.

Nostr discovery is unconditionally compiled into the `fips` binary on
every supported platform and ships in every published release artifact
(`.deb`, AUR, systemd tarball, OpenWrt `.ipk` and `.apk`, FreeBSD
`.pkg`, macOS `.pkg`, Windows `.zip`). It is runtime-opt-in: the YAML
configuration defaults to disabled (`node.rendezvous.nostr.enabled:
false`), so the discovery runtime stays dormant — and opens no relay
connections — until an operator flips the flag. Default relay and
STUN-server lists ship in the config; both are optional overrides. When
disabled, nodes behave exactly as before: only the static `peers[]`
addresses are used.

## Role

The feature adds three capabilities on top of FIPS's static peer model:

- **Advertising.** A node publishes the transport endpoints it wants
  peers to use (direct UDP, direct TCP, a Tor onion, or the special
  `udp:nat` rendezvous token) as a signed Nostr event. The advert is
  anchored to the node's FIPS identity key — a peer that knows the npub
  knows the advert is authentic.
- **Lookup.** When dialing a configured peer marked `via_nostr`, or any
  peer in `policy: open` mode, the node fetches that peer's advert from
  the configured relays and appends the advertised endpoints to its
  dial list. Static addresses are always tried first.
- **UDP NAT hole-punch.** When both sides of a connection have UDP NAT
  endpoints, the advert carries enough information to run a STUN-based
  offer/answer exchange over encrypted ([NIP-59](https://github.com/nostr-protocol/nips/blob/master/59.md))
  Nostr events. Each side observes its reflexive address via STUN,
  exchanges candidate pairs through the relay, and both sides send UDP
  probes at a shared punch time. On the first successful probe, the
  punch socket is handed to FMP and becomes a normal UDP transport.

## When to use it

- **You run a public node** and want peers who know your npub to reach
  you without you distributing an address list out-of-band.
- **You want to reach a peer behind UDP NAT** without deploying a relay
  or running Tor on both sides. The peer advertises `udp:nat` and you
  dial by npub.
- **You want zero-touch peer discovery** within a known application
  namespace (`policy: open`), subject to an admission budget.
- **You want to advertise a Tor onion** so peers don't need to know the
  `.onion` address out-of-band.

Skip the feature when every peer is already reachable through a stable
static address (a LAN mesh, a pre-configured test bed, or a deployment
where operators distribute `peers[]` blocks directly). The feature adds
relay dependencies, STUN round-trips for NAT cases, and a small ambient
background of relay traffic; none of that is useful when you already
know where peers are.

## Scenarios and configuration

For end-to-end operator recipes — each of the five activation scenarios
(advertise a directly-reachable UDP node, advertise a Tor onion node,
look up a configured peer by npub without advertising, NAT hole-punch
between two configured peers, and open discovery within an `app`
namespace) — see
[../how-to/enable-nostr-discovery.md](../how-to/enable-nostr-discovery.md).
The full configuration knob tables, per-transport keys, and startup
validation rules live in
[../reference/configuration.md](../reference/configuration.md) under
`node.rendezvous.nostr.*`. The Kind 37195 advert event format is in
[../reference/nostr-events.md](../reference/nostr-events.md). The rest
of this document covers the design of the discovery runtime itself.

## Under the covers

The rest of this document describes how the feature works inside the
node. For the generic protocol shape (event tags, NIP usage, on-the-
wire offer/answer schema, failure-suppression machinery), see
[port-advertisement-and-nat-traversal.md](port-advertisement-and-nat-traversal.md).

### Overview

The discovery runtime is one background task, started during node
initialization when `nostr.enabled` is true. It maintains a single
`nostr-sdk` client connected to the union of `advert_relays` and
`dm_relays`, publishes this node's advert, and holds two subscriptions:
one for adverts (for open discovery and cache warming) and one for the
offers and answers addressed to this node. It also prunes the advert
cache. Discovery has no CLI surface; all operations are driven by the
configuration and by connection attempts made by the rest of the node.

Offers and answers reach the runtime on a channel of their own, apart
from the one that carries adverts and everything else the relays send.
Relays do not store them, so one lost inside the node could not be
fetched again, and on a shared channel heavy advert traffic could push
one out before it was read.

```text
                    +-----------------------+
                    |   Discovery runtime   |
                    +-----------------------+
                       |       |       |
        advert publish |       | DM sub (offers, answers)
                       |       |
                       v       v
              +-------------------------+
              |   Nostr relay pool      |  (advert_relays ∪ dm_relays)
              +-------------------------+
                       ^       ^
    advert fetch/cache |       | encrypted signaling
                       |       |
   +----------------+  |       |  +--------------------+
   | connect_peer   |--+       +->|  offer / answer    |
   |  (node side)   |             |  handler           |
   +----------------+             +--------------------+
           |                                |
           v                                v
      +---------+                    +--------------+
      |  STUN   |<-- same socket --->|  UDP punch   |
      +---------+                    +--------------+
                                            |
                                            v
                                        adopt_traversal()
                                            |
                                            v
                                      FMP XX handshake
                                      on adopted socket
```

### Phase 1 — Advertisement

Adverts are published as Nostr kind `37195` parameterized replaceable
events (FIPS-specific, in the application-defined replaceable range
`30000–39999`; the digits visually spell `FIPS` — 7=F, 1=I, 9=P, 5=S).
The `d` tag is hardcoded to the wire-format identifier
`fips-overlay-v1` (or `fips-overlay-v1-next` on the `next` branch),
so each node has a single, in-place-updatable advert under its
identity. The configurable `app` value populates a separate
`protocol` tag, which scopes adverts within a relay set without
splitting them across multiple `d`-tag streams. The event is signed
with the node's FIPS identity key; there is no separate Nostr key. A
NIP-40 `expiration` tag is set to `created_at` + `advert_ttl_secs`, and a
`version` tag carries the protocol version. The advert content is a
JSON document shaped as `OverlayAdvert` (see
[../reference/nostr-events.md](../reference/nostr-events.md) for the
schema).

Publication happens on startup, again whenever the set of advertised
endpoints changes (for example, when a Tor onion hostname first
becomes available), and on a refresh timer every `advert_refresh_secs`.
Each advert is given a later `created_at` than the last one, so relays
keep the newer one even when two are published within a second.
The node sends no NIP-09 deletion for its advert: one it stops
publishing stays on relays until its NIP-40 expiration, unless a newer
advert replaces it first (see
[../reference/nostr-events.md](../reference/nostr-events.md#replacement-and-deletion)).
Advert publication is
fan-out: the same event is sent to every relay in `advert_relays` with
no explicit failover — relay redundancy is implicit.

For a UDP or TCP transport with `public: true`, the address advertised
follows a fixed precedence: an operator-supplied `external_addr` wins;
otherwise a non-wildcard bound `local_addr` is used directly;
otherwise — only for UDP — the runtime asks `stun_servers` for the
reflexive address of the bound socket and advertises that. TCP has no
STUN equivalent, so wildcard-bound TCP without `external_addr`
produces a loud WARN and the endpoint is omitted from the advert.

Peers refuse an advert with more than 32 entries in any of its
`endpoints`, `signalRelays` and `stunServers` lists, or with content
over 8 KiB (Phase 2). The node therefore publishes at most the first 32
entries of each list, in configured order, and warns when it cuts one.
It also warns if the advert it publishes is still over 8 KiB.

### Phase 2 — Lookup

When the node decides to dial a peer that is eligible for Nostr
resolution (a `via_nostr` peer, or any peer under `policy: open`), it
issues a Nostr REQ filtered by `author = peer_pubkey`, `kind = 37195`,
`#d = fips-overlay-v1-next`. The fetch is time-bounded (~2 s) and runs
against all configured `advert_relays` in parallel. A dial never waits
for it, since a dial runs on the node's event loop: it uses the cached
advert and starts the fetch in the background. When a new advert arrives
its addresses join the dial if one is still in flight, are dialed beside
the link if the peer is linked but quiet, and otherwise the peer's retry
is made due at once. With `node.retry.max_retries` at 0 no retry follows a
failed dial, and the new addresses are dialed directly, unless the peer has
linked since. A node that is shutting down dials none of them. A peer that has no address until its advert is found
is logged at debug at its first failed dial, and at WARN at each later
one, or at the first when no retry follows it. The node keeps only
events that match what it asked for, and of those the newest four from
each relay, so a relay that sends more, or something else, can neither
make the node hold it all nor hide another relay's answer. The newest
valid advert wins; adverts whose `protocol` tag does not match the local
`app` value are rejected at validation. So is an advert whose content
is over 8 KiB, checked before it is parsed, or any of whose
`endpoints`, `signalRelays` and `stunServers` lists has more than 32
entries. Such an advert is refused whole, never cut, whichever path
brought it: a lookup, the passive subscription or a stale-advert
refetch. Both bounds are needed because the cache keeps the parsed
advert, in which each list entry costs a string header beyond its
bytes: about 2,000 one-character relays fit in 8 KiB and hold about
51 KB once parsed.

On every path the node also checks the advert's event id and signature
itself, after the `protocol` tag and the content bound and before the
content is decoded, and drops a forged advert as if no relay had sent it;
a traversal checks a peer's inbox relay list the same way. An endpoint is
dropped unless it is `udp:nat`, a version 3 onion for `tor`, a public IP
address judged by the address it names, or a host name in a strict
grammar, which refuses numeric spellings of IPv4 addresses such as
`127.1`. The rules are listed in the event reference
(`docs/reference/nostr-events.md`).

Results are kept in an in-memory cache keyed by author npub. Cache
entries carry the advert's expiration time, and a periodic prune drops
expired entries. When a peer cannot be reached, the node fetches its
advert again: a newer one replaces the cached one, and the entry is
dropped when at least one relay finishes its answer and none holds the
advert. If no relay answers, the entry stays. When the cache holds
`advert_cache_max_entries` valid adverts, an advert from a new author
that is neither a configured peer nor linked to this node is refused
until an entry expires; adverts already cached are not evicted for it.
Configured and linked authors are always cached, taking the slot of the
unprotected entry cached most recently. A parallel long-lived subscription on
the advert relays populates the cache passively, so open-discovery candidates
do not require per-dial fetches. Each open-discovery sweep considers the
configured authors not yet linked and a fresh random draw of up to 64
other cached authors that are neither linked nor already queued.

On cache hit, advert endpoints are appended to the peer's static
address list with lower priority; the static list is tried first.

### Phase 3 — Offer/Answer signaling

For any endpoint shaped as `udp:nat`, dialing triggers an
offer/answer exchange before the first packet is sent. Signaling events
are Nostr kind `21059` (ephemeral, not stored by conforming relays),
gift-wrapped per [NIP-59](https://github.com/nostr-protocol/nips/blob/master/59.md)
and encrypted with [NIP-44](https://github.com/nostr-protocol/nips/blob/master/44.md),
so only the intended recipient can decrypt the payload.

The initiator performs STUN first (see Phase 4), then builds a
`TraversalOffer` containing:

- A unique `sessionId` and a random `nonce` (used to correlate the
  answer).
- Its reflexive address (if STUN succeeded).
- Its list of local (private) addresses for same-LAN paths.
- The STUN server it used, for informational reporting only.
- An `expiresAt` equal to now + `signal_ttl_secs`.

The offer is sealed to the recipient's npub and published to the merge
of the peer's NIP-17 inbox relay list (kind 10050), the signal relays
its advert names, and our own `dm_relays`, kept to relays in our own
relay pool. Each side publishes its own inbox relay list on startup
and daily so dialers can discover it.

On the receiving side, the policy is checked first, as soon as the
offer is opened and its sender known. Under `configured_only` and
`disabled`, an offer from an npub that is not a configured peer using
Nostr traversal is dropped there, before it takes an admission slot or
reaches the replay cache; under `open` every offer goes on. Admission is
then a pair of bounds taken together: a per-sender allowance of
`max_concurrent_offers_per_npub`, keyed on the npub that signed the gift
wrap, nested inside a global `max_concurrent_incoming_offers`. A sender
over its own allowance is refused at debug, since by definition it is
sending faster than the node wants and a record per rejection would turn
the spam into log volume; the global bound being reached is the
operator-visible warn, because that one says the node is genuinely
saturated. Together they keep one identity
from holding the whole pool. Under `open`, or once a configured peer's
key is compromised, they do not make the pool inexhaustible: nostr
identities are free to generate, so an attacker running
`ceil(max_concurrent_incoming_offers / max_concurrent_offers_per_npub)`
throwaway npubs still saturates it at the same total offer rate. Raising
the attacker's cost beyond keypairs would mean pricing the offer itself.
A `sessionId` replay cache (bounded by `seen_sessions_max_entries`, with
entries valid for `replay_window_secs`) rejects duplicates. Once an
offer is admitted, and before anything else, the responder refuses an
offer whose `sessionId` or `nonce` is longer than 128 bytes, with a
warning (reason `oversized-offer`), so the replay cache never holds a
longer id and the answer never copies a longer nonce. A node's own ids
and nonces are about 30 bytes.

The responder runs its own STUN query and replies with a
`TraversalAnswer` carrying its reflexive and local addresses plus a
`PunchHint { startAtMs, intervalMs, durationMs }` giving its own
probing schedule, which the responder probes on. The initiator
does not read the hint: it starts its own probing when the answer
arrives, on its local `punch_*` settings. If the responder has no
usable addresses at all, it replies with `accepted: false` and a
`reason` string.

### Phase 4 — UDP hole-punch

Each side runs STUN (parsing XOR-MAPPED-ADDRESS from the response, all
other attributes ignored) on the *same* UDP socket it will later use
for punching and for the adopted FMP transport. This is critical: NAT
state is per-socket, so the punch has to reuse the socket that taught
the NAT about this binding.

Given its own reflexive + local addresses and the peer's, each side
builds a candidate-pair plan that tries, in priority order:

1. **Reflexive ↔ reflexive.** The classic STUN path. Tried first because
   it is the only candidate that's reliable across arbitrary network
   topologies — host candidates from one peer that happen to be
   reachable from the other (via a corporate VPN, a Tailscale subnet
   route, or overlapping private address space) will succeed at the
   socket layer in the punch but fail in the FMP handshake when the
   return path doesn't match.
2. **LAN ↔ LAN.** When one of this node's interface prefixes holds
   both a local candidate of ours and the peer's private IPv4
   candidate, the two are on one link and likely reachable directly.
   Only fires when both peers shared local host candidates (which
   requires `share_local_candidates` to be enabled — off by default).
   More generally, a peer's private IPv4 candidate, its reflexive
   address included, is punched only when one of our interface
   prefixes holds both it and one of our own addresses (a shared local
   candidate, or our reflexive address when that is private); other
   private and unique-local candidates are refused.
3. **Mixed.** Reflexive on one side, local on the other — catches
   hairpin and one-side-public scenarios.

Each side then sends 24-byte probe packets on the candidate pair(s)
on its own schedule. The responder follows the hint it sent: it starts
at `startAtMs` and probes every `intervalMs` for up to `durationMs`.
The initiator starts `punch_start_delay_ms` after it has the answer
and uses its own `punch_interval_ms` and `punch_duration_ms`. A
probe carries a 4-byte magic (`NPTC`), a 4-byte sequence, and the
first 16 bytes of `SHA256(sessionId)`; both sides can compute the same
session hash independently from the public `sessionId`, so no shared
secret is needed on the punch path itself. On receiving a valid probe,
a side replies with an `NPTA` ack. The first valid probe or ack seen
from the far side records the working remote address and completes the
attempt.

On timeout (`attempt_timeout_secs` as overall bound,
`punch_duration_ms` as probe window), the attempt reports failure up
to the discovery runtime's `BootstrapEvent::Failed` channel.

Neither side publishes a NIP-9 deletion request for the offer or
answer, on success or failure. A relay honouring NIP-59 deletes a gift
wrap only at the request of its p-tagged recipient, so such a request
would have to be signed by the node's routing key and would name the
traversal's events, tying that key to them on every relay it reached.
The wraps are ephemeral kinds carrying a NIP-40 expiration tag, so
relays that store them at all keep them until they expire.

### Phase 5 — Adoption

On success, the discovery runtime emits `BootstrapEvent::Established`
carrying the session id, the punch socket, and the learned remote
address. `adopt_traversal()` in the node lifecycle takes the socket,
registers it with the UDP transport layer as a new transport instance,
and calls `initiate_connection()` with the peer's FIPS identity as the
expected remote. FMP's Noise XX handshake runs on the same socket —
there is no "promote link" step between punch and handshake; the punch
socket *is* the FMP socket.

A traversal often finishes while the node is still dialing the peer in
another way, at one of its direct addresses for example. The punched
path is used all the same, since that other dial may never be answered:
the node with the smaller NodeAddr gives up its other handshakes in
flight and dials over the punched path, and the node with the larger one
dials over it beside them. A TCP or Tor connection that is still opening
is no handshake yet, and goes on at both. If more than one dial is
answered, the usual rule for crossed handshakes leaves one link. A punch
socket whose dial comes to nothing is closed when that dial times out,
and one that the link has moved off is closed after the link-dead
timeout with nothing on it; with multipath on at both ends the link may
take it up again before that, as another path. At most four punch
sockets to one peer are dialed over at once.

A node that is linked to the peer already drops a finished traversal. If
the node with the larger NodeAddr has linked over one traversal when a
second one finishes, it drops the second, while the other node has given
up the first for it. That link can then go silent, end at the link-dead
timeout, and have to be dialed again.

From that moment on, the connection is a normal FMP link and is
subject to the usual liveness (MMP heartbeats), rekey, and removal
behavior. A link-dead event does not re-enter the discovery runtime
automatically; reconnection relies on `auto_reconnect` and the same
dial path that triggered the original punch.

### Auto-connect semantics

Apart from the dial that follows an answered inbound traversal offer
(last item below), discovery does not itself initiate connections. It
only supplies addresses. Dial attempts originate from the existing
peer-connection machinery:

- **Configured peers** (`peers[]` with `connect_policy: auto_connect`)
  are dialed on startup and on retry. When `via_nostr` is set, advert
  endpoints are appended to the dial list with lower priority than
  static entries.
- **Open discovery peers** are assembled from the advert cache, fenced
  by the peer ACL, and enqueued into a bounded retry queue sized by
  `open_discovery_max_pending`. There is no event-driven
  "connect on every advert" — a peer re-enters the queue only when its
  prior attempt has drained.
- **Manual dials** (`fipsctl connect`) go through the same dial path to
  the one address given; addresses in the peer's advert are not added.
  The address `nat` with transport `udp` starts a traversal, which does
  need the peer's advert.
- **Inbound traversal offers** are answered, under `configured_only`
  (the default) and `disabled`, only from configured peers that use
  Nostr traversal (`via_nostr: true`, or a `udp` address of `nat`),
  and under `open` from any npub; in either case only while the node
  is below `max_peers`, within the offer limits under "Rate limits and
  safeguards" below. An offer from a sender the policy does not answer
  is dropped after it is opened (the sender is known only then) and
  before it takes an offer slot. When the hole punch succeeds, the node adopts
  the punched socket and dials the offerer over it, subject to
  `max_peers` again and the peer ACL. That dial is outbound, so
  `accept_connections: false` on the UDP transport does not stop the
  link; only the ACL does (`peers.deny`, or `ALL` in `peers.deny` for
  an allowlist-only node).

### Rate limits and safeguards

| Mechanism | Default | What it prevents | Behavior at limit |
| --- | --- | --- | --- |
| Offer policy (`policy`) | `configured_only` | Answering, punching for and holding offer slots on behalf of npubs the node has not configured. | Offer dropped before it takes a slot; warn log at most once a minute with the count dropped since, debug log for the rest. |
| Offer semaphore (`max_concurrent_incoming_offers`) | 16 | CPU and memory exhaustion from offer spam on DM relays. | Warn log, offer dropped. |
| Per-npub offer allowance (`max_concurrent_offers_per_npub`) | 4 | One sender identity holding every offer slot and denying traversal onboarding to everyone else. Under `open`, does not prevent the same denial from several throwaway npubs. | Debug log, offer dropped. |
| Advert cache (`advert_cache_max_entries`) | 2048 | Memory growth from ambient advert traffic under `policy: open`. | New unconfigured authors refused until an entry expires; configured and linked authors kept. |
| Seen-sessions (`seen_sessions_max_entries`) | 4096 | Replay of stale `sessionId` values. | New offer refused until an entry expires. |
| Offer field bound (fixed) | 128 bytes | A peer's oversized `sessionId` held in the seen-sessions memory, or an oversized `nonce` copied into the answer. | Warn log, offer refused. |
| Advert bounds (fixed) | 8 KiB content; 32 entries in each list | A peer's oversized advert held in the advert cache. | Advert refused whole. Our own lists are cut to 32 at publish, with a warning. |
| Signal TTL (`signal_ttl_secs`) | 120 s | Indefinite in-flight offers on relays. | Expired offers rejected at validation. |
| Open discovery queue (`open_discovery_max_pending`) | 64 | Unbounded retry queue under ambient advert load. | New candidates skipped until the queue drains. |
| Punch window (`punch_duration_ms`) | 10 s | Endless probe traffic after one side has given up. | Attempt declared failed; sockets discarded. |
| Failure-streak threshold (`failure_streak_threshold`) | 5 | Repeated traversal attempts against a peer that keeps failing. | Peer enters extended cooldown. |
| Extended cooldown (`extended_cooldown_secs`) | 1800 s | Tight retry loops after a failure streak. | Per-peer suppression for the cooldown window. |
| WARN log throttle (`warn_log_interval_secs`) | 300 s | Log floods from a peer that fails on every attempt. | One WARN per peer per interval; the rest demote to debug. |
| Failure-state cap (`failure_state_max_entries`) | 4096 | Memory growth from per-peer failure tracking. | LRU eviction. |

The load-shedding mechanisms (`max_concurrent_incoming_offers` and the
failure-streak / extended-cooldown pair) are deliberately conservative
so that a misbehaving relay cannot flood the node with offers and a
chronically unreachable peer cannot keep the traversal pipeline
saturated. The remaining rows are capacity bounds.

Adverts also undergo a stale-advert sweep: cached entries whose
`expiresAt` has passed are evicted on the periodic prune tick. Inbound
signaling tolerates ±60 s of clock skew between sender and receiver,
whichever side is ahead. From each answered offer the initiator also
estimates how far the peer's clock is from its own, NTP-style. The
estimate is for the operator (`last_observed_skew_ms` in `fipsctl show
peers`, and a debug line from 30 s up); the freshness check does not use
it.

### Relay model

All configured relays (advert + DM) are opened on a single
`nostr-sdk::Client` at startup. Publication is fan-out: the same event
is sent to every relay in the target list, with no explicit retry or
relay selection. Redundancy is implicit — a downed relay simply means
its copy of the advert or signal is unavailable, while other relays
still serve the same data.

A publish that no relay accepts is logged at debug (`publish reached no
relay`) and otherwise treated as sent. An offer lost this way ends in the
signal timeout, and the next dial sends a new one; an advert goes out
again at its next refresh. See
[diagnose-nostr-traversal.md](../how-to/diagnose-nostr-traversal.md#the-offer-or-advert-reached-no-relay)
for finding this in the log.

At shutdown the node closes its relay connections, so a relay need not
wait for them to time out.

For signaling specifically, the node sends to the merge of the
recipient's NIP-17 inbox relays (the recipient publishes its list as a
kind 10050 event to its own DM relays on startup and daily), the
signal relays the recipient's advert names, and the local `dm_relays`
list, kept to relays already in the node's own pool. The inbox list
costs one extra NIP-17 fetch per offer.

A relay can end a subscription with a CLOSED message. The node logs a
warning with the relay's reason and opens that subscription again on that
relay alone, on the same connection if it is still up: after 2 s, doubling
to 60 s while the relay keeps closing it, and from 2 s again once it has
stood for a minute. A relay that closes a subscription to ask for
authentication (NIP-42) is given it, and is logged only if it has not
taken the subscription back within the wait. A relay that refuses a
subscription with only a NOTICE is not noticed: the node takes the
subscription as open.

There is no other per-relay rate limiting or health check. The relay model
assumes that an operator chooses relays they trust to be best-effort
available and that outright misbehavior is handled at the offer
semaphore and replay-cache layers downstream.

## Security and threat model

- **Relay operators can observe metadata.** They see which npubs
  publish adverts, to whom offers are sent, and the timing of that
  traffic. The *contents* of offer and answer events are
  NIP-59/NIP-44 sealed — only the intended recipient decrypts them.
  Adverts are public by design.
- **STUN servers see the node's public IP and port.** Only the STUN
  servers listed in the node's own `stun_servers` are ever contacted
  for reflexive discovery. Peer-advertised STUN values are
  informational; a malicious peer cannot steer this node to a
  chosen STUN target. See the doc comment on
  `node.rendezvous.nostr.stun_servers`.
- **The FIPS identity key signs adverts.** Compromise of
  `fips.key` is compromise of the node's Nostr identity — an attacker
  can publish adverts on behalf of the node. The recovery path is
  the same as for any identity compromise: rotate the key and
  re-advertise. There is no separate Nostr keypair to rotate
  independently.
- **Tor advertising leaks timing via clearnet relays.** When a
  Tor-only node advertises its onion address, the advert itself is
  published on clearnet WebSocket relays. Operators who want full
  unlinkability between the advertising identity and the node's
  IP must route relay traffic through Tor as well — for example by
  running `fips` inside a network namespace with a Tor SOCKS
  proxy as its only egress, or by pointing `advert_relays` and
  `dm_relays` at onion relay endpoints.
- **Open discovery accepts anyone publishing on the same `app`.**
  Admission control is the peer ACL, not the discovery layer. Verify
  the ACL before enabling `policy: open`, and consider using a
  non-default `app` value to scope visibility.
- **Nothing about discovery bypasses FMP.** A successful punch yields
  a UDP socket with a claimed remote identity. That identity is not
  trusted until FMP's Noise XX handshake completes. A peer whose
  advert says "I am npub X at 1.2.3.4:5678" but whose FMP handshake
  presents a different static key is rejected at the mesh layer.

## LAN/mDNS discovery

LAN discovery is a separate, link-local discovery mechanism that finds
peers on the same broadcast domain using mDNS / DNS-SD
([RFC 6762](https://www.rfc-editor.org/rfc/rfc6762) /
[RFC 6763](https://www.rfc-editor.org/rfc/rfc6763)). Unlike
Nostr-mediated discovery, it contacts no relay, runs no STUN
observation, and performs no NAT traversal: an endpoint learned from a
LAN advert is by construction routable from the consumer's own link.
The result is sub-second peer pairing on the same LAN.

It is unrelated to the "LAN candidate" terminology used in the
NAT-traversal sections above (which refers to a host's own
locally-bound address offered as a hole-punch candidate). LAN/mDNS
discovery is a distinct subsystem under `crates/fips/src/mdns/`.

### Role

LAN discovery adds two capabilities, both confined to the local link:

- **Advertising.** The node publishes a `_fips._udp.local.` DNS-SD
  service advert carrying its `npub`, its protocol version, and (if
  configured) a discovery scope. The advert is multicast on the local
  link only; it does not leave the broadcast domain unless the
  operator's network bridges mDNS.
- **Browsing.** The node concurrently browses for the same service
  type, learns the endpoints of other FIPS nodes on the link, and
  initiates a normal FMP link to each newly-seen peer. It dials an
  advertised address only when it lies on the link its address record
  arrived on (inside a prefix of the interface that received the
  record, or IPv6 link-local with a scope); an address outside it, for
  example one carried in by an mDNS reflector between subnets or one
  in the prefix of the node's VPN or container interface, is ignored.
  The advert's service host must also be the advertised node's own
  `fips-` host name, since the mDNS library looks a host's addresses
  up on every interface and does not report which interface the
  advert arrived on; a sender on one link can therefore still name a
  FIPS node on another of the node's links, at any port and under
  npubs it mints to share that node's host name, but no other host.
  New LAN dials are paced: they share the per-tick discovery budget,
  need room under `max_peers`, and at most 8 handshakes to
  unconfigured LAN peers are in flight at once, at most 2 of them to
  any one address. Adverts waiting for a dial are held for up to ten
  minutes in a set of at most 64, with configured peers dialled
  first.

The mDNS service type is `_fips._udp.local.`
(`SERVICE_TYPE` in `crates/fips/src/mdns/mod.rs`). Per RFC 6763 the
`_udp` label denotes the IP transport used for the advert, not the FIPS
upper protocol — both UDP and TCP FIPS endpoints announce under the same
service type because the link-layer handshake travels over UDP either
way. (In practice LAN discovery dials only over a UDP transport; see the
handshake subsection.)

### When to use it

- **You run several FIPS nodes on one LAN** (a lab bench, an office
  segment, a home network) and want them to find each other without
  hand-maintaining `peers[]` blocks or standing up Nostr discovery.
- **You want the lowest-latency pairing path.** Same-link pairing
  completes in well under a second with no relay round-trip.

Skip it when nodes are not on a shared broadcast domain (mDNS does not
cross routed boundaries), or when you do not want the node to multicast
its identity on the local link. LAN discovery is **opt-in and disabled
by default**, so doing nothing leaves it off.

### How it works

The LAN discovery runtime (`crates/fips/src/mdns/mod.rs`) is started
during node initialization when `node.rendezvous.lan.enabled` is true.
It is independent of Nostr discovery and runs even when Nostr is
disabled: `SupervisorFsm::on_start` in `crates/fips/src/node/lifecycle/supervisor.rs`
adds `Child::Mdns` whether or not `Child::Nostr` is configured. Startup
requires an operational UDP transport: the node advertises the port of its
lowest-`TransportId` operational, non-bootstrap UDP transport that accepts
inbound handshakes, chosen by id so the choice does not depend on map
iteration order (the `Child::Mdns` arm in
`crates/fips/src/node/lifecycle/mod.rs`). The port is stable across
restarts when that transport binds a fixed port. A
transport that is `outbound_only`, or has `accept_connections: false`, is
never advertised, since its port refuses a stranger's first handshake
message. When UDP transports are up but none accepts inbound handshakes,
the runtime browses without a responder (`LanRendezvous::browse_only`): the
node still finds LAN peers and dials them itself, and is not advertised.
With no operational UDP transport, the runtime returns `NoAdvertisedPort`
and LAN discovery does not start.

The runtime does two things concurrently:

1. **Responder** (absent when browsing only). It registers a DNS-SD
   service with instance name `fips-<first-16-chars-of-npub>` and a TXT
   record carrying the keys below. Only the address families the chosen
   UDP socket receives are used: the runtime turns off mDNS on the
   interfaces of a family the socket does not receive, since a peer
   dialing an advertised address of that family would never be
   answered. `mdns-sd`'s address auto-detection appends every
   non-loopback interface address of those families, with a loopback
   address seeded so same-host peers and integration tests can still
   resolve the advert: `127.0.0.1` when the socket receives IPv4, and
   `::1` when it does not (`LanRendezvous::register` in
   `crates/fips/src/mdns/mod.rs`).
2. **Browser.** A background pump receives `ServiceResolved` events for
   the same service type. For each resolved advert it extracts the
   `npub`, `scope` and `v` TXT values, drops records without an `npub`,
   drops records whose `v` is present and is not `1`, drops adverts that
   echo the node's own npub, drops cross-scope adverts (see scope
   filtering), and surfaces one `LanDiscoveredPeer` per routable
   interface address (`check_advert` and the event pump in
   `LanRendezvous::launch`, `crates/fips/src/mdns/mod.rs`). IPv6
   unicast link-local addresses without an interface scope id are
   skipped, since they cannot be dialed unambiguously
   (`socket_addr_from_scoped_ip`). The browser remembers what each
   service gave (`crates/fips/src/mdns/given.rs`), up to 256 services and
   16 addresses each, so when a service goes, or resolves again without an
   address, it tells the node of each address no service still gives for
   that npub (`LanChange::Gone`).

The TXT record carries three keys (the `TXT_KEY_*` constants in
`crates/fips/src/mdns/mod.rs`). The browser matches their names without
regard to ASCII case, and takes a record without `v` as version 1:

| TXT key | Contents |
| --- | --- |
| `npub` | bech32-encoded npub of the advertising node |
| `scope` | the node's discovery scope, if one is configured (omitted otherwise) |
| `v` | FIPS protocol version (the same `PROTOCOL_VERSION` used by the Nostr advert) |

Once per node tick, the node drains browser events and acts on them in
`poll_lan_rendezvous()` (in `crates/fips/src/node/lifecycle/mod.rs`, called
from the node's tick in `crates/fips/src/node/dataplane/rx_loop.rs`). For
each discovered peer it finds a UDP transport whose socket can send to the
peer address, preferring one bound (`udp.interface`) to the interface the
advert arrived on, then one of the address's own family over a dual-stack
`[::]` one, then the lowest `TransportId` (`mdns_lane` in
`crates/fips/src/node/handlers/path_intake.rs`). It parses the `npub` into a
`PeerIdentity`, skips peers it is already connected to or currently connecting
to, and otherwise initiates a connection. For a peer it is linked to, with
multipath on, the address is a path candidate, and one the browser says is
gone stops being one, so that it is tried afresh when the peer returns (see
[Liveness](fips-multi-path-switchover.md#liveness)).

### Handshake: Noise XX

LAN-discovered peers are dialed through the standard FMP outbound link
path. `poll_lan_rendezvous()` dials through `initiate_connection_from()`
(`dial_pending_lan` in `crates/fips/src/node/lifecycle/mod.rs`), which, for
connectionless transports such as UDP, allocates a link and **starts the
Noise XX handshake**. This is the same
link-layer handshake used by every other FMP connection — XX at the
link layer per the FIPS architecture — not a different pattern for LAN
peers.

The mDNS advert is **unauthenticated**: anyone on the link can
multicast a TXT claiming any `npub`. Identity is proven end-to-end by
the Noise XX handshake against the observed endpoint. A spoofed advert
carrying another node's npub fails the handshake — the impostor does
not hold the matching static key — and the half-open link is dropped.
The mDNS advert is therefore a routing hint, never an identity
assertion, exactly as a Nostr advert is treated (a successful contact
is not trusted until FMP's Noise XX handshake completes).

### Scope filtering

When a discovery scope is configured, the advert carries it in the
`scope` TXT entry and the browser surfaces only peers whose advert
carries a matching scope. Nodes on the same physical LAN but configured
for different mesh networks therefore do not cross-feed each other.

The scope is resolved by `lan_rendezvous_scope()`
(`crates/fips/src/node/lifecycle/mod.rs`): the explicit
`node.rendezvous.lan.scope`, if non-empty, is used directly. Otherwise
the node falls back to deriving a scope from the Nostr discovery `app`
tag (stripping the `fips-overlay-v1:` prefix when present). This lets
an application keep its public, relay-visible Nostr `app` tag generic
while still isolating LAN discovery per private network, or share one
value across both. A node with no scope on either side surfaces all
adverts it sees on the link.

### Configuration

LAN discovery is configured under `node.rendezvous.lan.*`
(`LanRendezvousConfig` in `crates/fips/src/mdns/mod.rs`, held in the `lan` field of
the rendezvous config in `crates/fips/src/config/node.rs`):

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `node.rendezvous.lan.enabled` | bool | `false` | Master switch. LAN discovery is opt-in; default-off avoids an unexpected per-link identity multicast on upgrade. |
| `node.rendezvous.lan.service_type` | string | `_fips._udp.local.` | DNS-SD service type. Overridable mainly so integration tests can isolate multiple services on one loopback interface. |
| `node.rendezvous.lan.scope` | string (optional) | unset | Application/network scope carried in the LAN-only `scope` TXT record. Kept deliberately separate from the public Nostr `app` tag. When unset, the scope falls back to the derived Nostr `app` value. |

The identity surface published over mDNS (`npub`, version, optional
scope) is a strict subset of what `nostr.advertise` already publishes
publicly, so enabling LAN discovery adds no marginal privacy cost
beyond making the node's presence observable on its own local link.

### Relationship to Nostr discovery

The two mechanisms are complementary and independent:

| | Nostr-mediated | LAN/mDNS |
| --- | --- | --- |
| Reach | Internet-wide, via relays | Same broadcast domain only |
| Signaling channel | Public Nostr relays | mDNS multicast on the local link |
| NAT traversal | STUN + UDP hole-punch for `udp:nat` peers | None — endpoint is link-routable by construction |
| Identity carrier | signed kind 37195 advert (authenticated at publish) | unauthenticated mDNS TXT (routing hint only) |
| Identity proof | FMP Noise XX on the connection | FMP Noise XX on the connection |
| Default | disabled (`nostr.enabled: false`) | disabled (`lan.enabled: false`) |
| Scope key | `app` tag (public) | `scope` TXT (link-local), falls back to `app` |

Both ultimately converge on the same trust boundary: discovery only
supplies candidate endpoints, and no peer is trusted until FMP's Noise
XX handshake confirms the claimed identity. A node may run both at
once — for example, advertising globally over Nostr while also pairing
instantly with same-LAN peers — with no interaction between the two
beyond the shared scope fallback.

## See also

- [../how-to/enable-nostr-discovery.md](../how-to/enable-nostr-discovery.md)
  — operator activation recipes grouped under three capabilities
  (resolve, advertise, open) across five scenarios.
- [../how-to/diagnose-nostr-traversal.md](../how-to/diagnose-nostr-traversal.md):
  finding the step at which a NAT traversal failed.
- [../tutorials/resolve-peers-via-nostr.md](../tutorials/resolve-peers-via-nostr.md),
  [../tutorials/advertise-your-node.md](../tutorials/advertise-your-node.md),
  and [../tutorials/open-discovery.md](../tutorials/open-discovery.md)
  — hand-held walkthroughs of the three capabilities, in
  pedagogical order.
- [../reference/configuration.md](../reference/configuration.md) — full
  configuration reference, including all surrounding keys elided from
  the scenarios above.
- [../reference/nostr-events.md](../reference/nostr-events.md) — Kind
  37195 (overlay advert), Kind 21059 (gift-wrapped traversal
  signaling), Kind 10050 (NIP-17 inbox relay list).
- [../reference/security.md](../reference/security.md) — consolidated
  security reference, including how the FIPS identity key signs both
  adverts and Noise handshakes.
- [fips-transport-layer.md](fips-transport-layer.md) — UDP, TCP, and
  Tor transport mechanics; the punch socket is adopted as a normal
  UDP transport after handoff.
- [fips-mesh-layer.md](fips-mesh-layer.md) — FMP Noise XX handshake
  that runs on the adopted socket.
- [port-advertisement-and-nat-traversal.md](port-advertisement-and-nat-traversal.md)
  — generic protocol reference (event tags, NIP usage, on-the-wire
  offer/answer schema, failure-suppression machinery), with the
  FIPS-specific values called out as worked examples.
