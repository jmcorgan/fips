# Diagnose Nostr NAT Traversal

A peer with a `udp` address of `nat`, or whose advert offers `udp:nat`,
is reached by a traversal: this node sends it an encrypted offer through
the Nostr relays, the peer answers, and both sides punch through their
NATs. This guide finds the step that failed. Most of the evidence is in
the two nodes' logs, so have access to both.

Setting traversal up is covered in
[enable-nostr-discovery.md](enable-nostr-discovery.md#when-the-node-is-behind-nat),
and how it works in
[fips-nostr-discovery.md](../design/fips-nostr-discovery.md#phase-3--offeranswer-signaling).
For a peer you reach in any other way, start with
[diagnose-reachability.md](diagnose-reachability.md).

## Find the failed attempt

On the node that dials:

```sh
sudo journalctl -u fips | grep -E 'NAT traversal|Retry connection'
```

Where the daemon does not log to the journal, search
[its log file](manage-daemon-logs.md#find-the-log) instead.

`Started Nostr UDP NAT traversal attempt` marks a dial that asks for a
traversal. It can repeat while an attempt is running, and then starts no
second one. The attempt ends in `Adopted NAT traversal socket` or in a
failure (one line in the log, wrapped here; npubs are shortened
throughout this guide):

```text
WARN fips::node::lifecycle: NAT traversal failed npub=npub1...
  error=signal timeout waiting for answer from npub1...
  consecutive_failures=1
```

The warning is given at most once per peer every
`node.rendezvous.nostr.warn_log_interval_secs` (300 s). Failures in
between are logged at debug. `error` says where to look:

| `error` | What happened | What to do |
| ------- | ------------- | ---------- |
| `signal timeout waiting for answer from <npub>` | The offer was sent and no answer came within `signal_ttl_secs` (120 s). | See [The peer never answers](#the-peer-never-answers). |
| `traversal attempt timed out for <npub>` | The peer answered, but no punch packet got through. | See [The punch fails](#the-punch-fails). |
| `protocol error: no-usable-addresses` | The peer answered that it has no address to offer: its own STUN query failed. | Check that the peer can reach its `stun_servers`. |
| `peer <npub> has no overlay advert` | No advert from the peer was found on this node's `advert_relays`. | Check that the peer runs with `advertise: true`, that the two nodes share an advert relay, and that `node.rendezvous.nostr.app` is the same on both. |
| `peer <npub> advert does not contain udp:nat endpoint` | The peer advertises, but not `udp:nat`. | On the peer, set `advertise_on_nostr: true` and `public: false` on its UDP transport. |
| `peer <npub> has no usable traversal relays` | None of the relays the peer can be signalled on is one this node is configured with, its own `dm_relays` included. | Check this node's `dm_relays`. |
| `protocol error:` with `expired-` or `future-dated-` in the reason | The offer or the answer was too old, or dated ahead of this node's clock. | Set the clocks of both nodes by NTP. |
| `nostr error: ...` | The relay client could not carry out the request; the rest is its own text. | Check the relay URLs in `advert_relays` and `dm_relays`. |

A peer configured with only `via_nostr: true` has no address until its
advert is found, so nothing is attempted before that. The sign is
`Retry connection initiation failed` with `no addresses known for
<npub>` in its `error`. Check the same things as for
`has no overlay advert`.

## The peer never answers

Read the log of the peer that should have answered.

**It dropped the offer because it does not list you.** This is the usual
cause. The peer logs, on one line:

```text
WARN fips::nostr::runtime: traversal offer dropped: sender is not a
  configured Nostr peer (node.rendezvous.nostr.policy: open answers any
  npub) sender_npub=npub1... suppressed=0
```

Under `policy: configured_only`, the default, and under `disabled`, a
node answers only the peers in its own `peers` list that have
`via_nostr: true` or a `udp` address of `nat`. The dialing node is told
nothing and sees only the timeout. On the answering node, add an entry
for the npub in `sender_npub`, or set `policy: open` if it is meant to
answer anyone; then restart it. The entry to add is shown in
[enable-nostr-discovery.md](enable-nostr-discovery.md#when-the-node-is-behind-nat).

The warning is given at most once a minute for all senders together, and
`suppressed` counts the offers dropped since the last one. A dropped
offer that did not get the warning is logged at debug, with the same
`sender_npub`.

**It refused the offer for another reason.** Some of these are logged
only at debug; see [Follow one attempt](#follow-one-attempt).

| Line on the answering node | Level | Meaning |
| -------------------------- | ----- | ------- |
| `rejected traversal offer`, `error=protocol error: future-dated-offer` | warn | The offer is dated more than 60 s ahead of this node's clock. Fix the clocks. |
| `rejected traversal offer`, `error=protocol error: oversized-offer` | warn | The offer's session id or nonce is over 128 bytes. A FIPS node's are about 30, so the sender is faulty or hostile. |
| `rejected traversal offer`, `error=protocol error: identity-mismatch` | warn | The offer names another sender than the key that sealed it. A FIPS node does not send one. |
| `failed to handle traversal offer`, `error=protocol error: expired-offer` | debug | The offer arrived too late: a slow relay, or clocks that differ. |
| `failed to handle traversal offer`, `error=replayed or duplicate session id: ...` | debug | A second copy of an offer already taken. The first copy is the one answered. |
| `failed to handle traversal offer`, `error=protocol error: seen-sessions-full` | debug | The memory of offers already seen is full, and new ones are refused until entries expire. See `seen_sessions_max_entries` in [configuration.md](../reference/configuration.md#nostr-rendezvous-noderendezvousnostr). |
| `failed to handle traversal offer`, `error=peer <npub> has no usable traversal relays` | debug | This node is configured with none of the relays it could answer on. |
| `rate-limited inbound traversal offer (max_concurrent_incoming_offers reached); offer dropped` | warn | This node is already handling as many offers as it may. |
| `inbound traversal signals shed before decrypt` | warn | Offers and answers are arriving faster than this node opens them. `shed` counts those dropped since start; the line is given each time the count doubles. |
| `traversal: incoming offer dropped, Node at capacity` | debug | This node is at `node.limits.max_peers`. |

**It logged nothing.** The offer did not arrive. Follow the attempt from
the sending side.

## Follow one attempt

Turn on the debug lines on both nodes:

```sh
sudo systemctl edit fips
# Add:
# [Service]
# Environment=RUST_LOG=info,fips::nostr=debug,fips::node::lifecycle=debug
sudo systemctl restart fips
sudo journalctl -u fips -f | grep -E 'fips::nostr|NAT traversal'
```

The second target gives the line that ends each attempt, with its
`error`, also when the warning is held back.

A traversal that works logs these `fips::nostr` lines, in this order.
Each has the `peer`, its npub shortened as `npub1abcd..wxyz`:

| Dialing node | Answering node |
| ------------ | -------------- |
| `traversal: initiator starting` | |
| `traversal: signal relays resolved against the client pool` | |
| `traversal: initiator STUN observed` | |
| `traversal: offer sent` | `traversal: offer received` |
| | `traversal: signal relays resolved against the client pool` |
| | `traversal: responder STUN observed` |
| `traversal: answer received` | `traversal: answer sent` |
| `traversal: initiator punch succeeded` | `traversal: responder punch succeeded` |

The first line missing on either side is the step that failed. Most lines
from the offer on carry a `session`, the same at both ends. It is only
the first eight characters of the session id, and attempts begun within
about 100 seconds of each other can share them, so match on `peer` and
the time as well.

When both nodes dial each other at once, one of the two attempts is
given up on purpose. The node that keeps its own logs `traversal:
responder session suppressed, our outbound initiator wins (smaller
addr)` and does not answer the other's offer.

### The offer or advert reached no relay

```text
DEBUG fips::nostr::runtime: publish reached no relay kind=21059
  event=4be1c07d relays=3
```

None of the `relays` relays took the event. The node counts a publish as
done all the same: the `traversal: offer sent` line still follows, with
the same `event`, and its `relays` is the number of relays the offer was
sent to, not the number that took it. The attempt then runs into the
signal timeout. `kind` says what was lost:

| `kind` | Event | Effect |
| ------ | ----- | ------ |
| `21059` | A traversal offer or answer | This attempt fails. A later one sends a new offer. |
| `37195` | This node's advert | Other nodes keep seeing the old advert, or none, until the next publish, at most `advert_refresh_secs` (1800 s) later. |
| `10050` | This node's inbox relay list | Peers use the last list a relay still holds, or, without one, their own `dm_relays`, and the relays in this node's advert. The list is published again after 24 hours. |

Check that the host can open a connection to each relay, that a firewall
or proxy does not block it, and that the relay takes events of that kind
without payment or registration. If at least one relay takes the event,
this line does not appear. An advert or inbox relay list whose publish
fails or times out as a whole is logged at warn instead.

### An event was refused for its signature

`nostr event refused: signature does not verify`, at debug, means a relay
delivered an advert (`kind=37195`) or an inbox relay list (`kind=10050`)
that the key in `claimed` did not sign. The node drops it as if no relay
had sent it. `nostr events refused for a signature that does not verify`,
at warn, gives the total in `forged` each time it doubles.

One such event does not stop a traversal while another relay has the
genuine one. If the count keeps rising, one of the configured relays is
passing on altered events: change `advert_relays` and `dm_relays` one at
a time to find it, since the line does not name the relay.

## The punch fails

`traversal attempt timed out` means the signalling worked and the UDP
path did not. The answering node logs `traversal: responder punch
failed`, at debug, for the same attempt. Compare `reflexive` in the
`STUN observed` lines of both nodes: it is the public address and port
that node offered.

- **`reflexive=-`**: that node's STUN query failed, so it had no public
  address to offer. `stun observation failed, falling back to LAN-only
  addresses`, on target `fips::nostr::stun`, gives the reason. Check that
  the node can send UDP to its `stun_servers` and that the names resolve.
- **Both have an address**: a NAT or firewall drops the punch packets.
  Each attempt uses a UDP socket of its own on a port the system picks,
  over IPv4, so a port-forward or firewall rule for the port in
  `bind_addr` does not help it. Allow outbound UDP from any local port,
  and the replies. A symmetric NAT at either end typically defeats hole
  punching whatever the rules.
- **Both have the same public address**: the nodes are behind one NAT,
  and many NATs do not pass traffic from inside back to their own public
  address. Set `node.rendezvous.nostr.share_local_candidates: true` on
  both, or use [LAN discovery](enable-nostr-discovery.md#find-peers-on-the-local-network).

`traversal: punch candidates refused` means the peer offered an address
this node does not send to. It is a warning, at most once a minute, when
the peer offered an address that can never be punched, such as a loopback
or a carrier-NAT (100.64.0.0/10) address; `sample` shows the first. More
of the same within that minute is logged at debug. Any other refusal is
at debug too and is ordinary, such as a private address on a network this
node is not on.

Where the NATs cannot be punched, give one of the nodes a public UDP or
TCP endpoint, or link both to a node that has one. They then reach each
other through it.

`Adopted NAT traversal socket` with no peer afterwards means the punch
worked and the link handshake over it did not. Continue with
[read-handshake-and-rekey-logs.md](read-handshake-and-rekey-logs.md).

## Read the failure streak and the cooldown

After `failure_streak_threshold` failures in a row (5), the node stops
dialing a peer that it can reach only by traversal, for
`extended_cooldown_secs` (1800 s). A peer with another address that this
node can dial is still dialed there, and the traversal is tried again
with it.

The failure that starts the cooldown is often within
`warn_log_interval_secs` of the last warning. It is then logged only at
debug, without the time left. A `NAT traversal failed` warning from the
threshold on has the seconds left in `cooldown_secs`. To see whether a
peer is being held back, read the retry schedule:

```sh
fipsctl show routing |
  jq '.retries[] | {display_name, retry_count, retry_after_ms}'
```

`retry_after_ms` is a Unix time in milliseconds, and moves to the end of
the cooldown.

The streak itself is in `fipsctl show peers`, which lists only linked
peers. So it shows the record of a peer you reached in another way, and
nothing for a peer that has no link:

```sh
fipsctl show peers |
  jq '.peers[] | {display_name, nostr_traversal}'
```

Compare `cooldown_until_ms` with the current time: `in_cooldown` stays
`true` after the cooldown has run out. A `last_observed_skew_ms` near or
above 60000, either way, is a clock problem. The fields, and everything
that resets them, are in
[control-socket.md](../reference/control-socket.md#nostr-traversal-state).

A cooldown holds back only this node's own dials. An offer from the peer
is still answered, and a traversal that succeeds from either side ends
the cooldown. To try once more without waiting, after fixing the cause:

```sh
fipsctl connect <peer> nat udp
```

If that attempt fails too, the cooldown starts over.

`Datagram from the traversed peer's address carried another FMP version;
suppressing re-traversal`, at warn, means that the two nodes run
different link protocol versions, `peer_version` and `our_version`, and
cannot link while they do. Open discovery then does not queue the peer
again for `protocol_mismatch_cooldown_secs` (24 hours). A peer in the
`peers` list is still retried, and the line can appear again after each
traversal that gets through. Upgrade the older node, then restart this
one.

## See also

- [enable-nostr-discovery.md](enable-nostr-discovery.md): the
  configuration for each scenario
- [fips-nostr-discovery.md](../design/fips-nostr-discovery.md): the
  design, with its limits and defaults
- [nostr-events.md](../reference/nostr-events.md): the advert, offer,
  answer and inbox relay list on the wire
- [configuration.md](../reference/configuration.md#nostr-rendezvous-noderendezvousnostr):
  every `node.rendezvous.nostr.*` setting
