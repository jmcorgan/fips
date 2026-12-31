# Read Handshake and Rekey Logs

When a link between two nodes does not come up, drops, or stops
decrypting, the two nodes' debug logs show what each end did with each
handshake message. This guide turns the lines on, matches one node's
lines with the other's, and explains the ones that matter. It covers the
link between two direct peers, not the end-to-end sessions that run over
it.

A handshake has three messages. The dialing node sends msg1, which says
nothing about who it is. The answering node replies with msg2, which
carries its key, and the dialing node finishes with msg3, which carries
its own. So the answering node knows its peer only from msg3 on, and its
lines about a msg1 name no peer.

Start with [diagnose-reachability.md](diagnose-reachability.md) if you do
not yet know that a link is at fault. How the handshake and the rekey
work is in [fips-mesh-layer.md](../design/fips-mesh-layer.md#peer-authentication).

## Turn on the debug lines

On both nodes:

```sh
sudo systemctl edit fips
# Add:
# [Service]
# Environment=RUST_LOG=info,fips::node::handlers=debug,fips::node::dataplane=debug,fips::node::settle=debug,fips::node::lifecycle=debug
sudo systemctl restart fips
sudo journalctl -u fips -f | grep 'peer=<name>'
```

`<name>` is what this node calls the peer: its name in the hosts file or
its `alias`, otherwise its npub shortened as `npub1abcd...wxyz`. A node
that this one neither lists nor holds a link or session with is shown by
the start of its node address instead, as `3fa2b1c4...`. A few lines,
noted below, carry no `peer`.

The restart ends every link of the node, so a fault that only shows on an
old link has to be waited for again. Remove the setting when you are
done.

Keep both clocks on NTP: the timestamps are what orders the lines of two
nodes.

## Match the two ends

| Field | What it is | Same at both ends? |
| ----- | ---------- | ------------------ |
| `epoch` | The first four bytes of the session's handshake hash, 8 hex digits. It names one link session. | Yes, unless a handshake message was altered on the way. |
| `msg1_dg` | The first four bytes of a digest of a msg1, 8 hex digits. It names one handshake attempt; a resend of the msg1 has the same one. | Yes, unless the msg1 was altered on the way. |
| `msg1_sidx` | The session index the dialing node chose, 8 hex digits. | Yes. |
| `our_index`, `their_index` | The index each end chose for the session. | Swapped: this node's `our_index` is the peer's `their_index`. |
| `transport_id`, `remote_addr` | Where the message arrived, or was sent. | No: each end names its own transport and the other's address. |
| `link_id` | One handshake or link of this node. | No: each node counts its own. |
| `link_tid`, `link_addr` | The transport and address the link was on when the peer was removed. | No. |

An absent value reads `none`.

Two kinds of line use `epoch` for something else. In a line about a peer
restart, and in `startup_epoch`, it has 16 hex digits and names one run
of the peer's daemon. In the `FSP` lines, which are about end-to-end
sessions, it is a plain number that means nothing outside this node.

If both nodes hold a link to each other but, outside a rekey, with
different `epoch` values, look at whether the link carries traffic:

- **It does not.** The nodes are on different sessions, and each drops
  what the other sends. The link then ends at the link-dead timeout of
  one end and is dialed again.
- **It does.** The nodes are on one session, and a handshake message was
  altered between them. The first byte of the ephemeral key in a msg1 or
  msg2 is not authenticated, so a handshake completes with that byte
  changed, with the same keys at both ends but different `epoch` values.
  If it was the msg1's, `msg1_dg` differs too. Match the two nodes' lines
  by their session indices instead: one's `our_index` is the other's
  `their_index`.

## Follow a handshake

A dial that works leaves these lines (shortened, and wrapped where long):

```text
On the dialing node:
DEBUG fips::node::lifecycle: Connection initiated peer=server
  transport_id=transport:1 remote_addr=192.0.2.10:2121 link_id=link:12
  our_index=5f0c2a91
DEBUG fips::node::lifecycle: Sent Noise handshake message 1 (wire format)
  link_id=link:12 our_index=5f0c2a91 bytes=41
DEBUG fips::node::handlers::handshake: Sent msg3, outbound handshake
  completing peer=server link_id=link:12 their_index=c83e1b07 ...
DEBUG fips::node::handlers::handshake: Outbound handshake completed
  peer=server link_id=link:12 their_index=c83e1b07
DEBUG fips::node::handlers::handshake: Connection promoted to active peer
  peer=server ... direction=outbound msg1_sidx=5f0c2a91 msg1_dg=9c41d7e0
  epoch=3ab0f1c2
INFO fips::node::handlers::handshake: Peer promoted to active peer=server

On the answering node:
DEBUG fips::node::handlers::handshake: Sent msg2 response link_id=link:7
  our_index=c83e1b07 their_index=5f0c2a91 ...
DEBUG fips::node::handlers::handshake: Connection promoted to active peer
  peer=laptop link_id=link:7 ... direction=inbound msg1_sidx=5f0c2a91
  msg1_dg=9c41d7e0 epoch=3ab0f1c2
```

On the dialing node, the lines about sending the msg1, resending it and
timing out carry only the `link_id`, not the `peer`. Take it from
`Connection initiated`, which has both, and search for the two together:

```sh
sudo journalctl -u fips | grep -wE 'peer=<name>|link_id=link:12'
```

On the answering node, find the handshake by the dialing node's
`our_index`, which is the `their_index` of `Sent msg2 response`. The
`link_id` there leads to the rest.

A peer dialed at several addresses has one `link_id` for each. Then find
where a failing dial stops:

- **The dialing node logs `Resent handshake msg1`, then `Handshake
  connection timed out`**: no usable answer came back within
  `node.rate_limit.handshake_timeout_secs` (30 s). If the answering node
  shows `Sent msg2 response` for it, the answer was lost on the way back
  or was not accepted: see
  [the lines on the dialing node](#on-the-dialing-node). If it shows a
  refusal, see the next section. If it shows nothing, the msg1 did not
  arrive or was dropped without a line.
- **The dialing node promotes the peer and the answering node never
  does**: the dialing node is done once its msg3 is sent, and does not
  learn what became of it. If the answering node shows a refusal, see the
  next section. If it shows only `Sent msg2 response`, and after the
  timeout `Stale handshake connection timed out` with that `link_id`, the
  msg3 was lost. Meanwhile it logs the dialing node's frames as `Unknown
  session index, dropping`. The dialing node removes the peer at its
  [link-dead timeout](#a-link-that-goes-dead).
- **`Failed to send handshake message`**, **`Failed to send msg3`** or,
  on the answering node, **`Failed to send msg2`**, all at warn: the
  local transport refused the send. `error` says why.
- **Both nodes promote with different `epoch` values**: the two dialed
  each other at once. That is normal, and settled at once: one node logs
  `Cross-connection: swapped to outbound session (our outbound wins)`,
  the other `Cross-connection: keeping inbound session and original
  their_index (peer outbound wins)`, and those two lines have the same
  `epoch`.

## Find why a handshake was refused

All lines are at debug unless marked.

### On the answering node

A handshake refused at msg1 gets no answer, so the dialing node sees only
the timeout. These lines have no `peer`; match `remote_addr`.

| Line | Meaning |
| ---- | ------- |
| `Msg1 rate limited` | Too many handshakes at once (`refused_by=pending_limit`) or too fast (`refused_by=rate_limit`), from all senders together. |
| `Msg1 refused by the settlement core before any crypto` with `reason=Full` | `node.limits.max_pending_inbound` handshakes are waiting for their msg3. |
| `Failed to process msg1` | The msg1 could not be read. |

One refused at msg3 has been answered, so the dialing node has already
promoted the peer. It is told of the refusal only by the peer ACL;
otherwise its link stays silent until the link-dead timeout. If this node
does not list the sender, search for the text of the line, since `peer`
is then not the npub.

| Line | Meaning |
| ---- | ------- |
| `Rejected peer by ACL` (warn) with `context=inbound_handshake` | The peer ACL denies the node in `npub`, which is given in full. The dialing node logs `Peer sent disconnect notification` with `reason=Other`. |
| `Rejecting inbound connection at max_peers cap (no promotion)` | This node is at `node.limits.max_peers`, which is `max`. |
| `Leaf node rejecting additional peer (single-peer enforcement)` (info) | This node is a leaf and already has its one peer. |
| `Msg3 from a peer whose recent sessions carried no frame, refusing during its back-off` | See [A link that goes dead](#a-link-that-goes-dead). |
| `Epoch mismatch dampened, dropping msg1` | The sender's daemon was restarted, but this node heard its previous run less than 15 s ago, or accepted another restart of it in that time. A later dial gets through. |
| `Unreadable msg3, keeping the pending leg` | The msg3 was damaged or forged. The handshake goes on waiting for a good one. No `peer` field. |
| `No pending inbound or rekey state for msg3` | The msg3 names no handshake this node has open: it came after the timeout, or is a copy. No `peer` field. |
| `FMP negotiation failed` (warn) | The two nodes cannot link as they are configured, or the sender's negotiation data is bad. `error` says which. No `peer` field. |

A transport that takes no new peers (`accept_connections: false` or
`outbound_only: true`) refuses the msg1 without a line, and is counted
under `bad_state`.

### On the dialing node

The dialing node learns at msg2 who answered.

| Line | Meaning |
| ---- | ------- |
| `msg2 answered by a different static than the one dialed, keeping the handshake attempt` | Another node answered: the address is not the peer's, or the npub is wrong. `dialed` and `learned` are the two node addresses. |
| `msg2 did not authenticate, keeping the handshake attempt` | The answer was damaged or forged. |
| `Rejected peer by ACL` (warn) with `context=outbound_handshake` | This node's own peer ACL denies the node that answered. |
| `FMP negotiation failed` (warn) | As on the answering node. |

After the first two the dial goes on waiting for the right answer until
it times out.

### The counters

The refusals in the three tables are counted too, all but `Msg1 rate
limited`: there the log line is the only sign, and its `suppressed` is
the number of lines left out before it. To read the counters:

```sh
fipsctl stats metrics | jq '.handshake'
```

They are described in the
[metrics reference](../reference/metrics.md#handshake).

## Follow a rekey

A link replaces its session about every two minutes
(`node.rekey.after_secs`, 120 s) while it goes on carrying traffic. The
node that starts it is the initiator. A rekey uses the same three
messages as a dial, and the responder learns only from msg3 that it is
one. A rekey that works leaves these lines:

| Node | Line | Fields to match |
| ---- | ---- | --------------- |
| Initiator | `Rekey initiated, sent msg1 on existing link` | |
| Responder | `Sent msg2 response` | No `peer` field. `their_index` is the initiator's `new_our_index` below |
| Initiator | `rekey-msg2 initiator: pending session set, awaiting K-bit cutover` | `epoch` of the new session, `new_our_index`, `new_their_index` |
| Responder | `rekey-msg3 responder: pending session set, awaiting K-bit cutover` | the same `epoch`, the indices swapped |
| Initiator | `Rekey cutover complete (initiator), K-bit flipped` | the same `epoch` |
| Responder | `Peer new-epoch frame authenticated, K-bit flip promoting new session` | the same `epoch` |

A rekey that fails costs nothing by itself: the old session stays in use
and another rekey follows. These lines say how one ended early:

| Line | Meaning |
| ---- | ------- |
| `FMP rekey aborted: msg1 unconfirmed after max retransmissions, abandoning cycle` | No usable answer came. Look on the peer for `Sent msg2 response` or `Msg1 rate limited`; with neither, the messages are being lost. |
| `Dual rekey initiation: we lose (larger addr), abandoning ours` | The peer's rekey completed while this node's was still waiting for its msg2, so this node's gave way. Normal, whichever node's address is larger. |
| `Dual rekey initiation: we win (smaller addr), keeping ours and releasing the peer's` | Both rekeys completed at once, and this node's is the one kept. Normal. |
| `Rekey msg2 did not authenticate, keeping the rekey cycle` | The answer was damaged or forged. The rekey goes on waiting for a good one. |
| `rekey-msg2 initiator: learned static is not the established peer, keeping current session` (warn) | A node other than the peer answered the rekey's msg1. The rekey goes on waiting for the peer's answer. |
| `Resent msg2 for duplicate handshake (same epoch)` | The peer's msg3 asks to rekey a session this node does not hold, so there is nothing to replace. Compare the `epoch` values of the two nodes. |
| `Rekey pending session retired: the initiator never adopted it` | This node answered a rekey and the peer never moved to the new session. The next rekey is answered again. |

The few rekey faults that are logged at warn are listed under
[Operator Visibility](../design/fips-mesh-layer.md#operator-visibility).

## Read a decryption failure

A frame that names a session of this node but does not decrypt is logged
at debug as `Decryption failed` or, where a decrypt worker opened it, as
`Worker FMP AEAD decryption failed`. Shortened:

```text
DEBUG fips::node::dataplane::encrypted: Decryption failed peer=server
  counter=48213 error=decryption failed receiver_idx=c83e1b07 ...
  kbit_frame=false trial=not-run-no-pending slot=previous kbit_ours=true
  epoch=77e20d4c prev_epoch=3ab0f1c2 pending_epoch=none
```

| Field | Meaning |
| ----- | ------- |
| `receiver_idx` | The index the frame names, one this node chose. |
| `slot` | Which session that index names: `current`, `previous` (replaced by a rekey and still draining), `pending` (a rekey not yet cut over), or `none`. |
| `epoch`, `prev_epoch`, `pending_epoch` | The current, previous and pending sessions this node holds. |
| `counter` | The frame's counter in its session. |
| `kbit_frame`, `kbit_ours` | The key-epoch bit of the frame, and this node's own. |
| `trial` | Whether the frame was tried on the pending session. Only on the first of the two lines. |
| `error` | `decryption failed`, or `replay detected` for a counter already seen or too old. Only on the first of the two lines. |

Look up the `epoch` values in the peer's log. If the peer never logged
the `epoch` that `slot` points at, the two ends disagree about the
session, unless a handshake message was altered on the way (see
[Match the two ends](#match-the-two-ends)). If it did, frames are being
damaged on the way or did not come from the peer. A few `replay detected`
failures are normal on a network that duplicates packets. A decrypt
worker logs no replays: it only counts them, in `replay_suppressed` in
`fipsctl show peers`.

Twenty failures in a row on one path stop these lines for that path until
a frame decrypts there, and may raise
[a warning](diagnose-path-switching.md#excessive-decryption-failures-peer-kept).

`Unknown session index, dropping` is a frame for a session this node no
longer holds; it has `receiver_idx` and `remote_addr` but no `peer`. A
few follow a rekey or a removed peer. A steady stream from a peer's
address means the peer is still on a session this node has dropped, and
lasts until the peer's own link-dead timeout.

## A link that goes dead

A peer that has sent nothing readable for `node.link_dead_timeout_secs`
(30 s) is removed. This is a debug line:

```text
DEBUG fips::node::handlers::mmp: Removing peer: link dead timeout
  peer=server timeout_secs=30 basis=last_recv basis_age_ms=30412
  since_cutover_ms=71904 kbit_ours=true prev_slot_frames=0
  link_tid=transport:1 link_addr=192.0.2.10:2121
```

- `basis` is what the silence was measured from. `last_recv`: the peer
  was heard and then stopped. `session_start`: nothing has arrived since
  the session began. The peer's frames do not get through, or it is on
  another session. If this node dialed the link, the peer may also have
  refused the msg3 or never got it.
  `last_heard`: the last frame came under the session a rekey had
  replaced.
- `since_cutover_ms` is the time since the last rekey, `none` before the
  first. A value close to `basis_age_ms` means the link went quiet at the
  rekey: follow that rekey on both nodes.
- `prev_slot_frames` counts the frames that arrived under the old session
  after that rekey. Above zero, the peer was slow to move or never did.

A session the peer dialed that is removed without one readable frame
counts against the peer. From the third in a row, the node refuses the
peer's handshakes for a while, and logs when that starts:

```text
DEBUG fips::node::settle::exec::remove: Session ended without a frame,
  refusing the peer's handshakes at this epoch peer=server
  startup_epoch=8d10e2b7c5f39a46 silent=3 refuse_s=30 prior_refused=0
```

`silent` is the number in a row and `refuse_s` the length of the
refusal, which doubles each time up to 10 minutes. The peer's handshakes
complete, so messages do pass in both directions, and yet no frame
follows them. Check for a firewall or NAT that cuts the flow off after
its first packets, and what the peer logs after `Outbound handshake
completed`. The first frame that arrives ends the count. The rule is
described under
[Reconnection](../design/fips-mesh-layer.md#reconnection).

Two other endings are logged at info: `Peer sent disconnect
notification`, with the peer's `reason`, and a line starting `Peer
restart detected`, when a rekey or this node's own dial shows that the
peer's daemon was restarted. A restart that shows in the peer's own dial
is logged at debug.

## Lines that were left out

Repeated lines are cut short, so count them before you draw a conclusion
from how often one appears:

- **The same outcome for one peer.** The first three lines of a kind are
  logged in each session, then `Suppressing repeated handshake lines for
  this peer` with the `kind`, then none. `Suppressed repeated handshake
  lines` gives the number left out, by kind, when a later session logs
  another such line or the peer is removed. For handshakes refused during
  the back-off it has one field, `refused`.
- **Replays.** After three, `Suppressing further replay detection
  messages`. `replay_suppressed` in `fipsctl show peers` keeps counting.
- **Lines about senders that are not authenticated**, such as `Msg1 rate
  limited` and `Unknown session index, dropping`. After ten at once the
  whole node logs one a second. `suppressed` on the next line is the
  number left out before it.

## See also

- [fips-mesh-layer.md](../design/fips-mesh-layer.md): the handshake,
  reconnection, rekey and liveness rules behind these lines
- [metrics.md](../reference/metrics.md#handshake): the counters behind
  the refusals
- [cli-fips.md](../reference/cli-fips.md#log-targets): log targets and
  `RUST_LOG`
- [diagnose-path-switching.md](diagnose-path-switching.md): links with
  more than one path
- [diagnose-nostr-traversal.md](diagnose-nostr-traversal.md): when the
  peer is reached through a NAT traversal
