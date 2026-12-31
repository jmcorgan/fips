# Read Handshake and Rekey Logs

When a link between two nodes does not come up, drops, or stops
decrypting, the two nodes' debug logs show what each end did with each
handshake message. This guide turns the lines on, matches one node's
lines with the other's, and explains the ones that matter. It covers the
link between two direct peers, not the end-to-end sessions that run over
it.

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
| `msg1_sidx` | The session index the initiator chose, 8 hex digits. | Yes. |
| `our_index`, `their_index` | The index each end chose for the session. | Swapped: this node's `our_index` is the peer's `their_index`. |
| `transport_id`, `remote_addr` | Where the message arrived, or was sent. | No: each end names its own transport and the other's address. |
| `link_tid`, `link_addr`, `same_path` | The transport and address the link was on when a msg1 arrived, and whether the msg1 came in there. | No. |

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
  link_id=link:12 our_index=5f0c2a91 bytes=114
DEBUG fips::node::handlers::handshake: Outbound handshake completed
  peer=server link_id=link:12 their_index=c83e1b07
DEBUG fips::node::handlers::handshake: Connection promoted to active peer
  peer=server ... direction=outbound msg1_sidx=5f0c2a91 msg1_dg=9c41d7e0
  epoch=3ab0f1c2
INFO fips::node::handlers::handshake: Peer promoted to active peer=server

On the answering node:
DEBUG fips::node::handlers::handshake: Connection promoted to active peer
  peer=laptop ... direction=inbound msg1_sidx=5f0c2a91 msg1_dg=9c41d7e0
  epoch=3ab0f1c2
```

The lines about sending, resending and timing out carry only the
`link_id`, not the `peer`. Take it from `Connection initiated`, which has
both, and search for the two together:

```sh
sudo journalctl -u fips | grep -wE 'peer=<name>|link_id=link:12'
```

A peer dialed at several addresses has one `link_id` for each. Then find
where a failing dial stops:

- **The dialing node logs `Resent handshake msg1`, then `Handshake
  connection timed out`**: no usable answer came back within
  `node.rate_limit.handshake_timeout_secs` (30 s). Look on the answering
  node for its `our_index`, as `msg1_sidx`. If the answering node shows a
  promotion, its answer was lost on the way back. If it shows a refusal,
  see the next section. If it shows nothing, the msg1 did not arrive or
  was dropped without a line.
- **`Failed to send handshake message`**, at warn: the local transport
  refused the send. `error` says why.
- **Both nodes promote with different `epoch` values**: the two dialed
  each other at once. That is normal, and settled at once: one node logs
  `Cross-connection: swapped to outbound session (our outbound wins)`,
  the other `Cross-connection: keeping inbound session and original
  their_index (peer outbound wins)`, and those two lines have the same
  `epoch`.

## Find why a handshake was refused

These lines are on the node that received the msg1, at debug unless
marked. A refused msg1 gets no reply, so the dialing node sees only the
timeout. If this node does not list the sender, search for the text of
the line, since `peer` is then not the npub.

| Line | Meaning |
| ---- | ------- |
| `Rejected peer by ACL` (warn) | The peer ACL denies the node in `npub`, which is given in full. |
| `Failed to process msg1` | The msg1 could not be read. The dialing node most often has the wrong npub for this one, since a msg1 is encrypted to the npub it is meant for. No `peer` field. |
| `Silent-dropping Msg1 at max_peers cap (early gate; no Msg2 sent)` | This node is at `node.limits.max_peers`. |
| `Msg1 rate limited` | Too many handshakes at once (`refused_by=pending_limit`) or too fast (`refused_by=rate_limit`), from all senders together. No `peer` field. |
| `Msg1 from a peer whose recent sessions carried no frame, refusing during its back-off` | See [A link that goes dead](#a-link-that-goes-dead). |
| `Refused a peer barred after a redial loop` | The peer's redials kept replacing its link, and it is barred for `remaining_s` more seconds. `Redial loop detected`, at warn, says when that began and why. `fipsctl acl unbar <peer>` clears it. |
| `Rekey msg1 received but already have pending session, dropping` | See [Follow a rekey](#follow-a-rekey). |
| `Msg1 answered or refused before, dropping the copy` | A copy of a msg1 already dealt with. A few are normal when a peer dials several addresses at once. |
| `Same-epoch msg1 off the established link while that link is up, dropping` | Something dialed as the peer from another address while its link works. |

A transport that takes no new peers (`accept_connections: false` or
`outbound_only: true`) refuses without a line, and is counted under
`bad_state`. The refusals in the table are counted too, all but
`Msg1 rate limited`: there the log line is the only sign, and its
`suppressed` is the number of lines left out before it. To read the
counters:

```sh
fipsctl stats metrics | jq '.handshake'
```

The counters are described in the
[metrics reference](../reference/metrics.md#handshake).

## Follow a rekey

A link replaces its session about every two minutes
(`node.rekey.after_secs`, 120 s) while it goes on carrying traffic. The
node that starts it is the initiator. A rekey that works leaves these
lines, in this order:

| Node | Line | Fields to match |
| ---- | ---- | --------------- |
| Initiator | `Rekey initiated, sent msg1 on existing link` | |
| Responder | `Sent rekey msg2 response` | `epoch` of the new session, `msg1_dg` |
| Initiator | `Rekey completed (initiator), pending K-bit cutover` | the same `epoch` |
| Initiator | `Rekey cutover complete (initiator), K-bit flipped` | the same `epoch` |
| Responder | `Peer new-epoch frame authenticated, K-bit flip promoting new session` | the same `epoch` |

A rekey that fails costs nothing by itself: the old session stays in use
and another rekey follows. These lines say how one ended early:

| Line | Meaning |
| ---- | ------- |
| `FMP rekey aborted: msg1 unconfirmed after max retransmissions, abandoning cycle` | No answer came. Look for a refusal on the peer; with none, the messages are being lost. |
| `Dual rekey initiation: we win (smaller addr), dropping their msg1`, and on the other node `Dual rekey initiation: we lose (larger addr), abandoning ours` | Both started at once and one gave way. Normal. |
| `Rekey msg1 received but already have pending session, dropping` | This node has a finished rekey that is waiting for the peer to move to it, so it refuses another. `held_dg` names the msg1 it answered and `pending_age_s` its age. |
| `Rekey pending session retired: the initiator never adopted it` | That wait ran out. The next rekey is answered again. |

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
| `slot` | Which session that index names: `current`, `previous` (replaced by a rekey and still draining), `pending-responder` or `pending-initiator` (a rekey not yet cut over), or `none`. |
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
  the session began. The peer never got this node's answer, its frames do
  not get through, or it is on another session.
  `last_heard`: the last frame came under the session a rekey had
  replaced.
- `since_cutover_ms` is the time since the last rekey, `none` before the
  first. A value close to `basis_age_ms` means the link went quiet at the
  rekey: follow that rekey on both nodes.
- `prev_slot_frames` counts the frames that arrived under the old session
  after that rekey. Above zero, the peer was slow to move or never did.

A session removed without one readable frame counts against the peer.
From the third in a row, the node refuses the peer's handshakes for a
while, and logs when that starts:

```text
DEBUG fips::node::settle::exec::remove: Session ended without a frame,
  refusing the peer's msg1s at this epoch peer=server
  startup_epoch=8d10e2b7c5f39a46 silent=3 refuse_s=30 prior_refused=0
```

`silent` is the number in a row and `refuse_s` the length of the
refusal, which doubles each time up to 10 minutes. The peer's msg1s
arrive and nothing follows them, so either this node's answers do not
reach the peer or the peer's frames do not reach this node: check the
firewall and NAT in both directions, and whether the peer logs `Outbound
handshake completed`. The first frame that arrives ends the count. The
rule is described under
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
