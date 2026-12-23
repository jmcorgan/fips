# crates/fips-core/src/proto/settle/model

A reference model of peer settlement. It reads an abstract history of what
one node saw of one peer identity and says what that node does: each
msg1's class (FRC-1201 Section 5.7), whether a restart gate refused it
(Section 5.5), the reply, the peer change, the connections the change
closes (Section 5.6's close clause), and which `(transport, address)` each
live link still needs. The settlement core's tests are compared with it.

It is written from FRC-1201 Sections 5.5 to 5.8, with Sections 3.3,
5.3, 6.4, 7.3, 7.4 and 7.5, and the local rules only, by an author who
had not read the handshake code, so the code's choices do not leak into
it. When the code and the model disagree,
ask in order: does the model misread the FRC, does the code break it, or
does a local rule below decide it.

## Files

- `mod.rs`: the module doc and declarations.
- `history.rs`: the events (`Event`) and the values they carry. A
  handshake is named by its msg1's ephemeral (`Hs`), which both ends know;
  a msg1's exact bytes are named separately (`Bytes`).
- `judge.rs`: `Judge`, one node's view of one peer, and `Step`, what one
  event did. Each FRC rule's outcome is one line with the rule's number
  beside it.
- `tests/`: table tests, one per FRC rule and local rule value. See its
  README.

## Local rules

Where FRC-1201 is silent, or leaves the choice to the node, the model
follows a named rule (`judge::LocalRule`). Each says what it decides:

- `LateSecondDial`: a node whose own later dial is answered while it holds
  the peer on a link it dialed moves onto the new session, but keeps the
  session it moved off until the peer's first authenticated frame shows
  which one to keep. FRC-1201 Section 5.6 ("A held link this node
  dialed") moves the peer as the node that keeps its outbound handshake
  does, discarding the session it moved off; the model departs from this
  by keeping a fallback.
- `StoredLate`: a responder leg whose stored msg2 is sent after the peer
  is already held through another link resends that msg2 and installs
  nothing. The FRC says to install once a send succeeds, and is silent on
  a peer already held by then.
- `DampenerStamp`: which accepted restarts and replacements stamp the
  dampener the gates' ceiling counts from. FRC-1201 Sections 5.5, 5.6 and
  5.7 count each of these as accepted for the ceiling: a restart
  candidate's install, a replacement, a redial's replacement, an adoption,
  and the larger node's install of a crossing restart candidate at its
  msg2. The model stamps every adoption, which keeps a heard peering, and
  each of the others only where it ends a heard peering, a local choice
  of when to refuse between the floors and the ceiling (Section 5.5).
  The FRC is silent on a restart found at this node's own msg2 or in a
  rekey msg2 with the link kept, and the model stamps neither.
- `AgedLink`: this node's own dial, sent on the peer's established link
  once that link was old enough to rekey, completes while the peer is
  held. The peer will have read that msg1 as a rekey. This case is
  left undecided, so the model sets `Step::open` and changes nothing;
  no test asserts an outcome for it.
- `BetweenFloors`: between the gates' floors and their ceiling the FRC
  lets a node refuse or accept; the model refuses there only while the
  dampener holds.
- `RecordScope`: the msg1 record of rules 3.2 and 4.3 holds the setup
  msg1's ephemeral and every msg1 of the epoch on record answered or
  refused under rules 3 and 4, for the life of the peering; a new peering
  starts a new record, which holds besides every msg1 put off at its epoch
  before (`FloorPutsOff`, `CandidateFirst`, and `DeferredRedial` beside a
  rekey). The core carries the whole record over; `cmp.rs` names that
  difference.
- `SessionAge`: `REKEY_MIN_SESSION_AGE`, which a node chooses between 10 s
  and 30 s, is 10 s by default (`Params::sessionage`).
- `DeferredRedial`: the choices FRC-1201 Section 5.7 leaves to the node
  for a redial and a candidate peering. A redial or a restart is declined
  while another candidate of the identity younger than the unheard floor
  is held, and one that first arrives beside a candidate younger than 2.5 s
  (`Params::putoff`) until that long after it was first declined (the
  `Slot` refusal, one form of Section 5.7's decline): the peer may hold the
  candidate's answer, and answering the second would discard it. A redial
  that meets a responder pending under 2.5 s old is put off in the same way,
  until 2.5 s after it was first declined, joins the record, and is a copy once
  the pending is cut over: the peer may hold the pending's answer. A redial is
  declined while the dampener holds (Section 5.5, "A redial is not held by the
  floors"). An answered redial's msg1 joins the record, and a declined one's
  does not. A candidate no frame proves is dropped at its timeout.
- `PendingRefuses`: a fresh msg1 read while this node holds a responder
  pending is discarded and joins the record, and the pending is kept until
  the peer's frame adopts it or its hold ends. FRC-1201 Section 5.7, rule
  4.2, answers such a msg1 as the peer's rekey, its pending displacing the
  one held. The model departs from this because the responder cannot tell
  whether the peer has read the msg2 already sent: one that has cuts over
  to a session this node would have given up. Rule 4.2 stands as written
  for the arming msg1's resend, for copies, and for every msg1 under this
  node's own completed rekey.
- `FloorPutsOff`: a msg1 that only the first floor refused (the peering
  unheard and younger than 1 s) is put off. It joins the record, and a
  resend of it from the same transport and address is judged again by rule
  3.3 and every gate once 2.5 s (`Params::putoff`) have passed since that
  first refusal, while the peering is still not heard from; otherwise the
  resend is a copy (rule 3.2). The wait goes on where another msg1 replaces
  the peering meanwhile, and the put-off ends with the handshake timeout.
  FRC-1201 Section 5.7, rule 3.3, makes every resend of a refused replacement a
  copy. The model departs from this because the responder cannot tell whether
  the peer read the answer that set the peering up: one that never did has no
  other way in than its msg1 on another path.
- `CandidateFirst`: a msg1 that would be answered as the peer's rekey (rules
  4.4 and 4.5) or as a replacement (rule 3.3), read while a candidate peering
  answered under 2.5 s ago is held, is put off. It joins the record, and a
  resend is judged again once 2.5 s have passed since it was first put off,
  whatever candidate is held then, and not before, though the candidate may be
  older than that by then; it is a copy once the candidate is installed, in the
  new peering's record too. If the link is declared dead while the msg1 waits,
  it waits on under the next peering, which judges it once, after its own 2.5 s,
  while that peering is unheard, and takes it for a copy from then on. FRC-1201 Section 5.7 answers such a msg1. The model
  departs from this because the peer may have read the candidate's answer, and
  the first frame under either answer discards the other. The step's class is
  `Pending`, which the node's refusal reports.
- `RedialLoop`: a redial swap whose
  interval since the peering's install showed a split session (no session
  frame of the peer readable, `Event::Session`, and one over its own link
  unreadable more than 5 s after the install) extends the identity's chain
  of swaps at one epoch when the last is within 10 minutes; any other redial
  swap starts the chain again, and an adoption ends it. The proof that would
  make the chain four long is refused: the peer is removed with a
  `Disconnect`, its links closed by the close rule, this node's dials to it
  given up, and the identity barred for 30 minutes, its msg1s, dials and
  their msg2s refused. A second trigger, in the same
  rule: six redial swaps at one epoch, each proven from another
  transport than the one the peer is held on and each within 10 minutes of
  the last, trip the same bar whatever the session frames show; a swap from
  the held transport, an adoption or a bar starts that count again, and a
  frame, a move or a removal does not. The model holds one path per link,
  so the held transport is the current address's; the core reads every
  transport the held link is on, which is the same on a single-path link.
  FRC-1201 Section 5.7 lets a node decline redials to bound how often one
  identity's peering moves (with Section 5.5's last paragraph), and
  Section 5.2 lets it end a link whose peer it no longer accepts; the
  counts, the window and the bar are the model's.

Keeping the replaced link's connection, at a replacement, a restart's
install and a redial's install in place of the held peering, is a choice
FRC-1201 Section 5.7 ("The connection of a replaced link") leaves to the
node. The model keeps it.

## Where the peer is

FRC-1201 Section 6.4 ("The peer's address") says where a held peer is:
the source of the most recent authenticated frame from it that arrived
on the transport of its link. Section 5.3 sets it at an install, from
the msg1 or msg2 the peer is installed from, and a frame on another
transport moves nothing (Section 4.3). A link of one path is that rule.
The multipath v1 draft extends it: the model holds the peer where the
path bundle of its link sends to it, as the node does, and the bundle
moves it three ways, which the model follows (multipath v1 draft,
Section 5.3):

- A frame roams the link's one path from a new address on that path's
  transport, and not for a path message on a link that runs multipath.
  This is the one move that is a transition, `Roam`. Any authenticated
  frame moves the address so, the one that cuts a rekey over included,
  and is reported as a roam only when it changes nothing else. With
  several paths, or from another transport, a frame moves nothing by
  itself.
- Once the link holds more than its original path, a path message
  attributed to a path from a new address on its transport moves that
  path there (`Event::Follow`). The peer moves with it if it was there.
- A switch of the active path (`Event::Switch`) moves the peer to the new
  active path.

A follow and a switch are no transition, since the session and the link
stay; the node runs each as a column of its own (Follow and Switch), and
the core resets nothing at either. A frame carries what the model needs
for the roam: the paths its link held and whether it is a path message.
A party that holds no bundle of its own builds it with `Event::frame`, one
path and no path message. A node with no bundle at all, the deployed
release, is told 0 paths, and its address follows every frame's source:
that rule models the v0.5.3 release, and departs from FRC-1201 Section
6.4 for a frame on another transport.

The bundle roams only while its one path is its original path. The model
is told a count, so a lone path that is not the original roams in the
model and not in the bundle. No start reaches that: the only rebound in
the world is connectionless, and every start that leaves a lone path that
is not the original does so on TCP.

## Rules for changing it

- Change the model only from the FRC or a deliberate local rule, never from
  the code. A new local rule gets a `LocalRule` variant, a line above, and
  a test of its value.
- Every item is `pub`. The model is compiled only under `cfg(test)`, where
  an unused `pub` item of a `pub mod` raises no dead-code warning, so
  nothing in it is marked or removed as unused because only the model's
  own tests use it.
- `no_std` with `alloc`; at most one underscore in a name outside tests.
