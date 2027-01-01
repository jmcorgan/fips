# crates/fips/src/node/session

End-to-end (FSP) session state for the node: one `SessionEntry` per remote
endpoint, from the first message of its handshake to its removal, holding
the session's rekey machine (`fips_core::proto::rekey::Rekey` on the
profile `FspProfile`, Noise XX on this line). The machine runs the first
handshake: it is opened with `SessionEntry::opened` when this node wants a
session, with
`SessionEntry::answering` for the first setup naming an address, and with
`SessionEntry::open` (the machine's `Open`) on a session the peer's setups
opened, which starts this node's own attempt at once beside them. Every
setup, forged or genuine, is held as one of a bounded set of candidates
(four, two per link peer the setups arrived over) and changes nothing
else, since it authenticates nothing; only an authenticated msg3 decides
between crossing handshakes. The machine resends this node's first setup
on its ladder, ends its attempt at the handshake timeout and each
candidate 40 s after its setup, and asks for its own teardown when it
holds neither; it retains the initiator's first msg3 and resends it until
any frame from the peer authenticates (the responder prompts at once
under the new keys), and starts a repair rekey if its last copy goes
unheard. Who the peer is stays the claimed address until a completion
bonds its key (`identity`, `peer_key`, and `proven_key` for the key's
bytes from an identity already read), and the shell caches, uses and
reports a peer key only from there: the control socket shows an unproved
session with no `npub` and `identity: "unproven"` (`identity_status`). The one exception is the key
this node opened the session toward (`opened_key`, read through `key()`):
before a completion the shell uses it only to name the destination of its
own path MTU entries, whose address that key derives.
Each call into the machine gets the profile's per-call keys
(`SessionLocal`), marked as the session's first handshake while the
machine holds no epoch, so the first handshake's ack and msg3 carry the
negotiation payload and a rekey's carry none. `step_reply` also says
whether the ack read under a key the session is not bonded to, which the
machine refuses as it refuses an unreadable ack; the ack handler counts
the two apart.

Once established, the machine owns the current, pending and previous key
epochs, seals every frame, runs every inbound frame through its rows
(`step_frame`), starts its own rekeys when its trigger falls due on a
poll, takes every rekey setup, ack and msg3 (`step_setup`, `step_reply`,
`step_final`, the same steps as the first handshake's), and decides every
cutover, drain and rekey msg3 resend: the initiator keeps its data on the
old keys and probes until it hears the peer under the new ones, or decides
at its confirmation deadline; the responder cuts over at msg3 and prompts.
The machine is polled on the node's 1 s tick, and also just before a
setup naming it is admitted and stepped into it whenever one of its
deadlines or start instants has come (`wake_due`), so a setup is never
judged against a state a passed deadline ended: the smaller node would
refuse a setup while its completed rekey waits, and a deployed peer sends
its rekey setup once. The setup is admitted against the table that poll
leaves, so a session the poll ends is charged anew. A start instant that
has come starts this node's own rekey before the setup is judged, the
order a shell polling at the machine's next wake produces.
The machine resends an unanswered rekey setup on its ladder, which
`Sessions::build` wraps afresh with the destination's coordinates of the moment. It
starts a rekey after 30 s in which this node sent data and heard nothing
from the peer under the current keys, and a completion whose peer startup
epoch changed is a restart: the old keys are retired rather than drained,
an initiator cuts over at its msg3 and resends it until the peer is heard,
and the restart is counted (`peer_restarted`) and logged and the session
kept. The entry keeps no handshake or rekey state of its own.

- `effect.rs`: what the sessions ask the node for through its work queue
  (`SessionEffect`), what they are told of it (`SessionAnswer`), and the lines
  they have logged (`SessionNote`), all plain data.
- `host.rs`: everything of a session that is the host's: the session clock's
  aliases and its milliseconds, the parameters of a session's machine from the
  node's configuration (`session_params`, which takes the rekey thresholds,
  handshake timeout, tick and resend count, with a fallback to the defaults
  and a warning for a part the machine refuses), and the environment a call of
  a machine borrows (`with_env`). The process-wide epoch tag source and the
  thread-RNG jitter source here serve the link rekey machines too
  (`GlobalTags`, `ThreadJitter`), so no epoch tag repeats across the two
  layers. `GlobalTags` takes the source's lock for each draw alone, so a step
  that draws no tag, as a frame in steady state does not, never takes it.
- `table/`: `Sessions`, the node's sessions by their remote node's address, and
  everything decided about them. It has a README of its own.
- `mod.rs`: `SessionEntry` and the types of its machine (`SessionRekey`,
  `SessionOutputs`): the constructors of a session's machine for a first
  handshake either way, the seal and the frame and handshake steps the send
  and receive paths use, the machine's poll, whether a poll is due
  (`wake_due`) and the prompt seal, and the query the half-open share of the
  session table is charged by (`grows`). Test builds add constructors of an
  established, an opened and an answering session. `left` counts a message that
  went out, by the size of its frame and by its seal. `key()` gives the peer's
  key as far as this node knows it: proven by a completion, or else the key it
  opened the session toward.
  What the machine's outputs ask for is in `table/`, and the handlers that
  carry it out, and send and receive session messages, live under
  `crates/fips/src/node/handlers/`.
- `tests/`: unit tests, with a README of their own.
  The scan that keeps the deployed session rekey shell out of this
  directory, and out of the rest of fips-mesh, is
  `node/tests/survivors.rs`, which covers both layers' shells.

Two rules about epochs hold here, and a change must keep them:

- Every field an epoch fixes is taken from the epoch a message is sealed
  under. `seal_frame` and `reserve_send` build the whole message from the
  machine's seal result: the key and counter, the header's key-epoch bit
  (whatever the caller's flags say of it), the inner-header timestamp
  counted from that epoch's base. No send path builds an established FSP
  header or inner header itself. This line has no spin bit, so the inner
  header's flags are always clear.
- The session MMP receiver measures one epoch, the current one, named by
  its tag (`mmp_epoch`). After every machine call the entry
  restarts it if the current epoch changed (a cutover, or a return to the
  drained epoch after an assumed cutover), and `epoch_mmp(tag)` hands it
  out only for frames and reports authenticated under that epoch, so what
  the peer sealed under the epoch a cutover retired is delivered but never
  recorded. Path MTU state,
  SRTT and the sender-side counts are properties of the path and the
  session, not of an epoch, and are kept across a cutover.

Unit tests go in `tests/`, never in an inline `mod tests` block.
