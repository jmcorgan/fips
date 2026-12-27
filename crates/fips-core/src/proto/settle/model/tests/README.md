# crates/fips-core/src/proto/settle/model/tests

Table tests for the reference model. Each says what it reads in
FRC-1201, or names the local rule or the design choice whose
value it asserts.

## Files

- `mod.rs`: the module list and the history builders the tests share
  (`dial`, `msg1`, `msg2`, `frame`, `wait`, `last`, `responder`).
- `classify.rs`: what a msg1 from a peer is, one test per rule, in order
  (the number in a test's name is its place there), with
  the refusal of a fresh msg1 under a responder pending
  (`PendingRefuses`), the resend of a msg1 the unheard floor
  refused, judged again after its wait and a copy before it
  and once the peering is heard (`FloorPutsOff`), both sides
  rekeying at once, resolved at both ends, and the cutover of this
  node's own pending session at the peer's frame, and this node's
  own rekey ending with the peer it rekeyed.
- `gates.rs`: the restart gates: each gate edge (the unheard floor, the heard
  interval, the dampener's ceiling), the definition of heard from, the
  dampener stamping values, a restart candidate no frame proves, the
  gates asked at the restart's msg1 alone, a restart revealed in a
  rekey msg2 cut over at the peer's frame, copies of a restart
  candidate's msg1, discarded silently, beside its resend, frames
  under the previous session holding the second floor, and the previous
  session discarded at a cutover that a restart revealed.
- `crossing.rs`: crossed dials: the tie-break in both address orders, the
  own-dial rule, a msg1 after the peer is held, a msg2 with a changed
  epoch, a restart that crosses an own dial at each node and a candidate
  that takes no part in it, a redial that crosses a dial this node moved
  the peer onto (held at the move, or answered inside the window a frame
  or the handshake timeout ends, and which this node's own rekey on the
  dial leaves open), what a move discards (the left link's pending
  session, and this node's own rekey attempt), when a held link
  stops counting as one this node dialed (an adoption, and a
  rekey answered on the peer's new connection) and the rekeys that leave
  it one, and the late-second-dial, late-stored-msg2 and aged-link
  values.
- `close.rs`: the close clause and the addresses each live link
  still needs.
- `redial.rs`: a redial: a fresh msg1 off the link answered
  into a candidate peering and left until the peer's frame, young or
  eligible; a redial beside an answered rekey, and a rekey or replacement
  beside an answered candidate (`CandidateFirst`), each put off and judged
  again after its own wait whatever the rival's age, and a copy in the
  peering the candidate installs; a peering not heard from, which is never
  redialed; the slot and the dampener that refuse one, and the timeout that
  drops one (the `DeferredRedial` local rule's values); the dampener stamped at
  the swap of a heard peering; copies and resends of an armed redial; a
  redial whose peering is lost first, installed at its frame or at the
  next send of its msg2; a candidate held when this node's own rekey msg2
  reveals a restart; and a redial on a second transport
  proven at the held link's address, which moves the held link onto its
  session, against one proven at its own address or from a third
  transport, which replaces the peering at the address of the redial's
  msg1 unless the frame moves it on that transport, with the adopted msg1's
  resend and a redial within the dampener of the adoption refused, and this
  node's own rekey attempt dropped at an adoption and at a candidate's
  install; and copies of a redial candidate's msg1, discarded silently
  after a loss, a replacement or an own-msg2 restart,
  and under their own rules while the held peering's record holds them;
  and the previous session discarded at an adoption.
- `loops.rs`: `RedialLoop`: three split redial swaps run and the fourth
  proof is refused and the peer barred; a readable frame, unreadable frames
  inside the grace or none at all, swaps more than ten minutes apart and an
  adoption each start the chain again; a barred identity's msg1 and this
  node's dial to it are refused until the bar ends.
  Five redial swaps that each move the peer onto the other transport run
  and the sixth proof is refused and the peer barred, whatever its session
  frames; a swap on the held transport, an adoption, and swaps more than
  ten minutes apart each start that count again.
- `roam.rs`: where the peer is, FRC-1201 as the multipath v1 draft
  extends it, which follows the path bundle of its link (the README's
  "Where the peer is"): a switch of the active path, the
  bundle's follow of the path the peer is at, and a frame's roam of the
  link's one path, which several paths, another transport or a path
  message leave unmoved and which a node with no bundle makes from any
  source, and the same move at a frame that cuts a rekey over and at one
  under the previous session.

## Rules for changing it

- A test asserts what FRC-1201 says, or a local rule's value.
  If the FRC's text changes, re-read it and update the test.
- Each rule's outcome lives on one line of `judge.rs`; flipping that line
  must red the test that cites the rule.
- A test whose doc line says it records current behaviour is listed in
  `../../current.txt`; rename, move or delete it only with its line there.
