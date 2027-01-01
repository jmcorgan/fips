# crates/fips-core/src/node/hold

What the node holds for a destination while its session opens or the route to
it is looked up. `TunHold` is the owner of it for the IPv6 adapter's datagrams:
it alone holds and changes this state, and it only decides. In the fips-mesh
crate, `node/handlers/session/hold.rs` and `open.rs`, `node/handlers/lookup.rs`
and `node/handlers/timeout.rs` give it each event, answer the host for what it
gives back, and log. A flush is carried out in place in `hold.rs`, without the
node's work queue (`node/effects.rs`).

## Files

- `mod.rs`: `HoldLimits`, how much may be held, with the two rules of a bounded
  queue: when a new destination may have one, and that a full one drops its
  oldest.
- `tun.rs`: `TunHold`. What brings a datagram: `hold` (a session is opening),
  `unopened` (none could be opened, and a lookup came to something) and
  `unsent` (its send on an established session failed). The last two say
  whether it is held, answered or dropped. What takes it: `flush`, which has
  the node send it (`Flush`); `release`, `orphaned` and `forget`, when nothing
  will send it;
  and `tick`, which releases a destination that nothing is working to reach or
  that is past its age. `session_started` restarts an age. The node asks here for
  each step of a flush: `first` lends it the first datagram and `ready` takes it
  back as made ready, `sent` says after each piece whether to go on, and
  `flushed` what becomes of what is left (`Left`).
- `tests/`: the unit tests. Its own README describes them.

## Invariants

- **A payload is opaque.** What fits a path, and how a datagram that does not is
  cut, is for the side of the IPv6 adapter, which made the payload.
- **A flush keeps nothing outside its owner while a send is out.** What is behind
  the datagram being sent stays here, and so does that datagram until all of its
  pieces have gone, so a flush that is dropped at the send leaves them to the
  next one. It is then sent again from its start: a destination cannot use a part
  of it. It is lent out only while it is made ready, where nothing waits.
- **A refused send ends the flush.** The route is looked for and `unsent` asked,
  or the host is answered if it was the lookup's answer that started the flush
  (`After`).
- **A datagram sent from here costs its send and hardly more.** Over a
  stream link whose send queue is full there is a flush, and a refused send in it,
  for nearly every packet of the host. So its steps are plain calls that copy no
  datagram and allocate nothing, and a refusal reaches the hold as a `bool`, with
  no text of its reason. The `host/refused` case of fips-mesh's link bench
  measures it.
- **A flush goes by the limit there was when it began** (`Flush`).
- **A queue always has an age, and an age may outlive its queue.** `release` ends
  both, and so does a flush that sent everything, or one that finds the queue
  empty, as `unsent` leaves it where none may be held for a destination. `forget`
  and an answer from `unsent` leave the age to the next `tick`, and datagrams put
  back by `unsent` before it go on with that age. `hold` for a destination with no
  queue always starts a new one.
- **A lookup that is already pending restarts an age once.** Otherwise a stream
  of datagrams could keep a destination held for as long as a lookup is stalled.
- **A refusal for a full table starts no age**, and is counted here: `refused` is
  a plain integer that the node publishes with its session counters.
- **The maps are `BTreeMap`.** Every frame a session receives looks here for
  something to send, and in an empty ordered map that costs no hash.
- **What a lookup's answer leaves over is settled at once.** Where it opened no
  session, `orphaned` gives up what is held unless there is a session in any
  state, whose start or end settles it.
- **An owner only decides.** Its fields are private and listed in
  `scan::OWNERS`, whose tests read every source here but the tests.
