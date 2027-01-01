# crates/fips-core/src/proto/fmp

The FIPS Mesh Protocol link layer: the lifecycle of a connection to a
direct peer, from the Noise XX handshake through rekeying to teardown,
and the framing of every frame on a link. The fips-mesh crate's peer and
node handlers own the sockets and the handshakes in flight, and hold
each established link's sessions in a rekey machine on the `rekey/`
profile, which decides each link's rekeys; they ask this module what to
do with a connection on each tick and each handshake message, and carry
it out. Handshake message bytes are opaque here.

## Files

- `mod.rs`: declares the files and re-exports their public items.
  The re-exports of the lifecycle core (`Fmp`, `ConnectionState`,
  `PromotionResult`, the digests, `ActiveBackoff`, `SilentSessions`,
  `LegStamp`, `backoff_ms`, the `LifecycleView` interface, and the dial
  and negotiation decisions: the `DialMsg2` types, `RekeyClaim`,
  `decide_fmp_negotiation` and `EPOCH_RESTART_MIN_INTERVAL_SECS`) are
  `#[doc(hidden)]`: a driver steps them, but their shape may still
  change, so they are outside the crate's semver promise. `wire` and its
  re-exports, `HandshakeMessageType` and the negotiation payload's types
  among them, are documented, and so is `cross_connection_winner`, the
  protocol's tie-break between crossing connections.
- `core.rs`: the `LifecycleView` trait, which fips-mesh's `Node`
  no longer implements since it times its handshakes in the settlement
  core's legs, the `ConnAction` vocabulary, the
  snapshot types, the msg1 digests (`Msg1Digest` of the whole wire
  message, which joins both ends' log lines for one handshake, and
  `EphemeralDigest` of the last 32 bytes of the ephemeral an XX msg1
  consists of, which the silent-session record can key on; this line
  passes it none, since an XX session is promoted only at msg3), the
  `poll_*` decisions
  (handshake timeout and msg1 resend), the initiator's dial-identity
  decision at an initial msg2, the cross-connection tie-break, and the
  negotiation payload's version and profile checks. The XX handshake's
  establish decisions are the XX flow's (`flow/`).
- `state.rs`: `ConnectionState`, the bookkeeping of a connection in its
  handshake phase. It does not hold the link it runs on, which keys the
  node's handshake map. It holds this node's index for the handshake as
  an `IndexLease` from the rekey machine's `lease::allocate`, so promotion
  hands that lease to the link's machine, and stamps its activity with a
  `LegStamp`: a wall-clock reading for the start and idle times operators
  are shown, and the caller's interval-clock reading, which the handshake
  timeout reads; and `Fmp`, the stateless lifecycle anchor `Node` holds.
- `silent.rs`: `ActiveBackoff`, a silent-session refusal in force, and
  `SilentSessions`, the record of link
  sessions that ended without an authenticated frame, and the handshake
  refusal it drives, applied at msg3, where the XX handshake first names
  the initiator. The node keeps that record in the settlement core's
  restart gates (`settle::gates::Gates`), whose silent-session memory the
  flow's tests check against `SilentSessions` event by event.
- `limits.rs`: the connection-retry backoff arithmetic.
- `flow/`: the XX handshake flow of the settlement core
  (`proto::settle`), a profile of its one table that classifies next's
  msg1, msg2 and msg3, whose decisions the node's settlement table
  carries out. Hidden from the docs. Its README describes it.
- `rekey/`: the link's profile of the shared rekey machine
  (`proto::rekey`) over Noise XX, and the node-level read of an inbound
  leg's msg3. Hidden from the docs; fips-mesh's active peers hold
  their link's sessions in a machine on it. Its README describes it.
- `wire.rs`: the link framing codec: the common prefix, the encrypted,
  msg1, msg2 and msg3 headers, the handshake message types, the
  negotiation payload, disconnect reasons and the disconnect message,
  and `FRAME_OVERHEAD`, the bytes an established frame adds around a
  link message, which the node's wire length accounting and the path
  ack size rule both use. `frame_size`, hidden from the docs, says how
  long a frame of a phase is, exactly or at least, which is all a reader
  of a stream needs beside `payload_len` to find where the frame ends.
- `tests/`: the unit tests; its README describes it.

## Invariants

- **The silent-session records are an ordered map on purpose.** They are
  keyed by peer identity, which a remote party chooses. A B-tree needs
  no hash seed, so a target without the standard library's random seed
  cannot be made to collide, and its worst case stays logarithmic. The
  map is never iterated, so its order is not observable.
- **Handshake sizes come from `crate::noise`.** `wire.rs` checks msg1,
  msg2 and msg3 lengths against the constants there; it does not restate
  them.
- **The framing is wire format** and does not change on the deployed
  lines.
- **No encryption here.** Encryption, decryption and key derivation
  are in the Noise code in `crates/fips-core/src/noise` (`crate::noise`). The rule
  covers the files at this level; `rekey/` drives the Noise handshake and
  holds keys, as the shared machine it binds does.
