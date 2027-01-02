# crates/fips-core/src/proto/fmp

The FIPS Mesh Protocol link layer: the values of a link handshake and its
bookkeeping, and the framing of every frame on a link. It decides nothing
about a connection's life. The settlement core (`proto::settle`) classifies
each handshake, resends and times out a dial and gives a handshake up, and an
established link's sessions are held in a rekey machine on the `rekey/`
profile, which decides its rekeys. The fips-mesh crate's peer and node handlers
own the sockets and the handshakes in flight, and carry out what those two
decide. Handshake message bytes are opaque here.

## Files

- `mod.rs`: declares the files and re-exports their public items.
  The re-exports of what the node passes around (`ConnectionState`,
  `PromotionResult`, `WireOutcome`, `InboundReject`, the digests,
  `ActiveBackoff`, `LegStamp` and `backoff_ms`) are `#[doc(hidden)]`:
  their shape may still change, so they are outside the crate's semver
  promise. `wire` and its re-exports,
  `HandshakeMessageType` among them, are documented, and so is
  `cross_connection_winner`, the protocol's tie-break between crossing
  connections.
- `core.rs`: the msg1 digests (`Msg1Digest` of the
  whole wire message, which recognises resends, and `EphemeralDigest` of
  the last 32 bytes of the msg1's ephemeral, which recognises a copy
  whatever its header and the ephemeral's first byte say), the outcome of the
  shell's Noise read of a msg1 (`WireOutcome`), the refusals a msg1 is
  counted under (`InboundReject`), the promotion's result and the
  cross-connection tie-break. Each handshake msg1 and msg2 is classified
  by the settlement core (`proto::settle`).
- `state.rs`: `ConnectionState`, the bookkeeping of a connection in its
  handshake phase. It does not hold the link it runs on, which keys the
  node's handshake map, or a resend count, which the settlement core's
  leg keeps. It holds this node's index for the handshake as an
  `IndexLease` from the rekey machine's `lease::allocate`, so promotion
  hands that lease to the link's machine, and stamps its activity with a
  `LegStamp`: a wall-clock reading for the start and idle times operators
  are shown, and the caller's interval-clock reading, which the handshake
  timeout reads.
- `silent.rs`: `ActiveBackoff`, the refusal in force for an identity
  whose link sessions ended without an authenticated frame, as the msg1
  refusal's log reads it. The node keeps the record of those sessions in
  the settlement core's restart gates (`proto::settle::gates`) and fills
  the refusal from them.
- `limits.rs`: the connection-retry backoff arithmetic.
- `rekey/`: the link's profile of the shared rekey machine
  (`proto::rekey`) over Noise IK, the node-level read of a peer's msg1,
  and the replay record of a link setup. Hidden from the docs;
  fips-mesh's active peers hold their link's sessions in a machine on it. Its
  README describes it.
- `wire.rs`: the link framing codec: the common prefix, the encrypted,
  msg1 and msg2 headers, the handshake message types, disconnect
  reasons and the disconnect message, and `FRAME_OVERHEAD`, the bytes an
  established frame adds around a link message, which the node's wire
  length accounting and the path ack size rule both use. `frame_size`,
  hidden from the docs, says how long a frame of a phase is, exactly or at
  least, which is all a reader of a stream needs beside `payload_len` to find
  where the frame ends.
- `tests/`: the unit tests; its README describes it.

## Invariants

- **Handshake sizes come from `crate::noise`.** `wire.rs` checks msg1
  and msg2 lengths against the constants there; it does not restate
  them.
- **The framing is wire format** and does not change on the deployed
  lines.
- **No encryption here.** Encryption, decryption and key derivation
  are in the Noise code in `crates/fips-core/src/noise` (`crate::noise`). The rule
  covers the files at this level; `rekey/` drives the Noise handshake and
  holds keys, as the shared machine it binds does.
