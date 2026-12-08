# crates/fips-core/src/noise

The Noise Protocol Framework as FIPS uses it, over secp256k1: the XX
handshake, which both authenticates a link (FMP) and opens an
end-to-end session (FSP), the transport session it produces, the
replay window, and the ChaCha20-Poly1305 AEAD they seal and open with.
The link-layer wire codec in `proto/fmp/wire.rs` checks frame lengths
against the sizes here.

The fips-mesh crate names the session and replay items and the sizes by
their `fips_core::noise` paths; it re-exports none of them. Root
code meets `AeadKey` only as the type the sessions' key hand-outs
return, and in the compile-time tie that pins that type to `ring`.
`HandshakeState` takes the host's entropy source as a type parameter, for
its ephemeral keys; fips-mesh fixes it with the alias
`fips::noise::HandshakeState = HandshakeState<OsEntropy>` in
`crates/fips/src/noise.rs`. fips-mesh also reaches `take_cleared` and
`clear_slot` (hidden from the docs here), `seal`, with which its session
send paths seal a frame on a counter and key the session's rekey machine
reserved, and, from its tests only, `open` and `dh_ops`, which are
behind the `test-hooks` feature.

The handshake and session state a driver reads or steps is public and
documented: `HandshakeRole`, `HandshakeProgress`, the read-on-fork
methods, the session's `check_replay`, `open_unmarked` (or `open_into`)
and `accept_replay` receive sequence, its `role` and `remote_static`, and
the size constants. Mechanism whose shape may still change is `pub` with
`#[doc(hidden)]`, outside the semver promise: the `Fork` trait,
`ReplayWindow::reset`, the session's one-call `encrypt_with_aad` and
`decrypt_with_replay_check_and_aad`, and the worker hand-outs
`take_send_counter`, `send_cipher_clone`, `recv_cipher_clone` and
`recv_replay_snapshot_owned`. `CipherState` and `NoisePattern` are
crate-private. The no-AAD session calls (`encrypt`, `decrypt`) and
`reset_replay_window`, which only fips-mesh's tests and benches call,
are behind `test-hooks`.

## Files

- `mod.rs`: declares the submodules and re-exports their public items,
  then holds the seven size constants. `TAG_SIZE` (the AEAD tag),
  `PUBKEY_SIZE` (a compressed secp256k1 key) and `EPOCH_SIZE` (the
  startup epoch) are the parts; `EPOCH_ENCRYPTED_SIZE` and the three XX
  handshake message sizes, `HANDSHAKE_MSG1_SIZE`, `HANDSHAKE_MSG2_SIZE`
  and `HANDSHAKE_MSG3_SIZE`, are built from them.
- `cipher.rs`: the module's former root header: the module
  documentation of the XX pattern, the protocol name,
  `MAX_MESSAGE_SIZE`, `REPLAY_WINDOW_SIZE`, `NoiseError`,
  `HandshakeRole`, `NoisePattern` and `HandshakeProgress`; then
  `CipherState`, the transport cipher with its nonce counter, its
  `seal` and `open` helpers, and `take_cleared` and `clear_slot`, which
  clear the bytes a moved-out secret leaves in its slot.
  `CipherState::decrypt_into` and the crate-private `open_into` are
  `decrypt_with_counter_and_aad` and `open` writing into a buffer the
  caller keeps, with the same checks and errors, so a receiver that
  opens frame after frame reuses one allocation.
- `handshake.rs`: `HandshakeState<E>`, the XX state machine, and the
  symmetric state under it; `into_session` turns a completed handshake
  into a `NoiseSession`. The reads here run in place; a caller that may
  be handed a forgery reads on a fork (`fork.rs`). `dh_ops` counts the
  DHs run on the calling thread, for tests only.
- `fork.rs`: the `Fork` trait, a copy of a handshake made for one read,
  its implementation for `HandshakeState`, and the read-on-fork methods
  `fork_msg2` (XX msg2 at the initiator) and `fork_msg3` (XX msg3 at the
  responder). Each takes the base message and any negotiation payload
  after it, reads both on one fork (the payload's decrypt advances the
  cipher the next message is written under), borrows the handshake
  immutably, and returns the fork the read advanced with the decrypted
  payload.
- `session.rs`: `NoiseSession`, the two cipher states and the replay
  window of a completed handshake, and the key hand-outs
  (`send_cipher_clone`, `recv_cipher_clone`) and counter calls
  fips-mesh's encrypt and decrypt workers use. `open_unmarked`
  authenticates a frame without touching the window, for the rekey
  machine, which checks the window, opens, and marks the counter only
  once it has decided to accept the frame; `open_into` does the same
  into the caller's buffer, which is what the rekey machine's keys use.
- `replay.rs`: `ReplayWindow`, the sliding window that rejects repeated
  or too-old counters.
- `aead.rs`: ChaCha20-Poly1305 (RFC 8439) behind the `Aead` trait, with
  two backends. `AeadKey` is the one this build uses: `ring`'s
  `LessSafeKey` when the crate's `ring` feature is on, RustCrypto's
  `ChaCha20Poly1305` otherwise. `nonce(counter)` builds the transport's
  nonce: four zero bytes, then the counter little-endian.
- `tests/`: the module's unit tests. Its own README describes it.

## Choosing the AEAD backend

The backend is chosen by feature, not by target, since this crate has
no target `cfg`. The fips-mesh crate's `fips-core` line enables `ring`, so
every hosted build seals and opens with `ring`'s assembly. A build of
this crate alone (`cargo build -p fips-core`, the bare-metal build,
firmware) has no `ring` and uses RustCrypto, which builds for any
target; `ring` does not build for the bare-metal targets. RustCrypto is
always a dependency, so the cross-backend tests can run in any build
that has `ring` on. When both are present `ring` wins, which keeps the
features additive.

Because `AeadKey` names a different type with and without the feature,
it is documented as feature-dependent: code that names it builds
against one backend's API, and `ring` and `chacha20poly1305` are public
dependencies of this crate, so a major release of either is a breaking
release of this one.

fips-mesh's `crates/fips/src/noise.rs` holds a compile-time tie: a function from
`AeadKey` to `ring::aead::LessSafeKey`, which fails to compile if the
root's `fips-core` line loses the `ring` feature. On Unix the workers'
use of the handed-out keys would fail too; on Windows, where those
paths are not built, the tie is the check that keeps the daemon on
`ring`.

## Invariants

- **A message nothing has authenticated is read on a fork.** A Noise
  read advances the symmetric state before the AEAD that authenticates
  the message has run, so a read that fails partway would leave a
  handshake the genuine message can no longer complete. Every caller
  that reads a msg2 or msg3 into a handshake it keeps on failure uses
  the read-on-fork methods and commits by replacing the handshake with
  the returned fork. There is no restore after a failed read, and no
  list of fields to restore: the fork copies every field through a
  struct literal the compiler checks, and both copies erase their
  secrets on drop. `every_read_on_garbage_leaves_the_handshake_byte_identical`
  in `tests/fork.rs` holds the methods to it.

- **The sizes and the nonce layout are wire format.** Every node must
  agree on them. This line uses the XX sizes; `maint` and `master` use
  the IK sizes under the same names, and a merge into this line keeps
  the XX values.
- **The handshake's AEAD calls pass empty associated data**
  (`SymmetricState`, `handshake.rs`). That is wire behaviour: binding
  the handshake hash into the AAD would change every handshake message.
- **The two backends compute the same function.** A node on one
  interoperates with a node on the other; the cross-backend tests in
  `tests/aead.rs` hold them to it, and
  `test_cipher_state_output_is_pinned` checks `CipherState`'s output
  on each.
- **The trait's methods are `with_key`, `seal` and `open`.** `ring`'s
  `LessSafeKey` has inherent `new` and `open_in_place`, and an inherent
  method wins over a trait method of the same name, so the trait must
  not reuse those names.
- **The small per-packet calls are `#[inline]`**: `NoiseSession`'s
  `take_send_counter`, `current_send_counter`, `check_replay`,
  `accept_replay` and `highest_received_counter`, and `ReplayWindow`'s
  `check`, `accept` and `highest`. The fips-mesh crate calls all but
  `accept_replay`, which the rekey machine calls, per packet across the
  crate boundary. Measured on the release daemon, the leaf
  calls inline across it without the attribute; `ReplayWindow::accept`
  is the one whose code the attribute changes, inlined into the daemon
  rather than called. What counts is the daemon's call counts, not the
  attribute.
- **The key hand-out is deliberately not `#[inline]`**
  (`send_cipher_clone`, `recv_cipher_clone`, `CipherState::cipher_clone`).
  It clones and returns the cached keyed cipher. Inlining it into the
  root measured slower on the `handout/send_cipher_clone` row of
  `crates/fips/benches/noise_aead.rs`, but that was measured when the hand-out
  rebuilt the cipher from retained key bytes, and has not been measured
  again since. Against that rebuilding hand-out, the clone measured
  29.2 ns to 28.2 ns on the hand-out row (median of five interleaved
  rounds each, on a loaded host), within the +5 ns the change was held
  to, and the `session/*` and `worker/*` rows moved by -2.5 to +0.1
  percent, within +5 percent. The release daemon still calls the
  hand-out rather than inlining it.
- **The randomness comes from the host.** The ephemeral secret is filled
  by `E::fill`, and the ephemeral public key is derived with the shared
  context from `identity::secp()`; nothing here reads a random source
  of its own.
