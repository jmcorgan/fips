use super::{CipherState, HandshakeRole, NoiseError, ReplayWindow};
use crate::noise::aead::AeadKey;
use alloc::vec::Vec;
use core::fmt;
use secp256k1::{PublicKey, XOnlyPublicKey};

/// Completed Noise session for transport encryption.
///
/// Provides bidirectional authenticated encryption with replay protection.
/// The send counter is monotonically incremented; received counters are
/// validated against a sliding window to prevent replay attacks.
///
/// The two traffic keys live in their `CipherState`s' cached keyed ciphers.
/// On RustCrypto each is cleared when it is dropped, which clears only the
/// copy being dropped; on `ring` they are not cleared at all, since `ring`'s
/// key has no clearing route. A session is moved out of
/// `HandshakeState::into_session` and into a connection's session slot, and
/// every move leaves both keys where the value used to be. Taking it out of
/// that slot through `take_cleared`, as the machine's `take_session` does,
/// clears the slot; a plain `take()`, or a move of the whole connection
/// state out of its machine, leaves both keys there.
pub struct NoiseSession {
    /// Our role in the original handshake.
    role: HandshakeRole,
    /// Cipher for sending.
    send_cipher: CipherState,
    /// Cipher for receiving.
    recv_cipher: CipherState,
    /// Handshake hash, copied out of the handshake's `SymmetricState`.
    ///
    /// Deliberately not cleared on drop, unlike the copy it came from. That
    /// copy is cleared because it sits beside the chaining key in a type whose
    /// contract is that it erases what it holds; this one is a transcript hash
    /// that nothing derives a key from, and `handshake_hash()` hands it out to
    /// any caller. A type cannot both publish a value and treat it as secret.
    ///
    /// Revisit if the hash ever becomes key-adjacent: feeding it to the AEAD as
    /// associated data, or building channel binding or an exporter on it, would
    /// make this session's copy the long-lived home of something worth erasing.
    handshake_hash: [u8; 32],
    /// Remote peer's static public key.
    remote_static: PublicKey,
    /// Replay window for received packets.
    replay_window: ReplayWindow,
}

impl NoiseSession {
    /// Create a new session from completed handshake data.
    pub(super) fn from_handshake(
        role: HandshakeRole,
        send_cipher: CipherState,
        recv_cipher: CipherState,
        handshake_hash: [u8; 32],
        remote_static: PublicKey,
    ) -> Self {
        Self {
            role,
            send_cipher,
            recv_cipher,
            handshake_hash,
            remote_static,
            replay_window: ReplayWindow::new(),
        }
    }

    /// Encrypt a message for sending (using internal counter).
    ///
    /// Returns the ciphertext. The current send counter should be included
    /// in the wire format before calling this method.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        self.send_cipher.encrypt(plaintext)
    }

    /// Get the current send counter (before incrementing).
    ///
    /// Use this to get the counter to include in the wire format.
    /// The counter will be incremented when `encrypt` is called.
    #[inline]
    pub fn current_send_counter(&self) -> u64 {
        self.send_cipher.nonce
    }

    /// Decrypt a received message (using internal counter).
    ///
    /// This is for handshake-phase decryption. For transport phase with
    /// explicit counters, use `decrypt_with_replay_check` instead.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        self.recv_cipher.decrypt(ciphertext)
    }

    /// Check if a counter passes the replay window.
    ///
    /// Returns Ok(()) if the counter is acceptable, Err if it should be rejected.
    /// Call this before attempting decryption to avoid wasting CPU on replay attacks.
    #[inline]
    pub fn check_replay(&self, counter: u64) -> Result<(), NoiseError> {
        if self.replay_window.check(counter) {
            Ok(())
        } else {
            Err(NoiseError::ReplayDetected(counter))
        }
    }

    /// Decrypt with explicit counter and replay protection.
    ///
    /// This is the primary decryption method for transport phase.
    /// The counter comes from the wire format and is validated against
    /// the replay window before and after decryption.
    ///
    /// On success, the counter is accepted into the replay window.
    #[cfg(test)]
    pub fn decrypt_with_replay_check(
        &mut self,
        ciphertext: &[u8],
        counter: u64,
    ) -> Result<Vec<u8>, NoiseError> {
        // Check replay window first (cheap)
        if !self.replay_window.check(counter) {
            return Err(NoiseError::ReplayDetected(counter));
        }

        // Attempt decryption (expensive)
        let plaintext = self.recv_cipher.decrypt_with_counter(ciphertext, counter)?;

        // Only accept into window after successful decryption
        // This prevents DoS attacks that exhaust the window
        self.replay_window.accept(counter);

        Ok(plaintext)
    }

    /// Encrypt a message with Additional Authenticated Data (AAD).
    ///
    /// Returns the ciphertext. The current send counter should be included
    /// in the wire format before calling this method.
    #[doc(hidden)]
    pub fn encrypt_with_aad(
        &mut self,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, NoiseError> {
        self.send_cipher.encrypt_with_aad(plaintext, aad)
    }

    /// Decrypt with explicit counter, replay protection, and AAD.
    ///
    /// This is the primary decryption method for the FMP transport phase
    /// with AAD binding. The AAD (typically the 16-byte outer header) must
    /// match what was used during encryption.
    #[doc(hidden)]
    pub fn decrypt_with_replay_check_and_aad(
        &mut self,
        ciphertext: &[u8],
        counter: u64,
        aad: &[u8],
    ) -> Result<Vec<u8>, NoiseError> {
        // Check replay window first (cheap)
        if !self.replay_window.check(counter) {
            return Err(NoiseError::ReplayDetected(counter));
        }

        // Attempt decryption with AAD (expensive)
        let plaintext = self
            .recv_cipher
            .decrypt_with_counter_and_aad(ciphertext, counter, aad)?;

        // Only accept into window after successful decryption
        self.replay_window.accept(counter);

        Ok(plaintext)
    }

    /// Authenticate and decrypt with an explicit counter and AAD, leaving
    /// the replay window as it is.
    ///
    /// For a caller that checks the window before the decrypt and marks the
    /// counter only once it has decided to accept the frame (the rekey
    /// machine's trial open, which decides in one step and commits in the
    /// next). Pair it with [`check_replay`](Self::check_replay) and
    /// [`accept_replay`](Self::accept_replay).
    pub fn open_unmarked(
        &self,
        ciphertext: &[u8],
        counter: u64,
        aad: &[u8],
    ) -> Result<Vec<u8>, NoiseError> {
        self.recv_cipher
            .decrypt_with_counter_and_aad(ciphertext, counter, aad)
    }

    /// Authenticate and decrypt with an explicit counter and AAD into
    /// `out`, reusing its allocation and leaving the replay window as it
    /// is: what [`open_unmarked`](Self::open_unmarked) returns, written
    /// into the caller's buffer. On an error `out`'s contents are
    /// unspecified.
    pub fn open_into(
        &self,
        ciphertext: &[u8],
        counter: u64,
        aad: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), NoiseError> {
        self.recv_cipher.decrypt_into(ciphertext, counter, aad, out)
    }

    /// Get the highest received counter.
    #[inline]
    pub fn highest_received_counter(&self) -> u64 {
        self.replay_window.highest()
    }

    /// Clone the recv-side AEAD instance, for off-task decrypt workers.
    #[doc(hidden)]
    pub fn recv_cipher_clone(&self) -> Option<AeadKey> {
        self.recv_cipher.cipher_clone()
    }

    /// Snapshot the current replay-window state as an **owned**
    /// `ReplayWindow`, for hand-off to a shard-owning decrypt worker.
    /// After this snapshot, the worker becomes the sole authority for
    /// replay protection on the session.
    #[doc(hidden)]
    pub fn recv_replay_snapshot_owned(&self) -> ReplayWindow {
        self.replay_window.clone()
    }

    /// Clone the send-side AEAD instance, for off-task encrypt workers.
    /// Pair with `take_send_counter` to keep counter assignment serial
    /// under the session's `&mut`.
    #[doc(hidden)]
    pub fn send_cipher_clone(&self) -> Option<AeadKey> {
        self.send_cipher.cipher_clone()
    }

    /// Reserve and return the next send counter, advancing the internal
    /// nonce. For pipelined encrypt paths.
    #[inline]
    #[doc(hidden)]
    pub fn take_send_counter(&mut self) -> Result<u64, NoiseError> {
        if self.send_cipher.nonce == u64::MAX {
            return Err(NoiseError::NonceOverflow);
        }
        let counter = self.send_cipher.nonce;
        self.send_cipher.nonce += 1;
        Ok(counter)
    }

    /// Accept a counter into the replay window after a successful out-of-task
    /// decrypt. Caller is responsible for verifying decrypt success first.
    #[inline]
    pub fn accept_replay(&mut self, counter: u64) {
        self.replay_window.accept(counter);
    }

    /// Reset the replay window (use when rekeying).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn reset_replay_window(&mut self) {
        self.replay_window.reset();
    }

    /// Get the handshake hash.
    pub fn handshake_hash(&self) -> &[u8; 32] {
        &self.handshake_hash
    }

    /// Get the remote peer's static public key.
    pub fn remote_static(&self) -> &PublicKey {
        &self.remote_static
    }

    /// Get the remote peer's x-only public key.
    pub fn remote_static_xonly(&self) -> XOnlyPublicKey {
        self.remote_static.x_only_public_key().0
    }

    /// Get our role in the handshake.
    pub fn role(&self) -> HandshakeRole {
        self.role
    }

    /// Get the send nonce (for debugging).
    #[cfg(test)]
    pub fn send_nonce(&self) -> u64 {
        self.send_cipher.nonce()
    }

    /// Get the receive nonce (for debugging).
    #[cfg(test)]
    pub fn recv_nonce(&self) -> u64 {
        self.recv_cipher.nonce()
    }
}

impl fmt::Debug for NoiseSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseSession")
            .field("role", &self.role)
            .field("send_nonce", &self.send_cipher.nonce())
            .field("recv_nonce", &self.recv_cipher.nonce())
            .field("handshake_hash", &hex::encode(&self.handshake_hash[..8]))
            .finish()
    }
}
