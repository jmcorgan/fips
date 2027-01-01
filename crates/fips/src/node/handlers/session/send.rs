//! Sending: a session's data on the worker path and in line, its messages and
//! warmups, and the datagram each goes out in.

use crate::node::session::SealFailure;
#[cfg(unix)]
use crate::node::session::SessionInstant;
use crate::node::unsent::Unsent;
#[cfg(unix)]
use crate::node::unsent::UnsentNote;
use crate::node::{Node, NodeError};
#[cfg(unix)]
use crate::proto::fmp::wire::{
    ESTABLISHED_HEADER_SIZE, FLAG_KEY_EPOCH, FLAG_SP, build_established_header,
};
use crate::proto::framing::FIPS_OVERHEAD;
use crate::proto::fsp::SessionMessageType;
use crate::proto::fsp::wire::{
    FSP_FLAG_CP, FSP_HEADER_SIZE, FSP_PORT_HEADER_SIZE, FSP_PORT_IPV6_SHIM,
};
#[cfg(unix)]
use crate::proto::link::LinkMessageType;
#[cfg(unix)]
use crate::proto::link::SESSION_DATAGRAM_HEADER_SIZE;
use crate::proto::link::SessionDatagram;
use crate::proto::stp::{coords_wire_size, encode_coords};
#[cfg(unix)]
use crate::transport::TransportHandle;
use fips_core::identity::NodeAddr;

/// Wire size of an encoded `SessionDatagram` of `encoded_len` bytes: the
/// datagram is a link message, so the link layer adds the established frame's
/// overhead around it, as the buffer `send_encrypted_link_message_with_ce`
/// builds does.
///
/// The constant is named by its full path rather than through the
/// `crate::proto::fmp::wire` import above, which is `#[cfg(unix)]`: the caller
/// `send_session_datagram` is compiled on every platform.
fn link_wire_len(encoded_len: usize) -> usize {
    encoded_len + crate::proto::fmp::wire::FRAME_OVERHEAD
}

/// Inputs to `try_send_session_data_pipelined` — the FSP+FMP pipelined
/// fast path that hands both AEAD operations to the encrypt worker
/// in a single dispatch.
#[cfg(unix)]
struct PipelinedSend<'a> {
    dest_addr: &'a NodeAddr,
    /// The size of the application's data, without the port header.
    bytes: usize,
    now: SessionInstant,
    fsp_flags: u8,
    /// The DataPacket body, port header included, before the inner header.
    body: &'a [u8],
    my_coords: Option<&'a crate::proto::stp::TreeCoordinate>,
    dest_coords: Option<&'a crate::proto::stp::TreeCoordinate>,
}

impl Node {
    /// Send application data over an established session.
    ///
    /// Uses the FSP pipeline: builds a 12-byte cleartext header (used as AAD),
    /// prepends the 6-byte inner header to the plaintext, encrypts with AAD,
    /// optionally inserts cleartext coords, and wraps in a SessionDatagram.
    ///
    /// The `src_port` and `dst_port` identify the service. A 4-byte port header
    /// `[src_port:2 LE][dst_port:2 LE]` is prepended to `payload` inside the
    /// AEAD envelope. The receiver dispatches by `dst_port`.
    pub(in crate::node) async fn send_session_data(
        &mut self,
        dest_addr: &NodeAddr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Result<(), NodeError> {
        self.send_body(dest_addr, port_body(src_port, dst_port, payload))
            .await
    }

    /// Send application data as [`Self::send_session_data`] does, given its `body`
    /// ([`port_body`]). It borrows nothing the caller's datagram is held in.
    pub(super) async fn send_body(
        &mut self,
        dest_addr: &NodeAddr,
        body: Vec<u8>,
    ) -> Result<(), NodeError> {
        let now = Self::session_now();
        let bytes = body.len() - FSP_PORT_HEADER_SIZE;

        // First borrow: read session metadata (NLL releases before coord decision)
        let entry = self
            .sessions
            .get(dest_addr)
            .ok_or_else(|| NodeError::SendFailed {
                node_addr: *dest_addr,
                reason: "no session".into(),
            })?;
        let wants_coords = entry.coords_warmup_remaining() > 0;
        if !entry.is_established() {
            return Err(NodeError::SendFailed {
                node_addr: *dest_addr,
                reason: "session not established".into(),
            });
        }

        let msg_type = SessionMessageType::DataPacket.to_byte(); // 0x10

        // With no coordinates cached for the destination, send without CP
        // and leave the warmup budget unspent: our own coordinates in the
        // destination's slot would be filed under its address by every
        // receiver, and the budget is better spent on the first frames after
        // discovery refills the cache.
        let cached_dst = if wants_coords {
            self.cached_dest_coords(dest_addr)
        } else {
            None
        };
        let warming = cached_dst.is_some();

        // Determine whether coords fit within transport MTU.
        // If not, send standalone CoordsWarmup before the data packet.
        let (include_coords, my_coords, dest_coords) = if let Some(dst) = cached_dst {
            let src = self.tree_state.my_coords().clone();
            let coords_size = coords_wire_size(&src) + coords_wire_size(&dst);
            let total_wire = FIPS_OVERHEAD as usize + body.len() + coords_size;
            if total_wire <= self.transport_mtu() as usize {
                (true, Some(src), Some(dst))
            } else {
                // Coords don't fit piggybacked — send standalone CoordsWarmup first
                if let Err(e) = self.send_coords_warmup(dest_addr).await {
                    debug!(dest = %self.peer_display_name(dest_addr), error = %e,
                        "Failed to send standalone CoordsWarmup before data packet");
                }
                (false, None, None)
            }
        } else {
            (false, None, None)
        };

        // Decrement warmup counter if we sent coords (piggybacked or standalone)
        if warming && let Some(entry) = self.sessions.get_mut(dest_addr) {
            entry.set_coords_warmup_remaining(entry.coords_warmup_remaining() - 1);
        }

        // FSP flags: CP if coords ride along. The key-epoch bit, like the
        // timestamp and the spin bit, comes from the epoch the frame is
        // sealed under.
        let flags = if include_coords { FSP_FLAG_CP } else { 0 };

        // ── Pipelined FSP+FMP fast path (unix + UDP) ──
        // Both AEAD layers + the sendmmsg syscall run on the encrypt
        // worker. The rx_loop only builds the wire buffer + reserves
        // counters on both sessions. Falls through to the legacy
        // sync FSP encrypt + send_session_datagram path on any
        // prereq miss (non-UDP, no worker, no cipher, …).
        #[cfg(unix)]
        if self
            .try_send_session_data_pipelined(PipelinedSend {
                dest_addr,
                bytes,
                now,
                fsp_flags: flags,
                body: &body,
                my_coords: my_coords.as_ref(),
                dest_coords: dest_coords.as_ref(),
            })
            .await?
        {
            return Ok(());
        }

        // Borrow session for counter + encryption (after potential standalone send)
        let local = self.session_node_keys();
        let entry = self
            .sessions
            .get_mut(dest_addr)
            .ok_or_else(|| NodeError::SendFailed {
                node_addr: *dest_addr,
                reason: "no session".into(),
            })?;
        // Seal under the current epoch, with the 12-byte FSP header built on
        // the reserved counter as the AAD.
        let frame = entry
            .seal_frame(now, flags, msg_type, &body)
            .map_err(|e| seal_error(*dest_addr, e))?;
        entry.data_sent(now, &local);
        let unsent = Unsent::Session {
            dest: *dest_addr,
            tag: frame.tag,
            counter: frame.counter,
        };

        // Assemble: header(12) + [coords] + ciphertext
        let mut fsp_payload = Vec::with_capacity(FSP_HEADER_SIZE + frame.ciphertext.len() + 200);
        fsp_payload.extend_from_slice(&frame.header);
        if let (Some(src), Some(dst)) = (&my_coords, &dest_coords) {
            encode_coords(src, &mut fsp_payload);
            encode_coords(dst, &mut fsp_payload);
        }
        fsp_payload.extend_from_slice(&frame.ciphertext);

        let my_addr = *self.node_addr();
        let mut datagram = SessionDatagram::new(my_addr, *dest_addr, fsp_payload)
            .with_ttl(self.config().node.session.default_ttl);

        self.send_session_datagram_or_record(&mut datagram, unsent)
            .await?;

        // Re-borrow after send (which borrowed &mut self)
        if let Some(entry) = self.sessions.get_mut(dest_addr) {
            entry.record_sent(bytes);
            if let Some(mmp) = entry.mmp_mut() {
                mmp.sender
                    .record_sent(frame.counter, frame.timestamp, frame.ciphertext.len());
            }
            entry.touch(now);
        }

        Ok(())
    }

    /// Pipelined send: FSP+FMP AEAD + sendmsg on the encrypt worker.
    ///
    /// Returns `Ok(true)` when the worker accepted the job (caller is
    /// done), `Ok(false)` on prereq miss (non-UDP, no worker, no
    /// cipher) so the caller falls back to the legacy synchronous
    /// path. `Err` on routing / state errors that prevent any send.
    ///
    /// Wire layout built directly (no intermediate `inner_plaintext`
    /// or `fsp_payload` Vecs):
    /// ```text
    ///   [16 FMP header][8 link-ts][1 SessionDatagram][1 ttl][2 mtu]
    ///   [16 src_addr][16 dest_addr][12 FSP header][coords?]
    ///   [FSP plaintext]    <- worker seals here, appends FSP tag,
    ///                         then seals the full FMP plaintext and
    ///                         appends the FMP tag.
    /// ```
    #[cfg(unix)]
    async fn try_send_session_data_pipelined(
        &mut self,
        send: PipelinedSend<'_>,
    ) -> Result<bool, NodeError> {
        let dest_addr = send.dest_addr;
        let Some(workers) = self.runtime.pools.encrypt().cloned() else {
            return Ok(false);
        };

        #[cfg(test)]
        crate::node::tests::link_bench::added_clones(&self.context);

        let Some(next_hop_addr) = self.find_next_hop(dest_addr).map(|peer| *peer.node_addr())
        else {
            return Err(NodeError::SendFailed {
                node_addr: *dest_addr,
                reason: "no route to destination".into(),
            });
        };

        // Read the next hop's link MTU, or the smaller size its active path
        // is proven to carry, for the SessionDatagram's path_mtu field. Saves a path_mtu round-
        // trip vs the legacy path where we'd seed in
        // send_session_datagram.
        let path_mtu = self.next_mtu(&next_hop_addr).unwrap_or(u16::MAX);

        // Extract next-hop info in one peers/sessions borrow scope.
        let (their_index, transport_id, remote_addr, timestamp_ms, fmp_flags) = {
            let peer = self
                .peers
                .get_mut(&next_hop_addr)
                .ok_or(NodeError::PeerNotFound(next_hop_addr))?;
            let their_index = peer.their_index().ok_or_else(|| NodeError::SendFailed {
                node_addr: next_hop_addr,
                reason: "no their_index".into(),
            })?;
            let transport_id = peer.transport_id().ok_or_else(|| NodeError::SendFailed {
                node_addr: next_hop_addr,
                reason: "no transport_id".into(),
            })?;
            let remote_addr =
                peer.current_addr()
                    .cloned()
                    .ok_or_else(|| NodeError::SendFailed {
                        node_addr: next_hop_addr,
                        reason: "no current_addr".into(),
                    })?;
            let timestamp_ms = peer.session_elapsed_ms();
            let sp_flag = peer.mmp().map(|m| m.spin_bit.tx_bit()).unwrap_or(false);
            let mut fmp_flags = if sp_flag { FLAG_SP } else { 0 };
            if peer.current_k_bit() {
                fmp_flags |= FLAG_KEY_EPOCH;
            }
            if !peer.has_session() {
                return Err(NodeError::SendFailed {
                    node_addr: next_hop_addr,
                    reason: "no noise session".into(),
                });
            }
            (
                their_index,
                transport_id,
                remote_addr,
                timestamp_ms,
                fmp_flags,
            )
        };
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let connected_socket = self
            .peers
            .get(&next_hop_addr)
            .and_then(|peer| peer.connected_udp());

        // Need a UDP transport (this whole path is sendmsg-on-raw-fd).
        let transport = self
            .runtime
            .transports
            .get(&transport_id)
            .ok_or(NodeError::TransportNotFound(transport_id))?;
        let TransportHandle::Udp(udp) = transport else {
            return Ok(false);
        };
        let socket_addr_opt = {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                match connected_socket.as_ref() {
                    Some(s) => Some(s.peer_addr()),
                    None => udp.resolve_for_off_task(&remote_addr).await.ok(),
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                udp.resolve_for_off_task(&remote_addr).await.ok()
            }
        };
        let Some(socket_addr) = socket_addr_opt else {
            return Ok(false);
        };
        let Some(socket) = udp.async_socket() else {
            return Ok(false);
        };
        let stats = udp.stats().clone();

        // The FSP message, counter and cipher, each fixed by the current
        // epoch — a separate session from the next-hop FMP session.
        let local = self.session_node_keys();
        let fsp = {
            let entry = self
                .sessions
                .get_mut(dest_addr)
                .ok_or_else(|| NodeError::SendFailed {
                    node_addr: *dest_addr,
                    reason: "no session".into(),
                })?;
            if let Some(mmp) = entry.mmp_mut() {
                mmp.path_mtu.seed_source_mtu(path_mtu);
            }
            match entry.reserve_send(
                send.now,
                send.fsp_flags,
                SessionMessageType::DataPacket.to_byte(),
                send.body,
            ) {
                Ok(Some(reserved)) => {
                    entry.data_sent(send.now, &local);
                    reserved
                }
                Ok(None) => return Ok(false),
                Err(SealFailure::NotEstablished) => {
                    return Err(NodeError::SendFailed {
                        node_addr: *dest_addr,
                        reason: "session not established".into(),
                    });
                }
                Err(SealFailure::Noise(e)) => {
                    return Err(NodeError::SendFailed {
                        node_addr: *dest_addr,
                        reason: format!("session counter reservation failed: {}", e),
                    });
                }
            }
        };

        let coords_size = match (send.my_coords, send.dest_coords) {
            (Some(src), Some(dst)) => coords_wire_size(src) + coords_wire_size(dst),
            _ => 0,
        };
        // FMP inner = [link-ts u64][SessionDatagram-encoded after msg_type] + [FSP-encrypted blob]
        // SessionDatagram-encoded includes: [0x00 type][ttl][mtu][src][dest][fsp_payload]
        // fsp_payload = [fsp_header][coords][fsp_plaintext][16-byte FSP tag]
        let link_plaintext_len =
            SESSION_DATAGRAM_HEADER_SIZE + FSP_HEADER_SIZE + coords_size + fsp.plaintext.len();
        let fmp_inner_len = 4 + link_plaintext_len + fips_core::noise::TAG_SIZE;

        // The session counter is used from here on: a message that does not
        // leave records it, so the destination's report does not read it as
        // path loss.
        let fsp_unsent = Unsent::Session {
            dest: *dest_addr,
            tag: fsp.tag,
            counter: fsp.counter,
        };

        // FMP counter + header (the AAD for the outer AEAD seal), with the
        // send key, from the link's rekey machine, which fixes them for the
        // session `their_index`, the K-bit and the timestamp were read from.
        let (fmp_counter, fmp_cipher, fmp_unsent) = {
            let Some(peer) = self.peers.get_mut(&next_hop_addr) else {
                self.runtime.unsent.push(fsp_unsent);
                return Err(NodeError::PeerNotFound(next_hop_addr));
            };
            let sealed = match peer.seal(crate::peer::peer_now()) {
                Ok(sealed) => sealed,
                Err(e) => {
                    self.runtime.unsent.push(fsp_unsent);
                    return Err(NodeError::SendFailed {
                        node_addr: next_hop_addr,
                        reason: format!(
                            "counter reservation failed: {}",
                            crate::node::link_seal_error(e)
                        ),
                    });
                }
            };
            let fmp_unsent = Unsent::Link {
                peer: next_hop_addr,
                tag: sealed.tag,
                counter: sealed.counter,
            };
            let Some(fmp_cipher) = sealed.key.key().cloned() else {
                // The fallback reserves counters of its own.
                self.runtime.unsent.push(fsp_unsent);
                self.runtime.unsent.push(fmp_unsent);
                return Ok(false);
            };
            (sealed.counter, fmp_cipher, fmp_unsent)
        };
        let fmp_header =
            build_established_header(their_index, fmp_counter, fmp_flags, fmp_inner_len as u16);

        // Build the wire buffer once, in place. The two FSP/FMP tags
        // are appended by the worker after the seals — reserve their
        // capacity here so the worker doesn't have to re-grow.
        let wire_capacity = ESTABLISHED_HEADER_SIZE + fmp_inner_len + fips_core::noise::TAG_SIZE;
        let mut wire_buf = Vec::with_capacity(wire_capacity);
        wire_buf.extend_from_slice(&fmp_header);
        wire_buf.extend_from_slice(&timestamp_ms.to_le_bytes());
        // SessionDatagram-encoded layout (matches `SessionDatagram::encode`):
        wire_buf.push(LinkMessageType::SessionDatagram.to_byte());
        wire_buf.push(self.config().node.session.default_ttl);
        wire_buf.extend_from_slice(&path_mtu.to_le_bytes());
        wire_buf.extend_from_slice(self.node_addr().as_bytes());
        wire_buf.extend_from_slice(dest_addr.as_bytes());
        // FSP layer (worker seals on `inner_plaintext` portion):
        let fsp_aad_offset = wire_buf.len();
        wire_buf.extend_from_slice(&fsp.header);
        if let (Some(src), Some(dst)) = (send.my_coords, send.dest_coords) {
            encode_coords(src, &mut wire_buf);
            encode_coords(dst, &mut wire_buf);
        }
        let fsp_plaintext_offset = wire_buf.len();
        wire_buf.extend_from_slice(&fsp.plaintext);

        // Stats update — predict size exactly (ChaCha20-Poly1305 tag
        // is constant 16 bytes).
        let predicted_bytes = wire_capacity;
        if let Some(peer) = self.peers.get_mut(&next_hop_addr) {
            peer.link_stats_mut().record_sent(predicted_bytes);
            if let Some(mmp) = peer.mmp_mut() {
                mmp.sender
                    .record_sent(fmp_counter, timestamp_ms, predicted_bytes);
            }
        }
        self.metrics()
            .forwarding
            .record_originated(link_plaintext_len + fips_core::noise::TAG_SIZE);

        if let Some(entry) = self.sessions.get_mut(dest_addr) {
            entry.record_sent(send.bytes);
            entry.record_sent_wire_len(wire_capacity);
            if let Some(mmp) = entry.mmp_mut() {
                mmp.sender.record_sent(
                    fsp.counter,
                    fsp.timestamp,
                    fsp.plaintext.len() + fips_core::noise::TAG_SIZE,
                );
            }
            entry.touch(send.now);
        }

        let dispatched = workers.dispatch(crate::node::encrypt_worker::FmpSendJob {
            cipher: fmp_cipher,
            counter: fmp_counter,
            wire_buf,
            fsp_seal: Some(crate::node::encrypt_worker::FspSealJob {
                cipher: fsp.key,
                counter: fsp.counter,
                aad_offset: fsp_aad_offset,
                plaintext_offset: fsp_plaintext_offset,
            }),
            socket,
            dest_addr: socket_addr,
            transport: transport_id,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            connected_socket,
            stats,
            // Bulk endpoint data: drop on UDP backpressure so the
            // worker queue keeps moving instead of stranding under
            // sustained congestion.
            drop_on_backpressure: true,
            queued_at: None,
            unsent: Some(UnsentNote::new(
                self.runtime.unsent.clone(),
                fmp_unsent,
                Some(fsp_unsent),
            )),
        });
        if let Err(job) = dispatched {
            self.send_refused_job_inline(*job, transport_id, &remote_addr, next_hop_addr)
                .await;
        }
        Ok(true)
    }

    /// Seal and send a job the encrypt worker for its next hop refused
    /// because that worker has exited, using the FSP and FMP counters the
    /// job already reserved so neither counter is skipped. Stats were
    /// recorded before dispatch and now describe this packet.
    ///
    /// A failure is logged and swallowed, as the worker does with its own:
    /// the caller sees the same result whichever of the two sent the packet.
    #[cfg(unix)]
    async fn send_refused_job_inline(
        &self,
        mut job: crate::node::encrypt_worker::FmpSendJob,
        transport_id: fips_core::transport::TransportId,
        remote_addr: &fips_core::transport::TransportAddr,
        next_hop_addr: NodeAddr,
    ) {
        // A packet that does not leave records its counters.
        let unsent = job.unsent.take();
        let wire = match job.seal_inline() {
            Ok(wire) => wire,
            Err(error) => {
                debug!(next_hop = %next_hop_addr, %error, "Inline seal of session data failed");
                unsent.into_iter().for_each(UnsentNote::record);
                return;
            }
        };
        let Some(transport) = self.runtime.transports.get(&transport_id) else {
            debug!(next_hop = %next_hop_addr, "Transport gone before inline send of session data");
            unsent.into_iter().for_each(UnsentNote::record);
            return;
        };
        if let Err(error) = transport.send_existing(remote_addr, &wire).await {
            debug!(next_hop = %next_hop_addr, %error, "Inline send of session data failed");
            unsent.into_iter().for_each(UnsentNote::record);
        }
    }

    /// Send one of the IPv6 adapter's datagrams, already compressed, on the
    /// IPv6 shim port (256): `send_session_data` with `src_port=256,
    /// dst_port=256`.
    pub(in crate::node) async fn send_shim(
        &mut self,
        dest_addr: &NodeAddr,
        payload: &[u8],
    ) -> Result<(), NodeError> {
        self.send_session_data(dest_addr, FSP_PORT_IPV6_SHIM, FSP_PORT_IPV6_SHIM, payload)
            .await
    }

    /// Compress an IPv6 packet as the adapter does and send it on the shim
    /// port, for tests that hand the node a whole packet.
    #[cfg(test)]
    pub(in crate::node) async fn send_ipv6_packet(
        &mut self,
        dest_addr: &NodeAddr,
        ipv6_packet: &[u8],
    ) -> Result<(), NodeError> {
        let compressed =
            crate::ipv6tun::ipv6_shim::compress_ipv6(ipv6_packet).ok_or_else(|| {
                NodeError::SendFailed {
                    node_addr: *dest_addr,
                    reason: "IPv6 header compression failed".into(),
                }
            })?;
        self.send_shim(dest_addr, &compressed).await
    }

    /// Send a non-data session message (reports, notifications) over an established session.
    ///
    /// Similar to `send_session_data()` but:
    /// - Takes an explicit `msg_type` byte (0x11, 0x12, 0x13, etc.)
    /// - Never includes COORDS_PRESENT (reports are lightweight)
    /// - Takes the key-epoch bit, the timestamp and the spin bit from the
    ///   epoch it is sealed under, as every send path does
    /// - Records the send in MMP sender state
    pub(in crate::node) async fn send_session_msg(
        &mut self,
        dest_addr: &NodeAddr,
        msg_type: u8,
        payload: &[u8],
    ) -> Result<(), NodeError> {
        let now = Self::session_now();

        let entry = self
            .sessions
            .get_mut(dest_addr)
            .ok_or_else(|| NodeError::SendFailed {
                node_addr: *dest_addr,
                reason: "no session".into(),
            })?;

        // Seal under the current epoch with no CP flag, the 12-byte FSP
        // header built on the reserved counter as the AAD.
        let frame = entry
            .seal_frame(now, 0, msg_type, payload)
            .map_err(|e| seal_error(*dest_addr, e))?;
        let unsent = Unsent::Session {
            dest: *dest_addr,
            tag: frame.tag,
            counter: frame.counter,
        };

        // Assemble: header(12) + ciphertext (no coords)
        let mut fsp_payload = Vec::with_capacity(FSP_HEADER_SIZE + frame.ciphertext.len());
        fsp_payload.extend_from_slice(&frame.header);
        fsp_payload.extend_from_slice(&frame.ciphertext);

        let my_addr = *self.node_addr();
        let mut datagram = SessionDatagram::new(my_addr, *dest_addr, fsp_payload)
            .with_ttl(self.config().node.session.default_ttl);

        self.send_session_datagram_or_record(&mut datagram, unsent)
            .await?;

        // Record in MMP sender state (no touch — MMP reports don't reset idle timer)
        if let Some(entry) = self.sessions.get_mut(dest_addr)
            && let Some(mmp) = entry.mmp_mut()
        {
            mmp.sender
                .record_sent(frame.counter, frame.timestamp, frame.ciphertext.len());
        }

        Ok(())
    }

    /// Send a standalone CoordsWarmup message to warm transit node caches.
    ///
    /// Constructs an encrypted FSP message with CP flag set and
    /// msg_type=CoordsWarmup. Transit nodes extract the cleartext
    /// coordinates via `try_warm_coord_cache()` (same as CP-flagged data
    /// packets). The encrypted inner payload is the 6-byte inner header
    /// with no application data.
    pub(in crate::node) async fn send_coords_warmup(
        &mut self,
        dest_addr: &NodeAddr,
    ) -> Result<(), NodeError> {
        let now = Self::session_now();

        // A warmup's only content is the two coordinates; with none cached
        // for the destination, ours would stand in for its own.
        let Some(dest_coords) = self.cached_dest_coords(dest_addr) else {
            trace!(
                dest = %self.peer_display_name(dest_addr),
                "No cached coordinates for destination, skipping CoordsWarmup"
            );
            return Ok(());
        };
        let my_coords = self.tree_state.my_coords().clone();

        let entry = self
            .sessions
            .get_mut(dest_addr)
            .ok_or_else(|| NodeError::SendFailed {
                node_addr: *dest_addr,
                reason: "no session".into(),
            })?;
        // FSP inner header only, no body payload, sealed under the current
        // epoch with the CP flag; the key-epoch bit is that epoch's, as on
        // every other message.
        let msg_type = SessionMessageType::CoordsWarmup.to_byte();
        let frame = entry
            .seal_frame(now, FSP_FLAG_CP, msg_type, &[])
            .map_err(|e| seal_error(*dest_addr, e))?;
        let unsent = Unsent::Session {
            dest: *dest_addr,
            tag: frame.tag,
            counter: frame.counter,
        };

        // Assemble: header(12) + coords + ciphertext
        let coords_size = coords_wire_size(&my_coords) + coords_wire_size(&dest_coords);
        let mut fsp_payload =
            Vec::with_capacity(FSP_HEADER_SIZE + coords_size + frame.ciphertext.len());
        fsp_payload.extend_from_slice(&frame.header);
        encode_coords(&my_coords, &mut fsp_payload);
        encode_coords(&dest_coords, &mut fsp_payload);
        fsp_payload.extend_from_slice(&frame.ciphertext);

        let my_addr = *self.node_addr();
        let mut datagram = SessionDatagram::new(my_addr, *dest_addr, fsp_payload)
            .with_ttl(self.config().node.session.default_ttl);

        self.send_session_datagram_or_record(&mut datagram, unsent)
            .await?;

        // Record in MMP (infrastructure traffic — no idle timer touch)
        if let Some(entry) = self.sessions.get_mut(dest_addr)
            && let Some(mmp) = entry.mmp_mut()
        {
            mmp.sender
                .record_sent(frame.counter, frame.timestamp, frame.ciphertext.len());
        }

        debug!(dest = %self.peer_display_name(dest_addr), "Sent standalone CoordsWarmup");
        Ok(())
    }

    /// [`Self::send_session_datagram`] for a datagram carrying a session
    /// message sealed on the counter `unsent` names: a send that fails
    /// records the counter as used for a message that never left.
    pub(in crate::node) async fn send_session_datagram_or_record(
        &mut self,
        datagram: &mut SessionDatagram,
        unsent: Unsent,
    ) -> Result<(), NodeError> {
        let sent = self.send_session_datagram(datagram).await;
        if sent.is_err() {
            self.runtime.unsent.push(unsent);
        }
        sent
    }

    /// Route and send a SessionDatagram through the mesh.
    ///
    /// Finds the next hop for the destination, seeds path_mtu from the
    /// first-hop transport MTU, and sends as an encrypted link message.
    pub(in crate::node) async fn send_session_datagram(
        &mut self,
        datagram: &mut SessionDatagram,
    ) -> Result<(), NodeError> {
        let next_hop_addr = match self.find_next_hop(&datagram.dest_addr) {
            Some(peer) => *peer.node_addr(),
            None => {
                return Err(NodeError::SendFailed {
                    node_addr: datagram.dest_addr,
                    reason: "no route to destination".into(),
                });
            }
        };

        // Seed path_mtu from the first hop's MTU (same as forwarding path)
        if let Some(mtu) = self.next_mtu(&next_hop_addr) {
            datagram.path_mtu = datagram.path_mtu.min(mtu);
        }

        // Source-side: seed our PathMtuState.current_mtu from the outbound
        // transport MTU so it doesn't stay at u16::MAX until the destination
        // sends a PathMtuNotification back.
        if let Some(entry) = self.sessions.get_mut(&datagram.dest_addr)
            && let Some(mmp) = entry.mmp_mut()
        {
            mmp.path_mtu.seed_source_mtu(datagram.path_mtu);
        }

        let encoded = datagram.encode();
        self.send_encrypted_link_message(&next_hop_addr, &encoded)
            .await?;
        self.metrics().forwarding.record_originated(encoded.len());

        // Evidence for the reactive path-MTU carrier. A transit hop
        // re-encapsulates what it forwards, so the frame that overflows a
        // downstream link is the size this frame is here.
        if let Some(entry) = self.sessions.get_mut(&datagram.dest_addr) {
            entry.record_sent_wire_len(link_wire_len(encoded.len()));
        }
        Ok(())
    }

    /// Look up destination coordinates in the coordinate cache, with no
    /// fallback.
    ///
    /// Use this wherever the coordinates go on the wire as the destination's
    /// own: a miss must not be filled with ours, which every receiver would
    /// file under the destination's address.
    pub(in crate::node) fn cached_dest_coords(
        &self,
        dest: &NodeAddr,
    ) -> Option<crate::proto::stp::TreeCoordinate> {
        self.coord_cache.get(dest, Self::route_now()).cloned()
    }
}

/// The body of a data message: `[src_port:2 LE][dst_port:2 LE][payload...]`.
fn port_body(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(FSP_PORT_HEADER_SIZE + payload.len());
    body.extend_from_slice(&src_port.to_le_bytes());
    body.extend_from_slice(&dst_port.to_le_bytes());
    body.extend_from_slice(payload);
    body
}

/// The body in which [`Node::send_shim`] sends one of the IPv6 adapter's datagrams.
pub(super) fn shim_body(payload: &[u8]) -> Vec<u8> {
    port_body(FSP_PORT_IPV6_SHIM, FSP_PORT_IPV6_SHIM, payload)
}

/// The send failure a refused session seal is reported as, worded as the
/// session's own encrypt refusals have always been.
fn seal_error(node_addr: NodeAddr, failure: SealFailure) -> NodeError {
    let reason = match failure {
        SealFailure::NotEstablished => "session not established".into(),
        SealFailure::Noise(e) => format!("session encrypt failed: {}", e),
    };
    NodeError::SendFailed { node_addr, reason }
}
