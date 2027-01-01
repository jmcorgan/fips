//! Sending: a session's data on the worker path and in line, its messages and
//! warmups, and the datagram each goes out in.

use super::carry::unsent;
#[cfg(unix)]
use crate::node::encrypt_worker::{FmpSendJob, FspSealJob};
#[cfg(unix)]
use crate::node::session::SessionInstant;
use crate::node::session::effect::{Ask, SessionEffect, WarmupFor};
use crate::node::session::{Booked, SealFailure};
#[cfg(unix)]
use crate::node::unsent::{Unsent, UnsentNote};
use crate::node::{Node, NodeError};
#[cfg(unix)]
use crate::proto::fmp::wire::{
    ESTABLISHED_HEADER_SIZE, FLAG_KEY_EPOCH, FLAG_SP, build_established_header,
};
use crate::proto::framing::FIPS_OVERHEAD;
#[cfg(unix)]
use crate::proto::fsp::wire::FSP_HEADER_SIZE;
use crate::proto::fsp::wire::{FSP_PORT_HEADER_SIZE, FSP_PORT_IPV6_SHIM};
#[cfg(unix)]
use crate::proto::link::LinkMessageType;
#[cfg(unix)]
use crate::proto::link::SESSION_DATAGRAM_HEADER_SIZE;
use crate::proto::link::SessionDatagram;
#[cfg(unix)]
use crate::proto::stp::TreeCoordinate;
use crate::proto::stp::coords_wire_size;
#[cfg(unix)]
use crate::proto::stp::encode_coords;
#[cfg(unix)]
use crate::transport::TransportHandle;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::transport::udp::ConnectedPeerSocket;
use fips_core::identity::NodeAddr;
#[cfg(unix)]
use fips_core::noise::TAG_SIZE;
#[cfg(unix)]
use fips_core::proto::rekey::{Sealed, SendCopy};
#[cfg(unix)]
use fips_core::transport::{TransportAddr, TransportId};
#[cfg(unix)]
use fips_core::utils::index::SessionIndex;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::sync::Arc;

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

/// A data message on its way to a worker.
#[cfg(unix)]
struct Data<'a> {
    /// Whom it goes to.
    dest: &'a NodeAddr,
    /// The bytes of the application's in it.
    bytes: usize,
    /// Its body, port header included, before the inner header.
    body: &'a [u8],
    /// The coordinates of both ends, if it carries them.
    coords: Option<&'a (TreeCoordinate, TreeCoordinate)>,
    /// When it is sent.
    now: SessionInstant,
}

/// The next hop of a frame that a worker seals, as read before a counter is taken
/// on either session.
#[cfg(unix)]
struct Hop {
    peer: NodeAddr,
    /// What its link carries, or the smaller size its active path is proven to.
    mtu: u16,
    /// Its index for this link.
    index: SessionIndex,
    /// The time of the link's session, in milliseconds.
    timestamp: u32,
    /// The flags of the link's frame.
    flags: u8,
    transport: TransportId,
    addr: TransportAddr,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    connected: Option<Arc<ConnectedPeerSocket>>,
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

        let refused = |why| seal_error(*dest_addr, why);
        let wants_coords = self.sessions.outgoing(dest_addr).map_err(refused)?;

        // With no coordinates cached for the destination, send without CP
        // and leave the warmup budget unspent: our own coordinates in the
        // destination's slot would be filed under its address by every
        // receiver, and the budget is better spent on the first frames after
        // discovery refills the cache.
        let place = if wants_coords {
            self.cached_dest_coords(dest_addr)
        } else {
            None
        };
        let mut coords = None;
        if let Some(theirs) = place {
            let ours = self.tree_state.my_coords().clone();
            let size = coords_wire_size(&ours) + coords_wire_size(&theirs);
            let total = FIPS_OVERHEAD as usize + body.len() + size;
            if total <= self.transport_mtu() as usize {
                coords = Some((ours, theirs));
            } else {
                // They do not fit beside the data, and go ahead of it.
                self.send_warmup(*dest_addr, WarmupFor::Data).await;
            }
            self.sessions.spend_warmup(dest_addr);
        }

        // With encrypt workers and a next hop over UDP, a worker seals both
        // layers and sends, and this task only takes the counters and builds
        // the frame. Anything that way needs and does not find leaves it to
        // the seal and send below.
        #[cfg(unix)]
        if self
            .send_by_worker(Data {
                dest: dest_addr,
                bytes,
                body: &body,
                coords: coords.as_ref(),
                now,
            })
            .await?
        {
            return Ok(());
        }

        let keys = &self.context.keys;
        let sealed = self
            .sessions
            .seal_data(dest_addr, coords.as_ref(), &body, now, keys);
        let (message, frame) = sealed.map_err(refused)?;
        let wire = self
            .originate(dest_addr, message, Some(unsent(*dest_addr, frame)))
            .await?;
        self.sessions.sent_data(
            dest_addr,
            Booked {
                frame,
                bytes,
                wire,
                now,
            },
        );
        Ok(())
    }

    /// Send `data` by an encrypt worker, which seals both layers and sends the
    /// frame off this task.
    ///
    /// Returns `Ok(true)` when the worker accepted the job (caller is
    /// done), and `Ok(false)` for the caller to seal and send on this task: with
    /// no workers, a next hop that is not reached over UDP or whose address is
    /// not known yet, or a key that is not handed out. `Err` on routing / state
    /// errors that prevent any send.
    ///
    /// The frame is built once, and sealed where it lies:
    /// ```text
    ///   [16 FMP header][4 link-ts][1 SessionDatagram][1 ttl][2 mtu]
    ///   [16 src_addr][16 dest_addr][12 FSP header][coords?]
    ///   [FSP plaintext]    <- worker seals here, appends FSP tag,
    ///                         then seals the full FMP plaintext and
    ///                         appends the FMP tag.
    /// ```
    #[cfg(unix)]
    async fn send_by_worker(&mut self, data: Data<'_>) -> Result<bool, NodeError> {
        let dest = data.dest;
        let Some(workers) = self.runtime.pools.encrypt().cloned() else {
            return Ok(false);
        };

        #[cfg(test)]
        crate::node::tests::link_bench::added_clones(&self.context);

        // Where it goes comes first: a next hop with no address costs no
        // counter.
        let hop = self.hop(dest)?;
        let transport = self.runtime.transports.get(&hop.transport);
        let transport = transport.ok_or(NodeError::TransportNotFound(hop.transport))?;
        // Need a UDP transport (this whole path is sendmsg-on-raw-fd).
        let TransportHandle::Udp(udp) = transport else {
            return Ok(false);
        };
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let to = match hop.connected.as_ref() {
            Some(socket) => Some(socket.peer_addr()),
            None => udp.resolve_for_off_task(&hop.addr).await.ok(),
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let to = udp.resolve_for_off_task(&hop.addr).await.ok();
        let (Some(to), Some(socket)) = (to, udp.async_socket()) else {
            return Ok(false);
        };
        let stats = udp.stats().clone();

        // The session's half: message, counter and key, each fixed by its
        // current epoch.
        let (coords, keys) = (data.coords.is_some(), &self.context.keys);
        let reserved = self
            .sessions
            .reserve(dest, coords, data.body, hop.mtu, data.now, keys);
        let fsp = match reserved {
            Ok(Some(fsp)) => fsp,
            Ok(None) => return Ok(false),
            Err(why) => return Err(reserve_error(*dest, why)),
        };
        // The session counter is used from here on: a message that does not
        // leave records it, so the destination's report does not read it as
        // path loss.
        let frame = fsp.counted();
        let fsp_unsent = unsent(*dest, frame);

        // The link's half: counter and key, fixed by its rekey machine for the
        // session that the hop's index, K-bit and timestamp were read from.
        let sealed = match self.seal_link(&hop.peer) {
            Ok(sealed) => sealed,
            Err(error) => {
                self.runtime.unsent.push(fsp_unsent);
                return Err(error);
            }
        };
        let fmp_counter = sealed.counter;
        let fmp_unsent = Unsent::Link {
            peer: hop.peer,
            tag: sealed.tag,
            counter: fmp_counter,
        };
        let Some(fmp_cipher) = sealed.key.into_key() else {
            // The send on this task takes counters of its own.
            self.runtime.unsent.push(fsp_unsent);
            self.runtime.unsent.push(fmp_unsent);
            return Ok(false);
        };

        // FMP inner = [link-ts u32][SessionDatagram-encoded] + [FSP-encrypted blob]
        // SessionDatagram-encoded includes: [0x00 type][ttl][mtu][src][dest][fsp_payload]
        // fsp_payload = [fsp_header][coords][fsp_plaintext][16-byte FSP tag]
        let coords_size = data.coords.map_or(0, |(ours, theirs)| {
            coords_wire_size(ours) + coords_wire_size(theirs)
        });
        let link_plaintext_len =
            SESSION_DATAGRAM_HEADER_SIZE + FSP_HEADER_SIZE + coords_size + fsp.plaintext.len();
        let fmp_inner_len = 4 + link_plaintext_len + TAG_SIZE;
        let fmp_header =
            build_established_header(hop.index, fmp_counter, hop.flags, fmp_inner_len as u16);

        // Build the wire buffer once, in place. The two FSP/FMP tags
        // are appended by the worker after the seals — reserve their
        // capacity here so the worker doesn't have to re-grow.
        let wire = ESTABLISHED_HEADER_SIZE + fmp_inner_len + TAG_SIZE;
        let mut wire_buf = Vec::with_capacity(wire);
        wire_buf.extend_from_slice(&fmp_header);
        wire_buf.extend_from_slice(&hop.timestamp.to_le_bytes());
        // SessionDatagram-encoded layout (matches `SessionDatagram::encode`):
        wire_buf.push(LinkMessageType::SessionDatagram.to_byte());
        wire_buf.push(self.config().node.session.default_ttl);
        wire_buf.extend_from_slice(&hop.mtu.to_le_bytes());
        wire_buf.extend_from_slice(self.node_addr().as_bytes());
        wire_buf.extend_from_slice(dest.as_bytes());
        // FSP layer (the worker seals from its plaintext on):
        let fsp_aad_offset = wire_buf.len();
        wire_buf.extend_from_slice(&fsp.header);
        if let Some((ours, theirs)) = data.coords {
            encode_coords(ours, &mut wire_buf);
            encode_coords(theirs, &mut wire_buf);
        }
        let fsp_plaintext_offset = wire_buf.len();
        wire_buf.extend_from_slice(&fsp.plaintext);

        // Counted as sent before the worker has it: the sizes are known
        // (each tag is 16 bytes), and nothing says later how it went but
        // for a counter that was used for nothing.
        if let Some(peer) = self.peers.get_mut(&hop.peer) {
            peer.link_stats_mut().record_sent(wire);
            if let Some(mmp) = peer.mmp_mut() {
                mmp.sender.record_sent(fmp_counter, hop.timestamp, wire);
            }
        }
        self.metrics()
            .forwarding
            .record_originated(link_plaintext_len + TAG_SIZE);
        self.sessions.sent_data(
            dest,
            Booked {
                frame,
                bytes: data.bytes,
                wire,
                now: data.now,
            },
        );

        let dispatched = workers.dispatch(FmpSendJob {
            cipher: fmp_cipher,
            counter: fmp_counter,
            wire_buf,
            fsp_seal: Some(FspSealJob {
                cipher: fsp.key,
                counter: fsp.counter,
                aad_offset: fsp_aad_offset,
                plaintext_offset: fsp_plaintext_offset,
            }),
            socket,
            dest_addr: to,
            transport: hop.transport,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            connected_socket: hop.connected,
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
            self.send_refused_job_inline(*job, hop.transport, &hop.addr, hop.peer)
                .await;
        }
        Ok(true)
    }

    /// The next hop toward `dest`, or why nothing can be sent there.
    #[cfg(unix)]
    fn hop(&mut self, dest: &NodeAddr) -> Result<Hop, NodeError> {
        let refused = |node_addr: NodeAddr, reason: &str| NodeError::SendFailed {
            node_addr,
            reason: reason.into(),
        };
        let next_hop = self.find_next_hop(dest).map(|peer| *peer.node_addr());
        let next_hop = next_hop.ok_or_else(|| refused(*dest, "no route to destination"))?;
        // It goes in the SessionDatagram's path_mtu field.
        let mtu = self.next_mtu(&next_hop).unwrap_or(u16::MAX);

        let peer = self
            .peers
            .get(&next_hop)
            .ok_or(NodeError::PeerNotFound(next_hop))?;
        let index = peer.their_index();
        let index = index.ok_or_else(|| refused(next_hop, "no their_index"))?;
        let transport = peer.transport_id();
        let transport = transport.ok_or_else(|| refused(next_hop, "no transport_id"))?;
        let addr = peer.current_addr().cloned();
        let addr = addr.ok_or_else(|| refused(next_hop, "no current_addr"))?;
        let timestamp = peer.session_elapsed_ms();
        let spin = peer.mmp().is_some_and(|m| m.spin_bit.tx_bit());
        let mut flags = if spin { FLAG_SP } else { 0 };
        if peer.current_k_bit() {
            flags |= FLAG_KEY_EPOCH;
        }
        if !peer.has_session() {
            return Err(refused(next_hop, "no noise session"));
        }
        Ok(Hop {
            peer: next_hop,
            mtu,
            index,
            timestamp,
            flags,
            transport,
            addr,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            connected: peer.connected_udp(),
        })
    }

    /// Take a counter of the link to `next_hop`, with a copy of its send key.
    #[cfg(unix)]
    fn seal_link(&mut self, next_hop: &NodeAddr) -> Result<Sealed<SendCopy>, NodeError> {
        let Some(peer) = self.peers.get_mut(next_hop) else {
            return Err(NodeError::PeerNotFound(*next_hop));
        };
        peer.seal(crate::peer::peer_now()).map_err(|refusal| {
            let why = crate::node::link_seal_error(refusal);
            NodeError::SendFailed {
                node_addr: *next_hop,
                reason: format!("counter reservation failed: {why}"),
            }
        })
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

    /// Send the coordinates of both ends to `dest_addr` in a message of their
    /// own, for the transits on the way to cache, as `why` asks for. That it
    /// failed is logged and changes nothing.
    pub(in crate::node) async fn send_warmup(&mut self, dest_addr: NodeAddr, why: WarmupFor) {
        let ask = Ask::Warmup {
            dest: dest_addr,
            why,
        };
        self.run_sessions(vec![SessionEffect::Send(ask)]).await;
    }

    /// Route and send a SessionDatagram through the mesh.
    ///
    /// Finds the next hop for the destination, seeds path_mtu from the
    /// first-hop transport MTU, and sends as an encrypted link message. Returns
    /// the size of its frame on that first link.
    pub(in crate::node) async fn send_session_datagram(
        &mut self,
        datagram: &mut SessionDatagram,
    ) -> Result<usize, NodeError> {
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
        self.sessions.routed(&datagram.dest_addr, datagram.path_mtu);

        let encoded = datagram.encode();
        self.send_encrypted_link_message(&next_hop_addr, &encoded)
            .await?;
        self.metrics().forwarding.record_originated(encoded.len());
        Ok(link_wire_len(encoded.len()))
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
pub(super) fn seal_error(node_addr: NodeAddr, failure: SealFailure) -> NodeError {
    let reason = match failure {
        SealFailure::NoSession => "no session".into(),
        SealFailure::NotEstablished => "session not established".into(),
        SealFailure::Noise(e) => format!("session encrypt failed: {}", e),
    };
    NodeError::SendFailed { node_addr, reason }
}

/// The send failure a counter that the session does not give for a worker's
/// message is reported as. The words for the keys' refusal are its own.
#[cfg(unix)]
fn reserve_error(node_addr: NodeAddr, failure: SealFailure) -> NodeError {
    match failure {
        SealFailure::Noise(e) => NodeError::SendFailed {
            node_addr,
            reason: format!("session counter reservation failed: {e}"),
        },
        failure => seal_error(node_addr, failure),
    }
}
