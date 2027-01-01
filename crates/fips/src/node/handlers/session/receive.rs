//! Receiving an encrypted session message, from its header to the handler of
//! its type.

use crate::ipv6tun::inbound;
use crate::ipv6tun::lifecycle::Delivery;
use crate::ipv6tun::link::Deliver;
use crate::node::Node;
use crate::node::session::{Arrival, Opened, Unreadable};
use crate::proto::fsp::wire::{
    FSP_HEADER_SIZE, FSP_PORT_HEADER_SIZE, FSP_PORT_IPV6_SHIM, FspEncryptedHeader, check_header,
    check_inner, check_sealed, fsp_strip_inner_header, parse_encrypted_coords,
};
use crate::proto::fsp::{FspInnerFlags, SessionMessageType};
use fips_core::identity::NodeAddr;
use fips_core::proto::rekey::Reason;

impl Node {
    /// Handle an encrypted session message (phase 0x0, U flag clear).
    ///
    /// Full FSP receive pipeline:
    /// 1. Parse FspEncryptedHeader (12 bytes) → counter, flags, header_bytes,
    ///    discarding a header with a reserved prefix bit set
    /// 2. If CP flag: parse the cleartext coords, keeping the source's
    /// 3. Discard a message whose payload_len is not its ciphertext less
    ///    the tag
    /// 4. Session lookup (must be Established)
    /// 5. AEAD decrypt with AAD = header_bytes
    /// 6. Strip FSP inner header → timestamp, msg_type, inner_flags, and
    ///    discard a message with a reserved inner flag set: it takes its
    ///    replay row but is not processed (FRC-1501)
    /// 7. Once a key of the session has authenticated the message, write the
    ///    source coordinates under the peer's address
    /// 8. Dispatch by msg_type
    ///
    /// For a held peer, every frame that reaches the session lookup is
    /// counted on its entry for the redial-loop rule (`note_session`): one
    /// that authenticates, and one that cannot be read, apart by whether it
    /// came over the peer's own link (`link_peer`).
    pub(super) async fn handle_encrypted_session_msg(
        &mut self,
        src_addr: &NodeAddr,
        link_peer: &NodeAddr,
        payload: &[u8],
        path_mtu: u16,
        ce_flag: bool,
    ) {
        // Parse the 12-byte encrypted header (includes the 4-byte prefix)
        let header = match FspEncryptedHeader::parse(payload) {
            Some(h) => h,
            None => {
                debug!(
                    len = payload.len(),
                    "Encrypted session message too short for FSP header"
                );
                return;
            }
        };
        if let Err(e) = check_header(&header) {
            debug!(flags = header.flags, error = %e, "Encrypted session message discarded");
            return;
        }

        // Determine where ciphertext starts (after header, optionally after coords)
        let mut ciphertext_offset = FSP_HEADER_SIZE;

        // If CP flag set, parse cleartext coords between header and ciphertext.
        // The source's are written only once the message authenticates; the
        // destination's are this node's own and are never written.
        let mut stated = None;
        if header.has_coords() {
            let coord_data = &payload[FSP_HEADER_SIZE..];
            match parse_encrypted_coords(coord_data) {
                Ok((src_coords, _, bytes_consumed)) => {
                    stated = src_coords;
                    ciphertext_offset += bytes_consumed;
                }
                Err(e) => {
                    debug!(error = %e, "Failed to parse coords from encrypted session message");
                    return;
                }
            }
        }

        // Every check but inner_flags is made before any key is tried
        // (FRC-1501).
        let sealed = payload.len().saturating_sub(ciphertext_offset);
        if let Err(e) = check_sealed(&header, sealed) {
            debug!(
                payload_len = header.payload_len,
                sealed,
                error = %e,
                "Encrypted session message discarded"
            );
            return;
        }

        // Which epoch reads it, and what that changes, is decided by the
        // session. The node's keys are lent, so a frame copies none.
        let opened = self.sessions.open_frame(
            src_addr,
            &header,
            payload,
            ciphertext_offset,
            Self::session_now(),
            &self.context.keys,
        );
        let opened = match opened {
            Ok(opened) => opened,
            Err(why) => {
                self.log_unreadable(src_addr, why);
                if why == Unreadable::NoSession || !node_fault!(SplitSkipsUnestablished) {
                    self.note_session(src_addr, link_peer, false);
                }
                return;
            }
        };
        let Opened {
            frame,
            delivered,
            refused,
            effects,
        } = opened;
        if let Some(reason) = refused {
            // The upper layer retransmits. The name is the one without the
            // session's key.
            debug!(
                src = %self.display_name(src_addr, false),
                counter = header.counter,
                ?reason,
                "Session AEAD decryption failed (all epochs)"
            );
        }
        self.run_sessions(effects).await;
        // A replay is a copy of a frame that was readable once.
        if delivered.is_some() {
            self.note_session(src_addr, link_peer, true);
        } else if refused == Some(Reason::FrameUnauthenticated) {
            self.note_session(src_addr, link_peer, false);
        }

        let Some((range, tag)) = delivered else {
            return;
        };
        let Some(plaintext) = frame.get(range) else {
            return;
        };

        // Strip FSP inner header (6 bytes). A message whose inner header is
        // short or sets a reserved inner flag has taken its replay row above
        // but is not processed, and that includes the coordinate write
        // (FRC-1501).
        let (timestamp, msg_type, inner_flags_byte, rest) = match fsp_strip_inner_header(plaintext)
        {
            Some(parts) => parts,
            None => {
                debug!(src = %self.peer_display_name(src_addr), "Decrypted payload too short for FSP inner header");
                return;
            }
        };
        if let Err(e) = check_inner(inner_flags_byte) {
            debug!(
                src = %self.peer_display_name(src_addr),
                inner_flags = inner_flags_byte,
                error = %e,
                "Session message discarded after authentication"
            );
            return;
        }
        if let Some(coords) = stated {
            self.write_stated(src_addr, coords);
        }

        let data = matches!(
            SessionMessageType::from_byte(msg_type),
            Some(SessionMessageType::DataPacket)
        );
        let arrival = Arrival {
            counter: header.counter,
            timestamp,
            len: plaintext.len(),
            ce: ce_flag,
            spin: FspInnerFlags::from_byte(inner_flags_byte).spin_bit,
            path_mtu,
            now: Self::session_now(),
        };
        let sender = self.sessions.arrived(src_addr, tag, arrival, data);

        // Dispatch by msg_type
        match SessionMessageType::from_byte(msg_type) {
            Some(SessionMessageType::DataPacket) => {
                // msg_type 0x10: port-multiplexed service dispatch
                if rest.len() < FSP_PORT_HEADER_SIZE {
                    debug!(len = rest.len(), "DataPacket too short for port header");
                    return;
                }
                let src_port = u16::from_le_bytes([rest[0], rest[1]]);
                let dst_port = u16::from_le_bytes([rest[2], rest[3]]);
                let service_payload = &rest[FSP_PORT_HEADER_SIZE..];

                match dst_port {
                    FSP_PORT_IPV6_SHIM => {
                        // Counted as it arrives, before the adapter rebuilds
                        // the packet, so one whose payload is not a packet
                        // counts too.
                        if ce_flag {
                            self.metrics().congestion.ce_received.inc();
                        }
                        // The sender's key, which the handler above has proven:
                        // it accepts nothing but an Established session. Like
                        // the native dispatch below, only the delivery is
                        // skipped without one; this message's bookkeeping after
                        // the dispatch is still owed.
                        if let Some(peer) = sender {
                            let len = service_payload.len();
                            let delivery = self.runtime.adapter.ipv6tun_mut().deliver(Deliver {
                                peer,
                                payload: inbound::with_room(service_payload),
                                ce: ce_flag,
                            });
                            match delivery {
                                Delivery::Delivered => {}
                                Delivery::NoDevice => {
                                    trace!(
                                        src = %self.peer_display_name(src_addr),
                                        "IPv6 shim packet decompressed (no TUN interface)"
                                    );
                                }
                                Delivery::Closed(e) => {
                                    debug!(error = %e, "Failed to deliver decompressed IPv6 packet to TUN");
                                }
                                Delivery::Malformed => {
                                    debug!(
                                        src = %self.peer_display_name(src_addr),
                                        len,
                                        "IPv6 shim decompression failed"
                                    );
                                }
                                Delivery::Stray => {
                                    debug!(
                                        src = %self.peer_display_name(src_addr),
                                        len,
                                        "Dropped an ICMPv6 error not about a packet we sent its sender"
                                    );
                                }
                            }
                        }
                    }
                    _ => {
                        // Counted as it arrives, as on the IPv6 port, so a
                        // datagram the registry then drops is counted too.
                        if ce_flag {
                            self.metrics().congestion.ce_received.inc();
                        }
                        // Every other port belongs to the native datagram API,
                        // which decides between an established flow, a listener
                        // and a drop. The same decision serves the debug
                        // arrival command, so the rule was exercised before
                        // this call site existed.
                        // The peer's key comes from the session entry rather
                        // than from the wire: the handler above refuses
                        // anything but an Established session, and an
                        // Established entry holds the key its handshake
                        // attested. Nothing has to invert the node address.
                        let payload = service_payload.to_vec();
                        // The key was read from the entry after decryption, and
                        // this arm is reached only for an Established session,
                        // so there is one. Without it only the dispatch is
                        // skipped: the idle timer and the pending-outbound
                        // flush at the end of this function are this message's
                        // bookkeeping and are owed whether or not it had
                        // anywhere to go.
                        if let Some(peer_key) = sender.and_then(|key| key.to_xonly().ok()) {
                            let outcome = self
                                .native_deliver(*src_addr, peer_key, src_port, dst_port, payload);
                            if let crate::native::link::Outcome::Dropped(why) = outcome {
                                debug!(
                                    src = %self.peer_display_name(src_addr),
                                    dst_port,
                                    why = why.as_str(),
                                    "Unknown FSP service port, dropping DataPacket"
                                );
                            }
                        }
                    }
                }
            }
            Some(SessionMessageType::SenderReport) => {
                self.handle_session_sender_report(src_addr, rest);
            }
            Some(SessionMessageType::ReceiverReport) => {
                self.handle_session_receiver_report(src_addr, tag, rest);
            }
            Some(SessionMessageType::PathMtuNotification) => {
                self.handle_session_path_mtu_notification(src_addr, rest);
            }
            Some(SessionMessageType::CoordsWarmup) => {
                // Standalone coordinate warming — coords already extracted
                // from CP flag by transit nodes. No action needed at endpoint.
                trace!(src = %self.peer_display_name(src_addr), "CoordsWarmup received");
            }
            _ => {
                debug!(src = %self.peer_display_name(src_addr), msg_type, "Unknown session message type, dropping");
            }
        }

        // Only application data resets the idle timer and traffic counters —
        // MMP reports (SenderReport, ReceiverReport, PathMtuNotification) do not.
        if data {
            let now = Self::session_now();
            self.sessions.took_data(src_addr, rest.len(), now);
        }

        // Flush any pending outbound packets (e.g., simultaneous initiation
        // where responder also had queued outbound packets)
        self.flush_pending_packets(src_addr).await;
        self.flush_pending_native(src_addr).await;
    }

    /// Log why a frame of `src` was not read.
    fn log_unreadable(&self, src: &NodeAddr, why: Unreadable) {
        match why {
            Unreadable::NoSession => {
                debug!(src = %self.peer_display_name(src), "Encrypted session message for unknown session");
            }
            Unreadable::NotUp => debug!(
                src = %self.peer_display_name(src),
                "Encrypted message but session not established (awaiting handshake completion)"
            ),
        }
    }
}
