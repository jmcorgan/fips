//! The end-to-end handshake as it arrives: SessionSetup, SessionAck and
//! SessionMsg3, and the coordinates the peer states in them. A message that is
//! not one, or whose handshake message has the wrong size, ends here. What any
//! other comes to is decided by `Sessions` (`crate::node::session`).

use crate::node::Node;
use crate::node::session::SessionEvent;
use crate::node::session::effect::Setup;
use crate::proto::fsp::{SessionAck, SessionMsg3, SessionSetup};
use crate::proto::stp::TreeCoordinate;
use fips_core::identity::NodeAddr;
use fips_core::noise::{XK_HANDSHAKE_MSG1_SIZE, XK_HANDSHAKE_MSG2_SIZE, XK_HANDSHAKE_MSG3_SIZE};

impl Node {
    /// Handle an incoming SessionSetup (Noise XK msg1).
    ///
    /// The remote node wants to establish an end-to-end session with us, or to
    /// rekey one. See `Sessions::setup_came`.
    pub(super) async fn handle_session_setup(
        &mut self,
        src_addr: &NodeAddr,
        link_peer: &NodeAddr,
        inner: &[u8],
    ) {
        let setup = match SessionSetup::decode_strict(inner) {
            Ok(s) => s,
            Err(e) => {
                debug!(
                    src = %self.peer_display_name(src_addr),
                    link_peer = %self.peer_display_name(link_peer),
                    error = %e,
                    "Malformed SessionSetup"
                );
                return;
            }
        };

        if setup.handshake_payload.len() != XK_HANDSHAKE_MSG1_SIZE {
            debug!(
                src = %self.peer_display_name(src_addr),
                link_peer = %self.peer_display_name(link_peer),
                len = setup.handshake_payload.len(),
                expected = XK_HANDSHAKE_MSG1_SIZE,
                "Invalid handshake payload size in SessionSetup"
            );
            return;
        }

        let setup = Setup {
            src: *src_addr,
            link_peer: *link_peer,
            msg1: setup.handshake_payload,
            coords: setup.src_coords,
            now: Self::session_now(),
        };
        let charged_at = self.setup_now();
        self.tell_sessions(SessionEvent::Setup { setup, charged_at })
            .await;
    }

    /// Handle an incoming SessionAck (Noise XK msg2).
    ///
    /// The peer answers a setup of this node's: the msg3 goes back, and the
    /// session is up if there was none. See `Sessions::ack`.
    pub(super) async fn handle_session_ack(&mut self, src_addr: &NodeAddr, inner: &[u8]) {
        let ack = match SessionAck::decode_strict(inner) {
            Ok(a) => a,
            Err(e) => {
                debug!(error = %e, "Malformed SessionAck");
                return;
            }
        };

        if ack.handshake_payload.len() != XK_HANDSHAKE_MSG2_SIZE {
            debug!(
                len = ack.handshake_payload.len(),
                expected = XK_HANDSHAKE_MSG2_SIZE,
                "Invalid handshake payload size in SessionAck"
            );
            return;
        }

        let ack = SessionEvent::Ack {
            src: *src_addr,
            msg2: ack.handshake_payload,
            coords: ack.src_coords,
            now: Self::session_now(),
        };
        self.tell_sessions(ack).await;
    }

    /// Write the coordinates the session peer `peer` states for itself in a
    /// message of the session that has authenticated, under its address
    /// ([`Node::insert_stated`]), logging a foreign-root refusal.
    pub(super) fn write_stated(&mut self, peer: &NodeAddr, coords: TreeCoordinate) {
        if self
            .insert_stated(*peer, coords, Self::route_now())
            .is_none()
        {
            debug!(
                src = %self.peer_display_name(peer),
                reason = "foreign-root",
                "Session peer's coordinate hint refused"
            );
        }
    }

    /// Handle an incoming SessionMsg3 (Noise XK msg3).
    ///
    /// The initiator proves its key, and the session is up if there was none.
    /// See `Sessions::msg3`.
    pub(super) async fn handle_session_msg3(&mut self, src_addr: &NodeAddr, inner: &[u8]) {
        let msg3 = match SessionMsg3::decode_strict(inner) {
            Ok(m) => m,
            Err(e) => {
                debug!(error = %e, "Malformed SessionMsg3");
                return;
            }
        };

        if msg3.handshake_payload.len() != XK_HANDSHAKE_MSG3_SIZE {
            debug!(
                len = msg3.handshake_payload.len(),
                expected = XK_HANDSHAKE_MSG3_SIZE,
                "Invalid handshake payload size in SessionMsg3"
            );
            return;
        }

        let msg3 = SessionEvent::Msg3 {
            src: *src_addr,
            msg3: msg3.handshake_payload,
            now: Self::session_now(),
        };
        self.tell_sessions(msg3).await;
    }
}
