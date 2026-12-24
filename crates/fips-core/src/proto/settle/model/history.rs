//! The abstract history the reference model reads: what one node saw of one
//! peer identity, in order.
//!
//! Nothing here is a wire value. A handshake is named by its msg1's
//! ephemeral key ([`Hs`]), which both ends know, so a history of each end
//! can name the same handshakes. A msg1's exact bytes are named separately
//! ([`Bytes`]): a resend repeats both, a copy with its cleartext header
//! rewritten keeps the ephemeral and changes the bytes.

/// Milliseconds on the node's clock.
pub type Ms = u64;

/// A node's address, compared as FRC-1201 Section 5.6 orders node
/// addresses. Only the order matters to the model.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Node(pub u8);

/// A transport address on one transport: the `(transport, address)` pair a
/// link is set up at and a connection is held at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Addr {
    /// The transport (binding instance).
    pub transport: u8,
    /// The address on that transport.
    pub at: u16,
}

/// A handshake, named by the ephemeral key of its msg1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hs(pub u32);

/// The exact bytes of one msg1, header included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bytes(pub u32);

/// A peer's startup epoch (FRC-1201 Section 5.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Epoch(pub u32);

/// A link as this node numbers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkId(pub u32);

/// Whether a link's binding holds a transport connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binding {
    /// No connection: every address is reachable while the binding runs.
    Connectionless,
    /// A connection per link, which can close.
    Connected,
}

/// One input to the node, in history order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The clock moves forward by this much.
    Advance(Ms),
    /// This node starts its own initial handshake `hs` on a new link `link`
    /// to `to`.
    Dial {
        /// The handshake the dial starts.
        hs: Hs,
        /// The new link this node opens for it.
        link: LinkId,
        /// The address dialed.
        to: Addr,
        /// The link's binding.
        binding: Binding,
    },
    /// This node reads a msg1 of handshake `hs` from the peer, on `link`
    /// from `from`. `sent` says whether the msg2 that answers it, if one
    /// does, could be sent at once; if not, it is stored on a responder
    /// leg until [`Event::Msg2Sent`].
    Msg1 {
        /// The handshake the msg1 starts.
        hs: Hs,
        /// The msg1's exact bytes.
        bytes: Bytes,
        /// The epoch the msg1 carries.
        epoch: Epoch,
        /// The link it arrived on.
        link: LinkId,
        /// Its source address.
        from: Addr,
        /// The link's binding.
        binding: Binding,
        /// Whether a msg2 answering it could be sent now.
        sent: bool,
    },
    /// A send of the msg2 stored for the responder leg of handshake `hs`
    /// succeeded.
    Msg2Sent {
        /// The leg's handshake.
        hs: Hs,
    },
    /// The msg2 of this node's own initial handshake `hs` arrives from
    /// `from` and authenticates.
    Msg2 {
        /// The handshake it completes.
        hs: Hs,
        /// The epoch it carries.
        epoch: Epoch,
        /// Its source address.
        from: Addr,
    },
    /// This node's own attempt `hs` ends without completing (its deadline
    /// passed), or its responder leg is reclaimed.
    Timeout {
        /// The attempt or leg.
        hs: Hs,
    },
    /// A frame from the peer authenticates under the session of handshake
    /// `hs`, from `from`. A party with no path bundle builds it with
    /// [`Event::frame`].
    Frame {
        /// The handshake whose session the frame authenticated under.
        hs: Hs,
        /// The frame's source address.
        from: Addr,
        /// How many paths the bundle of the peer's link held when the
        /// frame arrived; 0 at a node with no path bundle, the deployed
        /// release, whose address rule follows every frame's source.
        paths: u8,
        /// The frame is a path message (a probe, an ack or a close) on a
        /// link whose bundle runs multipath.
        message: bool,
    },
    /// The path bundle of the peer's link switched its active path to
    /// `to`: this node's frames to the peer go there now.
    Switch {
        /// The new active path's address.
        to: Addr,
    },
    /// The path bundle of the peer's link moved its path at `from` to
    /// `to`, following a path message attributed to that path from a new
    /// address on its transport, which it does once the link holds more
    /// than its original path (multipath v1 draft, Section 5.3).
    Follow {
        /// The address the path left.
        from: Addr,
        /// The address it is at now.
        to: Addr,
    },
    /// This node starts its own rekey of the peer, handshake `hs`.
    RekeyStart {
        /// The rekey handshake.
        hs: Hs,
    },
    /// The msg2 of this node's own rekey `hs` arrives.
    RekeyMsg2 {
        /// The rekey handshake.
        hs: Hs,
        /// The epoch it carries.
        epoch: Epoch,
    },
    /// This node cuts over to the pending session of its own completed
    /// rekey. Not named `Cutover`: the core's scan for the deployed rekey
    /// code bans that identifier.
    RekeyCutover,
    /// The transport connection at `at` closes.
    Close {
        /// The connection's address.
        at: Addr,
    },
    /// The peer is lost: its link is declared dead. No history has the peer
    /// send a `Disconnect`, which ends the peering in the same way but leaves
    /// a msg1 put off a copy.
    Lost,
    /// An end-to-end session frame of the peer reached this node: one that
    /// authenticated under a session to the peer (`readable`), or one that
    /// arrived over the peer's own link and that no session could read
    /// ([`LocalRule::RedialLoop`](super::judge::LocalRule::RedialLoop)).
    Session {
        /// It authenticated.
        readable: bool,
    },
    /// This node's own process restarts and forgets everything.
    Restart,
}

impl Event {
    /// A frame of handshake `hs` from `from` on a link of one path, and no
    /// path message: what a party that holds no bundle of its own tells of
    /// a node that does.
    pub fn frame(hs: Hs, from: Addr) -> Self {
        Self::Frame {
            hs,
            from,
            paths: 1,
            message: false,
        }
    }
}
