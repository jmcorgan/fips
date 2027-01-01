//! The handles of the optional subsystems that find peers beside the
//! configured ones: the Nostr rendezvous and the local network's mDNS.
//!
//! A container and nothing more. What is started and stopped, in which order
//! and with which log lines, is in `../lifecycle/mod.rs`; what the node asks
//! of either is where it asks it.

use std::sync::Arc;

use crate::mdns::LanRendezvous;
use crate::nostr::RendezvousDriver;

/// The node's handles of the Nostr and mDNS rendezvous.
#[derive(Default)]
pub(in crate::node) struct Features {
    /// Node-side driver state for the Nostr overlay peer-rendezvous
    /// subsystem: the engine handle, its startup timestamp, the one-shot
    /// startup-sweep latch, and what was last sent to the engine.
    nostr: RendezvousDriver,

    /// mDNS / DNS-SD responder + browser for local-link peer discovery.
    /// Identity is unverified at this layer — the Noise XX handshake
    /// initiated against an mDNS-observed endpoint is what proves the
    /// peer holds the matching private key.
    lan: Option<Arc<LanRendezvous>>,
}

impl Features {
    /// The node's side of the Nostr rendezvous.
    pub(in crate::node) fn nostr(&self) -> &RendezvousDriver {
        &self.nostr
    }

    /// The node's side of the Nostr rendezvous, to change it.
    pub(in crate::node) fn nostr_mut(&mut self) -> &mut RendezvousDriver {
        &mut self.nostr
    }

    /// The mDNS rendezvous, while one is running.
    pub(in crate::node) fn lan(&self) -> Option<&Arc<LanRendezvous>> {
        self.lan.as_ref()
    }

    /// Hold the mDNS rendezvous a start has brought up.
    pub(in crate::node) fn set_lan(&mut self, lan: Arc<LanRendezvous>) {
        self.lan = Some(lan);
    }

    /// Take the mDNS rendezvous, to shut it down.
    pub(in crate::node) fn take_lan(&mut self) -> Option<Arc<LanRendezvous>> {
        self.lan.take()
    }
}
